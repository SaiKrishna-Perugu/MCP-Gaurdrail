"""External WORM audit chain-hash anchoring, verification, and tamper-safe retention."""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import weakref
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

import httpx
import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from apps.gateway.metrics import GatewayMetrics
from apps.shared.canonical import canonical_json_bytes
from apps.shared.config import GatewaySettings, get_settings
from apps.shared.contracts import ErrorCode, GuardrailError
from apps.shared.db.engine import create_async_db_engine, create_session_factory
from apps.shared.db.models import AuditAnchor, AuditChainHead, AuditEvent
from apps.shared.db.repositories import GENESIS_HASH, AuditAnchorRepo, AuditRepo
from apps.shared.http_utils import read_bounded_response, validate_base_url
from apps.shared.telemetry import get_logger

logger = get_logger(__name__)

_SAFE_TENANT_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_SAFE_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$")
_SAFE_PREFIX_RE = re.compile(r"^[a-zA-Z0-9._/-]*$")
_MAX_ANCHOR_BYTES = 1_048_576
_GCP_METADATA_OAUTH_ENDPOINT = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
)
_SQLITE_ANCHOR_LOCKS: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop,
    weakref.WeakKeyDictionary[Any, dict[str, asyncio.Lock]],
] = weakref.WeakKeyDictionary()


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    return now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)


def _get_sqlite_anchor_lock(session: AsyncSession, tenant_id: str) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    bind = session.get_bind()
    if isinstance(bind, sa.Connection):
        bind = bind.engine

    by_bind = _SQLITE_ANCHOR_LOCKS.get(loop)
    if by_bind is None:
        by_bind = weakref.WeakKeyDictionary()
        _SQLITE_ANCHOR_LOCKS[loop] = by_bind

    by_tenant = by_bind.get(bind)
    if by_tenant is None:
        by_tenant = {}
        by_bind[bind] = by_tenant

    lock = by_tenant.get(tenant_id)
    if lock is None:
        lock = asyncio.Lock()
        by_tenant[tenant_id] = lock
    return lock


def _validate_tenant_segment(tenant_id: str) -> str:
    cleaned = tenant_id.strip()
    if (
        not cleaned
        or cleaned in {".", ".."}
        or ".." in cleaned
        or not _SAFE_TENANT_SEGMENT_RE.fullmatch(cleaned)
    ):
        raise ValueError(f"Unsafe tenant_id for WORM anchor path: {tenant_id!r}")
    return cleaned


def _validate_prefix(prefix: str) -> str:
    cleaned = prefix.strip().strip("/")
    if cleaned and (not _SAFE_PREFIX_RE.fullmatch(cleaned) or ".." in cleaned.split("/")):
        raise ValueError(f"Unsafe WORM anchor prefix: {prefix!r}")
    return cleaned


def _build_object_key(
    *,
    prefix: str,
    tenant_id: str,
    first_seq: int,
    last_seq: int,
    anchor_hash: str,
) -> str:
    safe_tenant = _validate_tenant_segment(tenant_id)
    safe_prefix = _validate_prefix(prefix)
    filename = f"{first_seq:012d}-{last_seq:012d}-{anchor_hash[:16]}.json"
    if safe_prefix:
        return f"{safe_prefix}/{safe_tenant}/{filename}"
    return f"{safe_tenant}/{filename}"


def compute_anchor_hash(
    *,
    tenant_id: str,
    first_seq: int,
    last_seq: int,
    head_hash: str,
    previous_anchor_hash: str,
    anchored_at: datetime,
) -> str:
    """Compute canonical SHA-256 hash chaining this anchor to the previous anchor."""
    envelope = {
        "v": 1,
        "tenant_id": tenant_id,
        "first_seq": first_seq,
        "last_seq": last_seq,
        "head_hash": head_hash,
        "previous_anchor_hash": previous_anchor_hash,
        "anchored_at": _utc_now(anchored_at).isoformat(),
    }
    return hashlib.sha256(canonical_json_bytes(envelope)).hexdigest()


class AuditAnchorSink(Protocol):
    """Protocol for write-once-read-many (WORM) audit anchor storage backends."""

    @property
    def backend_name(self) -> str:
        """Return canonical backend identifier ('local_worm', 'gcs_worm', or 's3_worm')."""

    async def write_anchor(
        self,
        *,
        tenant_id: str,
        first_seq: int,
        last_seq: int,
        anchor_hash: str,
        payload: bytes,
    ) -> str:
        """Persist anchor payload atomically as WORM object and return its URI."""

    async def read_anchor(self, anchor_uri: str) -> bytes:
        """Read back the persisted anchor payload bytes from anchor_uri."""


class LocalWormFileAnchorSink:
    """Local filesystem WORM anchor sink using atomic O_CREAT | O_EXCL create-only 0o444 files."""

    backend_name = "local_worm"

    def __init__(self, base_dir: str | Path, *, prefix: str = "audit-anchors") -> None:
        raw_dir = str(base_dir).strip()
        if not raw_dir:
            raise ValueError("AUDIT_ANCHOR_LOCAL_DIR must not be empty")
        self._base_dir = Path(raw_dir).resolve()
        self._prefix = _validate_prefix(prefix)

    def _resolve_safe_path(self, rel_path: str) -> Path:
        if "\x00" in rel_path or rel_path.startswith(("/", "\\")):
            raise ValueError(f"Path traversal rejected: {rel_path!r}")
        candidate = (self._base_dir / rel_path).resolve()
        if not candidate.is_relative_to(self._base_dir) or candidate == self._base_dir:
            raise ValueError(f"Path escapes local WORM root directory: {rel_path!r}")
        return candidate

    async def write_anchor(
        self,
        *,
        tenant_id: str,
        first_seq: int,
        last_seq: int,
        anchor_hash: str,
        payload: bytes,
    ) -> str:
        rel_key = _build_object_key(
            prefix=self._prefix,
            tenant_id=tenant_id,
            first_seq=first_seq,
            last_seq=last_seq,
            anchor_hash=anchor_hash,
        )
        target = self._resolve_safe_path(rel_key)
        target.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = os.open(target, flags, 0o444)
        try:
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                written += os.write(fd, view[written:])
        finally:
            os.close(fd)
        return target.as_uri()

    async def read_anchor(self, anchor_uri: str) -> bytes:
        parsed = urlsplit(anchor_uri)
        if parsed.scheme == "file":
            # Convert file:// URI to local path safely
            from urllib.request import url2pathname

            raw_path = url2pathname(parsed.path)
            candidate = Path(raw_path).resolve()
        else:
            candidate = (self._base_dir / anchor_uri).resolve()
        if not candidate.is_relative_to(self._base_dir) or candidate == self._base_dir:
            raise ValueError(f"Anchor URI escapes local WORM root directory: {anchor_uri!r}")
        return candidate.read_bytes()


class GcsWormAnchorSink:
    """GCS WORM anchor sink enforcing ifGenerationMatch=0 over HTTPS."""

    backend_name = "gcs_worm"

    def __init__(
        self,
        bucket: str,
        *,
        prefix: str = "audit-anchors",
        api_base_url: str = "https://storage.googleapis.com",
        token_provider: Callable[[], Awaitable[str]] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        cleaned_bucket = bucket.strip()
        if not _SAFE_BUCKET_RE.fullmatch(cleaned_bucket):
            raise ValueError(f"Invalid GCS bucket name: {bucket!r}")
        self._bucket = cleaned_bucket
        self._prefix = _validate_prefix(prefix)
        self._api_base_url = validate_base_url(api_base_url, allow_http=False)
        self._token_provider = token_provider
        self._transport = transport
        self._timeout = timeout_seconds

    async def _get_access_token(self) -> str:
        if self._token_provider is not None:
            return await self._token_provider()
        client_kwargs: dict[str, Any] = {"timeout": 5.0, "follow_redirects": False}
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.get(
                _GCP_METADATA_OAUTH_ENDPOINT,
                headers={"Metadata-Flavor": "Google"},
            )
            resp.raise_for_status()
            raw = await read_bounded_response(resp, max_bytes=65_536, label="gcs_metadata_token")
            data = json.loads(raw.decode("utf-8"))
        token = str(data.get("access_token") or "").strip()
        if not token:
            raise RuntimeError("GCS metadata endpoint returned empty access_token")
        return token

    async def write_anchor(
        self,
        *,
        tenant_id: str,
        first_seq: int,
        last_seq: int,
        anchor_hash: str,
        payload: bytes,
    ) -> str:
        object_key = _build_object_key(
            prefix=self._prefix,
            tenant_id=tenant_id,
            first_seq=first_seq,
            last_seq=last_seq,
            anchor_hash=anchor_hash,
        )
        token = await self._get_access_token()
        upload_url = f"{self._api_base_url}/upload/storage/v1/b/{self._bucket}/o"
        client_kwargs: dict[str, Any] = {"timeout": self._timeout, "follow_redirects": False}
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.post(
                upload_url,
                params={
                    "uploadType": "media",
                    "name": object_key,
                    "ifGenerationMatch": "0",
                },
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                content=payload,
            )
            if resp.status_code == 412:
                raise FileExistsError(
                    f"GCS WORM anchor already exists at gs://{self._bucket}/{object_key} (HTTP 412)"
                )
            resp.raise_for_status()
        return f"gs://{self._bucket}/{object_key}"

    async def read_anchor(self, anchor_uri: str) -> bytes:
        parsed = urlsplit(anchor_uri)
        if parsed.scheme != "gs" or parsed.netloc != self._bucket:
            raise ValueError(f"Invalid GCS anchor URI for bucket {self._bucket!r}: {anchor_uri!r}")
        object_key = parsed.path.lstrip("/")
        if not object_key:
            raise ValueError(f"Empty GCS object key in URI: {anchor_uri!r}")
        token = await self._get_access_token()
        encoded_key = quote(object_key, safe="")
        url = f"{self._api_base_url}/storage/v1/b/{self._bucket}/o/{encoded_key}"
        client_kwargs: dict[str, Any] = {"timeout": self._timeout, "follow_redirects": False}
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        async with (
            httpx.AsyncClient(**client_kwargs) as client,
            client.stream(
                "GET",
                url,
                params={"alt": "media"},
                headers={"Authorization": f"Bearer {token}"},
            ) as resp,
        ):
            resp.raise_for_status()
            return await read_bounded_response(
                resp, max_bytes=_MAX_ANCHOR_BYTES, label="gcs_anchor"
            )


class S3WormAnchorSink:
    """S3 Object Lock COMPLIANCE WORM anchor sink using pure-stdlib AWS SigV4 over httpx."""

    backend_name = "s3_worm"

    def __init__(
        self,
        bucket: str,
        *,
        region: str = "us-east-1",
        prefix: str = "audit-anchors",
        retention_days: int = 365,
        endpoint_url: str | None = None,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        credentials_provider: Callable[[], Awaitable[tuple[str, str, str | None]]] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        timeout_seconds: float = 10.0,
    ) -> None:
        cleaned_bucket = bucket.strip()
        if not _SAFE_BUCKET_RE.fullmatch(cleaned_bucket):
            raise ValueError(f"Invalid S3 bucket name: {bucket!r}")
        self._bucket = cleaned_bucket
        self._region = region.strip() or "us-east-1"
        self._prefix = _validate_prefix(prefix)
        if retention_days < 1:
            raise ValueError("retention_days must be >= 1")
        self._retention_days = retention_days
        raw_endpoint = endpoint_url or f"https://s3.{self._region}.amazonaws.com"
        self._endpoint_url = validate_base_url(raw_endpoint, allow_http=False)
        self._access_key_id = access_key_id
        self._secret_access_key = secret_access_key
        self._session_token = session_token
        self._credentials_provider = credentials_provider
        self._transport = transport
        self._clock = clock
        self._timeout = timeout_seconds

    async def _get_credentials(self) -> tuple[str, str, str | None]:
        if self._credentials_provider is not None:
            return await self._credentials_provider()
        if self._access_key_id and self._secret_access_key:
            return self._access_key_id, self._secret_access_key, self._session_token

        env_ak = os.getenv("AWS_ACCESS_KEY_ID", "").strip()
        env_sk = os.getenv("AWS_SECRET_ACCESS_KEY", "").strip()
        env_st = os.getenv("AWS_SESSION_TOKEN", "").strip() or None
        if env_ak and env_sk:
            return env_ak, env_sk, env_st

        rel_uri = os.getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "").strip()
        if rel_uri:
            if not rel_uri.startswith("/"):
                rel_uri = f"/{rel_uri}"
            ecs_creds_url = f"http://169.254.170.2{rel_uri}"
            client_kwargs: dict[str, Any] = {"timeout": 5.0, "follow_redirects": False}
            if self._transport is not None:
                client_kwargs["transport"] = self._transport
            async with httpx.AsyncClient(**client_kwargs) as client:
                resp = await client.get(ecs_creds_url)
                resp.raise_for_status()
                raw = await read_bounded_response(resp, max_bytes=65_536, label="ecs_credentials")
                data = json.loads(raw.decode("utf-8"))
            return (
                str(data["AccessKeyId"]),
                str(data["SecretAccessKey"]),
                str(data["Token"]) if data.get("Token") else None,
            )

        raise RuntimeError("AWS credentials not configured for S3WormAnchorSink")

    def _sign_request(
        self,
        *,
        method: str,
        canonical_uri: str,
        headers_to_sign: dict[str, str],
        payload_hash: str,
        access_key_id: str,
        secret_access_key: str,
        now: datetime,
    ) -> dict[str, str]:
        utc_now = _utc_now(now)
        amz_date = utc_now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = utc_now.strftime("%Y%m%d")

        lowered = {k.lower(): v.strip() for k, v in headers_to_sign.items()}
        lowered["x-amz-date"] = amz_date
        lowered["x-amz-content-sha256"] = payload_hash

        sorted_keys = sorted(lowered.keys())
        canonical_headers = "".join(f"{k}:{lowered[k]}\n" for k in sorted_keys)
        signed_headers = ";".join(sorted_keys)

        canonical_request = "\n".join(
            [
                method,
                canonical_uri,
                "",
                canonical_headers,
                signed_headers,
                payload_hash,
            ]
        )
        credential_scope = f"{date_stamp}/{self._region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )

        def _hmac_sha256(key: bytes, msg: str) -> bytes:
            return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

        k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode(), date_stamp)
        k_region = _hmac_sha256(k_date, self._region)
        k_service = _hmac_sha256(k_region, "s3")
        k_signing = _hmac_sha256(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        auth_header = (
            f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        out_headers = dict(lowered)
        out_headers["authorization"] = auth_header
        return out_headers

    async def write_anchor(
        self,
        *,
        tenant_id: str,
        first_seq: int,
        last_seq: int,
        anchor_hash: str,
        payload: bytes,
    ) -> str:
        object_key = _build_object_key(
            prefix=self._prefix,
            tenant_id=tenant_id,
            first_seq=first_seq,
            last_seq=last_seq,
            anchor_hash=anchor_hash,
        )
        access_key_id, secret_access_key, session_token = await self._get_credentials()
        now = _utc_now(self._clock())
        retain_until = (now + timedelta(days=self._retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload_hash = hashlib.sha256(payload).hexdigest()
        content_md5 = base64.b64encode(hashlib.md5(payload, usedforsecurity=False).digest()).decode(
            "ascii"
        )

        endpoint_parts = urlsplit(self._endpoint_url)
        base_path = endpoint_parts.path.rstrip("/")
        encoded_key = quote(object_key, safe="/")
        canonical_uri = f"{base_path}/{self._bucket}/{encoded_key}"
        request_url = f"{self._endpoint_url}/{self._bucket}/{encoded_key}"

        base_headers: dict[str, str] = {
            "host": endpoint_parts.netloc,
            "content-type": "application/json",
            "content-md5": content_md5,
            "if-none-match": "*",
            "x-amz-object-lock-mode": "COMPLIANCE",
            "x-amz-object-lock-retain-until-date": retain_until,
        }
        if session_token:
            base_headers["x-amz-security-token"] = session_token

        signed_headers = self._sign_request(
            method="PUT",
            canonical_uri=canonical_uri,
            headers_to_sign=base_headers,
            payload_hash=payload_hash,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            now=now,
        )

        client_kwargs: dict[str, Any] = {"timeout": self._timeout, "follow_redirects": False}
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.put(request_url, headers=signed_headers, content=payload)
            if resp.status_code == 412:
                raise FileExistsError(
                    f"S3 WORM anchor already exists at s3://{self._bucket}/{object_key} (HTTP 412)"
                )
            resp.raise_for_status()
        return f"s3://{self._bucket}/{object_key}"

    async def read_anchor(self, anchor_uri: str) -> bytes:
        parsed = urlsplit(anchor_uri)
        if parsed.scheme != "s3" or parsed.netloc != self._bucket:
            raise ValueError(f"Invalid S3 anchor URI for bucket {self._bucket!r}: {anchor_uri!r}")
        object_key = parsed.path.lstrip("/")
        if not object_key:
            raise ValueError(f"Empty S3 object key in URI: {anchor_uri!r}")

        access_key_id, secret_access_key, session_token = await self._get_credentials()
        now = _utc_now(self._clock())
        empty_hash = hashlib.sha256(b"").hexdigest()

        endpoint_parts = urlsplit(self._endpoint_url)
        base_path = endpoint_parts.path.rstrip("/")
        encoded_key = quote(object_key, safe="/")
        canonical_uri = f"{base_path}/{self._bucket}/{encoded_key}"
        request_url = f"{self._endpoint_url}/{self._bucket}/{encoded_key}"

        base_headers: dict[str, str] = {"host": endpoint_parts.netloc}
        if session_token:
            base_headers["x-amz-security-token"] = session_token

        signed_headers = self._sign_request(
            method="GET",
            canonical_uri=canonical_uri,
            headers_to_sign=base_headers,
            payload_hash=empty_hash,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            now=now,
        )

        client_kwargs: dict[str, Any] = {"timeout": self._timeout, "follow_redirects": False}
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        async with (
            httpx.AsyncClient(**client_kwargs) as client,
            client.stream("GET", request_url, headers=signed_headers) as resp,
        ):
            resp.raise_for_status()
            return await read_bounded_response(resp, max_bytes=_MAX_ANCHOR_BYTES, label="s3_anchor")


def _is_insufficient_privilege(exc: Exception) -> bool:
    orig = getattr(exc, "orig", exc)
    sqlstate = getattr(orig, "sqlstate", None)
    if sqlstate == "42501":
        return True
    name = type(orig).__name__
    if "InsufficientPrivilege" in name:
        return True
    return "permission denied" in str(orig).lower()


class AuditAnchorService:
    """Service coordinating write-ahead WORM audit anchoring, verification, and pruning."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        sink: AuditAnchorSink,
        *,
        metrics: GatewayMetrics | None = None,
        utc_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._session_factory = session_factory
        self._sink = sink
        self._metrics = metrics
        self._utc_clock = utc_clock

    async def anchor_tenant(self, tenant_id: str) -> AuditAnchor | None:
        """Anchor all newly appended audit events for tenant_id to the WORM sink first."""
        async with self._session_factory() as session:
            is_pg = session.get_bind().dialect.name == "postgresql"
            if is_pg:
                await session.execute(
                    sa.text("SELECT pg_advisory_xact_lock(hashtext(:lock_key))"),
                    {"lock_key": f"audit_anchor:{tenant_id}"},
                )
                return await self._anchor_tenant_in_session(session, tenant_id)

            lock = _get_sqlite_anchor_lock(session, tenant_id)
            async with lock:
                return await self._anchor_tenant_in_session(session, tenant_id)

    async def _anchor_tenant_in_session(
        self, session: AsyncSession, tenant_id: str
    ) -> AuditAnchor | None:
        head_stmt = sa.select(AuditChainHead).where(AuditChainHead.tenant_id == tenant_id)
        if session.get_bind().dialect.name == "postgresql":
            head_stmt = head_stmt.with_for_update()
        head = (await session.execute(head_stmt)).scalar_one_or_none()
        if head is None or head.last_seq == 0:
            return None

        anchor_repo = AuditAnchorRepo(session)
        latest = await anchor_repo.get_latest(tenant_id)
        prev_last_seq = latest.last_seq if latest is not None else 0
        previous_anchor_hash = latest.anchor_hash if latest is not None else GENESIS_HASH

        if head.last_seq <= prev_last_seq:
            return None

        valid, _checked, broken_seq = await AuditRepo(session).verify_chain(tenant_id)
        if not valid:
            if self._metrics is not None:
                self._metrics.audit_anchors_total.labels(status="error").inc()
            raise GuardrailError(
                ErrorCode.CONFLICT,
                f"Audit chain integrity verification failed at seq {broken_seq}",
                status_code=409,
            )

        first_seq = prev_last_seq + 1
        last_seq = head.last_seq
        head_hash = head.last_hash
        anchored_at = _utc_now(self._utc_clock())
        anchor_hash = compute_anchor_hash(
            tenant_id=tenant_id,
            first_seq=first_seq,
            last_seq=last_seq,
            head_hash=head_hash,
            previous_anchor_hash=previous_anchor_hash,
            anchored_at=anchored_at,
        )
        payload_doc = {
            "version": 1,
            "tenant_id": tenant_id,
            "first_seq": first_seq,
            "last_seq": last_seq,
            "head_hash": head_hash,
            "previous_anchor_hash": previous_anchor_hash,
            "anchor_hash": anchor_hash,
            "anchored_at": anchored_at.isoformat(),
        }
        payload_bytes = canonical_json_bytes(payload_doc)

        try:
            anchor_uri = await self._sink.write_anchor(
                tenant_id=tenant_id,
                first_seq=first_seq,
                last_seq=last_seq,
                anchor_hash=anchor_hash,
                payload=payload_bytes,
            )
        except Exception:
            if self._metrics is not None:
                self._metrics.audit_anchors_total.labels(status="error").inc()
            raise

        anchor = await anchor_repo.create_anchor(
            tenant_id=tenant_id,
            first_seq=first_seq,
            last_seq=last_seq,
            head_hash=head_hash,
            previous_anchor_hash=previous_anchor_hash,
            anchor_hash=anchor_hash,
            sink_backend=self._sink.backend_name,
            anchor_uri=anchor_uri,
            anchored_at=anchored_at,
        )
        await session.commit()
        if self._metrics is not None:
            self._metrics.audit_anchors_total.labels(status="success").inc()
        return anchor

    async def verify_anchors(self, tenant_id: str) -> dict[str, Any]:
        """Cross-check DB audit_anchors against WORM sink payloads and AuditRepo.verify_chain."""
        async with self._session_factory() as session:
            anchor_repo = AuditAnchorRepo(session)
            anchors = await anchor_repo.list_anchors(tenant_id, limit=10_000, ascending=True)

            expected_first_seq = 1
            expected_prev_anchor_hash = GENESIS_HASH
            anchors_checked = 0

            for anchor in anchors:
                if (
                    anchor.first_seq != expected_first_seq
                    or anchor.last_seq < anchor.first_seq
                    or anchor.previous_anchor_hash != expected_prev_anchor_hash
                ):
                    return {
                        "valid": False,
                        "tenant_id": tenant_id,
                        "anchors_checked": anchors_checked,
                        "events_checked": 0,
                        "broken_seq": anchor.first_seq,
                        "error": f"Anchor sequence or predecessor mismatch at anchor {anchor.id}",
                    }

                expected_hash = compute_anchor_hash(
                    tenant_id=anchor.tenant_id,
                    first_seq=anchor.first_seq,
                    last_seq=anchor.last_seq,
                    head_hash=anchor.head_hash,
                    previous_anchor_hash=anchor.previous_anchor_hash,
                    anchored_at=anchor.anchored_at,
                )
                if expected_hash != anchor.anchor_hash:
                    return {
                        "valid": False,
                        "tenant_id": tenant_id,
                        "anchors_checked": anchors_checked,
                        "events_checked": 0,
                        "broken_seq": anchor.last_seq,
                        "error": f"DB anchor_hash mismatch for anchor {anchor.id}",
                    }

                try:
                    raw = await self._sink.read_anchor(anchor.anchor_uri)
                    sink_doc = json.loads(raw.decode("utf-8"))
                except Exception as exc:
                    return {
                        "valid": False,
                        "tenant_id": tenant_id,
                        "anchors_checked": anchors_checked,
                        "events_checked": 0,
                        "broken_seq": anchor.last_seq,
                        "error": f"Failed to read WORM anchor payload for {anchor.id}: {exc}",
                    }

                if not isinstance(sink_doc, dict) or (
                    sink_doc.get("tenant_id") != anchor.tenant_id
                    or sink_doc.get("first_seq") != anchor.first_seq
                    or sink_doc.get("last_seq") != anchor.last_seq
                    or sink_doc.get("head_hash") != anchor.head_hash
                    or sink_doc.get("previous_anchor_hash") != anchor.previous_anchor_hash
                    or sink_doc.get("anchor_hash") != anchor.anchor_hash
                ):
                    return {
                        "valid": False,
                        "tenant_id": tenant_id,
                        "anchors_checked": anchors_checked,
                        "events_checked": 0,
                        "broken_seq": anchor.last_seq,
                        "error": f"WORM sink payload mismatch for anchor {anchor.id}",
                    }

                anchors_checked += 1
                expected_first_seq = anchor.last_seq + 1
                expected_prev_anchor_hash = anchor.anchor_hash

            chain_ok, events_checked, broken_seq = await AuditRepo(session).verify_chain(tenant_id)
            if not chain_ok:
                return {
                    "valid": False,
                    "tenant_id": tenant_id,
                    "anchors_checked": anchors_checked,
                    "events_checked": events_checked,
                    "broken_seq": broken_seq,
                    "error": f"Audit event chain verification failed at seq {broken_seq}",
                }

            return {
                "valid": True,
                "tenant_id": tenant_id,
                "anchors_checked": anchors_checked,
                "events_checked": events_checked,
                "broken_seq": None,
                "error": None,
            }

    async def prune_expired_anchored(
        self,
        tenant_id: str,
        retention_days: int,
        now: datetime | None = None,
    ) -> int:
        """Anchor current head first, then prune anchored events older than retention_days."""
        if retention_days < 1:
            raise ValueError("retention_days must be >= 1")
        current = _utc_now(now or self._utc_clock())
        cutoff = current - timedelta(days=retention_days)

        await self.anchor_tenant(tenant_id)
        async with self._session_factory() as session:
            latest = await AuditAnchorRepo(session).get_latest(tenant_id)
            if latest is None:
                return 0
            try:
                pruned = await AuditRepo(session).prune_anchored_before(
                    tenant_id,
                    cutoff=cutoff,
                    max_anchored_seq=latest.last_seq,
                )
                await session.commit()
                return pruned
            except Exception as exc:
                await session.rollback()
                if _is_insufficient_privilege(exc):
                    logger.warning(
                        "audit_prune_insufficient_privilege",
                        tenant_id=tenant_id,
                    )
                    return 0
                raise


def build_audit_anchor_sink(cfg: GatewaySettings) -> AuditAnchorSink | None:
    """Build the configured WORM anchor sink or raise ValueError if misconfigured."""
    backend = cfg.AUDIT_ANCHOR_BACKEND
    if backend == "none":
        return None
    if backend == "local_worm":
        if not cfg.AUDIT_ANCHOR_LOCAL_DIR or not cfg.AUDIT_ANCHOR_LOCAL_DIR.strip():
            raise ValueError(
                "AUDIT_ANCHOR_LOCAL_DIR must be configured when AUDIT_ANCHOR_BACKEND='local_worm'"
            )
        return LocalWormFileAnchorSink(
            cfg.AUDIT_ANCHOR_LOCAL_DIR,
            prefix=cfg.AUDIT_ANCHOR_PREFIX,
        )
    if backend == "gcs_worm":
        if not cfg.AUDIT_ANCHOR_BUCKET or not cfg.AUDIT_ANCHOR_BUCKET.strip():
            raise ValueError(
                "AUDIT_ANCHOR_BUCKET must be configured when AUDIT_ANCHOR_BACKEND='gcs_worm'"
            )
        return GcsWormAnchorSink(
            cfg.AUDIT_ANCHOR_BUCKET,
            prefix=cfg.AUDIT_ANCHOR_PREFIX,
        )
    if backend == "s3_worm":
        if not cfg.AUDIT_ANCHOR_BUCKET or not cfg.AUDIT_ANCHOR_BUCKET.strip():
            raise ValueError(
                "AUDIT_ANCHOR_BUCKET must be configured when AUDIT_ANCHOR_BACKEND='s3_worm'"
            )
        return S3WormAnchorSink(
            cfg.AUDIT_ANCHOR_BUCKET,
            region=cfg.AUDIT_ANCHOR_REGION,
            prefix=cfg.AUDIT_ANCHOR_PREFIX,
            retention_days=cfg.AUDIT_RETENTION_DAYS,
        )
    raise ValueError(f"Unsupported AUDIT_ANCHOR_BACKEND: {backend!r}")


def build_audit_anchor_service(
    cfg: GatewaySettings,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    metrics: GatewayMetrics | None = None,
    utc_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> AuditAnchorService | None:
    """Build AuditAnchorService from GatewaySettings (returns None if backend=='none')."""
    sink = build_audit_anchor_sink(cfg)
    if sink is None:
        return None
    return AuditAnchorService(
        session_factory,
        sink,
        metrics=metrics,
        utc_clock=utc_clock,
    )


async def _run_cli(args: argparse.Namespace) -> int:
    settings = get_settings()
    if args.prune and settings.MIGRATE_DATABASE_URL and settings.MIGRATE_DATABASE_URL.strip():
        db_url = settings.MIGRATE_DATABASE_URL.strip()
    else:
        db_url = settings.DATABASE_URL

    engine = create_async_db_engine(db_url)
    session_factory = create_session_factory(engine)
    try:
        service = build_audit_anchor_service(settings, session_factory)
        if service is None:
            raise ValueError(
                "AUDIT_ANCHOR_BACKEND must not be 'none' when running audit_anchor CLI"
            )

        if args.tenant_id:
            tenant_ids = [args.tenant_id]
        else:
            async with session_factory() as session:
                rows = (
                    await session.execute(
                        sa.union(
                            sa.select(AuditChainHead.tenant_id),
                            sa.select(AuditEvent.tenant_id),
                        )
                    )
                ).all()
                tenant_ids = sorted({str(row[0]) for row in rows})

        summary: dict[str, Any] = {"tenants": {}}
        exit_code = 0
        for tid in tenant_ids:
            entry: dict[str, Any] = {}
            if args.once or not args.verify:
                anchored = await service.anchor_tenant(tid)
                entry["anchored_seq"] = anchored.last_seq if anchored is not None else None
            if args.prune:
                entry["pruned_count"] = await service.prune_expired_anchored(
                    tid, settings.AUDIT_RETENTION_DAYS
                )
            if args.verify:
                verdict = await service.verify_anchors(tid)
                entry["verify"] = verdict
                if not verdict["valid"]:
                    exit_code = 1
            summary["tenants"][tid] = entry

        print(json.dumps(summary, sort_keys=True))
        return exit_code
    finally:
        await engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for WORM audit anchoring, verification, and retention pruning."""
    parser = argparse.ArgumentParser(
        description="MCP Guardrail WORM audit chain-hash anchoring and retention CLI."
    )
    parser.add_argument("--once", action="store_true", help="Anchor unanchored events and exit.")
    parser.add_argument("--tenant-id", default=None, help="Optional tenant ID filter.")
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Prune anchored events older than AUDIT_RETENTION_DAYS.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify WORM anchor payloads and retained event chain.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    return asyncio.run(_run_cli(args))


if __name__ == "__main__":
    sys.exit(main())
