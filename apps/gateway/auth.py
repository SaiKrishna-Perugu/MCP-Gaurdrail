"""JWT authentication, bearer extraction, and per-request context propagation."""

import asyncio
import json
import math
import threading
import time
import uuid
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import jwt
from pydantic import BaseModel

from apps.shared.config import GatewaySettings, validate_jwt_secret
from apps.shared.connectors import enabled_connectors
from apps.shared.contracts import (
    MAX_EMAIL_LEN,
    MAX_JTI_LEN,
    MAX_ROLE_LEN,
    MAX_SUB_LEN,
    MAX_TENANT_ID_LEN,
    ErrorCode,
    GuardrailError,
    Principal,
    validate_bounded_identifier,
)
from apps.shared.http_utils import read_bounded_response, validate_base_url

_SYMMETRIC_ALGORITHMS: frozenset[str] = frozenset({"HS256", "HS384", "HS512"})
_ASYMMETRIC_ALGORITHMS: frozenset[str] = frozenset({"RS256", "ES256", "ES384", "EdDSA"})
_SUPPORTED_ALGORITHMS: frozenset[str] = _SYMMETRIC_ALGORITHMS | _ASYMMETRIC_ALGORITHMS
ALLOWED_WORKLOAD_ROLES: frozenset[str] = frozenset(
    {"triage_agent", "responder", "intake", "connector"}
)
_MAX_JWKS_BYTES = 262_144


class AuthenticationError(GuardrailError):
    """Typed authentication failure raised on JWT, OIDC, or token revocation errors."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 401,
        code: ErrorCode = ErrorCode.UNAUTHORIZED,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(code, message, status_code=status_code, details=details)


@dataclass(frozen=True)
class WorkloadClientConfig:
    """Validated OAuth 2.0 client_credentials workload identity configuration."""

    client_id: str
    client_secret: str
    sub: str
    tenant_id: str
    roles: list[str]


class RequestContext(BaseModel):
    """Per-request authenticated identity and guardrail headers."""

    principal: Principal
    correlation_id: str
    idempotency_key: str | None = None
    approval_id: str | None = None
    incident_id: str | None = None
    jti: str | None = None


request_context_var: ContextVar[RequestContext | None] = ContextVar(
    "request_context",
    default=None,
)


def _load_pem_key(raw: str) -> str:
    """Load a PEM key from an inline string (unescaping \\n) or a filesystem path."""
    candidate = raw.strip()
    if not candidate:
        raise ValueError("PEM key value must not be empty")
    if "-----BEGIN " in candidate:
        return candidate.replace("\\n", "\n").strip()
    key_path = Path(candidate)
    if not key_path.is_file():
        raise ValueError(f"PEM key file not found: {candidate}")
    loaded = key_path.read_text(encoding="utf-8").strip()
    if not loaded:
        raise ValueError(f"PEM key file is empty: {candidate}")
    return loaded


class _SafeJWKSClient:
    """SSRF-safe, bounded, TTL-cached JWKS client with key-rotation cooldown."""

    def __init__(
        self,
        jwks_url: str,
        *,
        cache_ttl_seconds: int = 300,
        expected_algorithm: str | None = None,
        refresh_cooldown_seconds: float = 10.0,
        allow_http: bool = False,
        transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._jwks_url = validate_base_url(jwks_url, allow_http=allow_http)
        if cache_ttl_seconds <= 0:
            raise ValueError("cache_ttl_seconds must be positive")
        self._cache_ttl_seconds = cache_ttl_seconds
        self._expected_algorithm = expected_algorithm
        self._refresh_cooldown_seconds = refresh_cooldown_seconds
        self._transport = transport
        self._async_transport = async_transport
        self._clock = monotonic_clock
        self._lock = threading.Lock()
        self._async_lock: asyncio.Lock | None = None
        self._jwk_set: jwt.PyJWKSet | None = None
        self._fetched_at: float | None = None
        self._last_forced_refresh_at: float | None = None

    @staticmethod
    def _parse_jwk_set(raw_bytes: bytes) -> jwt.PyJWKSet:
        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JWKS payload must be a JSON object")
            return jwt.PyJWKSet.from_dict(payload)
        except (UnicodeDecodeError, json.JSONDecodeError, jwt.PyJWKSetError, ValueError) as exc:
            raise AuthenticationError(f"Invalid JWKS document: {exc}") from exc

    def _fetch_jwk_set(self) -> jwt.PyJWKSet:
        client_kwargs: dict[str, Any] = {
            "follow_redirects": False,
            "timeout": 5.0,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        with httpx.Client(**client_kwargs) as client, client.stream("GET", self._jwks_url) as resp:
            if resp.status_code >= 400:
                raise AuthenticationError(
                    f"Failed to fetch JWKS endpoint (HTTP {resp.status_code})"
                )
            raw_len = resp.headers.get("content-length")
            if raw_len is not None:
                try:
                    if int(raw_len) > _MAX_JWKS_BYTES:
                        raise AuthenticationError("JWKS response exceeds maximum allowed size")
                except ValueError:
                    pass

            buf = bytearray()
            for chunk in resp.iter_bytes():
                if not chunk:
                    continue
                if len(buf) + len(chunk) > _MAX_JWKS_BYTES:
                    raise AuthenticationError("JWKS response exceeds maximum allowed size")
                buf.extend(chunk)

        return self._parse_jwk_set(bytes(buf))

    async def _afetch_jwk_set(self) -> jwt.PyJWKSet:
        client_kwargs: dict[str, Any] = {
            "follow_redirects": False,
            "timeout": 5.0,
        }
        if self._async_transport is not None:
            client_kwargs["transport"] = self._async_transport
        elif isinstance(self._transport, httpx.AsyncBaseTransport):
            client_kwargs["transport"] = self._transport

        async with (
            httpx.AsyncClient(**client_kwargs) as client,
            client.stream("GET", self._jwks_url) as resp,
        ):
            if resp.status_code >= 400:
                raise AuthenticationError(
                    f"Failed to fetch JWKS endpoint (HTTP {resp.status_code})"
                )
            try:
                raw_bytes = await read_bounded_response(
                    resp, max_bytes=_MAX_JWKS_BYTES, label="JWKS response"
                )
            except ValueError as exc:
                raise AuthenticationError(str(exc)) from exc

        return self._parse_jwk_set(raw_bytes)

    @staticmethod
    def _extract_kid(token: str) -> str | None:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError(f"Malformed JWT header: {exc}") from exc

        raw_kid = header.get("kid")
        return raw_kid if isinstance(raw_kid, str) and raw_kid.strip() else None

    def _validate_matched_key(self, matched: jwt.PyJWK | None, kid: str | None) -> jwt.PyJWK:
        if matched is None:
            raise AuthenticationError(f"Signing key not found in JWKS for kid={kid!r}")

        jwk_alg = matched.algorithm_name
        if (
            self._expected_algorithm is not None
            and isinstance(jwk_alg, str)
            and jwk_alg != self._expected_algorithm
        ):
            raise AuthenticationError(
                f"JWK algorithm {jwk_alg!r} does not match expected {self._expected_algorithm!r}"
            )
        return matched

    @staticmethod
    def _find_key(jwk_set: jwt.PyJWKSet, kid: str | None) -> jwt.PyJWK | None:
        keys = jwk_set.keys
        if kid is not None:
            for item in keys:
                if item.key_id == kid:
                    return item
            return None
        if len(keys) == 1:
            return keys[0]
        return None

    def get_signing_key_from_jwt(self, token: str) -> jwt.PyJWK:
        """Resolve the signing JWK for a JWT, enforcing TTL caching and rotation cooldown."""
        kid = self._extract_kid(token)

        with self._lock:
            now = self._clock()
            cache_expired = (
                self._jwk_set is None
                or self._fetched_at is None
                or (now - self._fetched_at) >= self._cache_ttl_seconds
            )
            if cache_expired or self._jwk_set is None:
                self._jwk_set = self._fetch_jwk_set()
                self._fetched_at = now

            jwk_set = self._jwk_set
            matched = self._find_key(jwk_set, kid)
            if matched is None and kid is not None:
                cooldown_ok = (
                    self._last_forced_refresh_at is None
                    or (now - self._last_forced_refresh_at) >= self._refresh_cooldown_seconds
                )
                if cooldown_ok:
                    self._last_forced_refresh_at = now
                    self._jwk_set = self._fetch_jwk_set()
                    self._fetched_at = now
                    matched = self._find_key(self._jwk_set, kid)

        return self._validate_matched_key(matched, kid)

    async def aget_signing_key_from_jwt(self, token: str) -> jwt.PyJWK:
        """Asynchronously resolve the signing JWK for a JWT with TTL cache and cooldown."""
        kid = self._extract_kid(token)
        if self._async_lock is None:
            self._async_lock = asyncio.Lock()

        async with self._async_lock:
            now = self._clock()
            cache_expired = (
                self._jwk_set is None
                or self._fetched_at is None
                or (now - self._fetched_at) >= self._cache_ttl_seconds
            )
            if cache_expired or self._jwk_set is None:
                self._jwk_set = await self._afetch_jwk_set()
                self._fetched_at = now

            jwk_set = self._jwk_set
            matched = self._find_key(jwk_set, kid)
            if matched is None and kid is not None:
                cooldown_ok = (
                    self._last_forced_refresh_at is None
                    or (now - self._last_forced_refresh_at) >= self._refresh_cooldown_seconds
                )
                if cooldown_ok:
                    self._last_forced_refresh_at = now
                    self._jwk_set = await self._afetch_jwk_set()
                    self._fetched_at = now
                    matched = self._find_key(self._jwk_set, kid)

        return self._validate_matched_key(matched, kid)


def extract_bearer_token(authorization_header: str | None) -> str:
    """Extract a Bearer token from an Authorization header or raise UNAUTHORIZED."""
    if not authorization_header:
        raise GuardrailError(
            ErrorCode.UNAUTHORIZED,
            "Missing Authorization header",
            status_code=401,
        )
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise GuardrailError(
            ErrorCode.UNAUTHORIZED,
            "Authorization header must use Bearer scheme",
            status_code=401,
        )
    return parts[1].strip()


def create_access_token(
    *,
    sub: str,
    tenant_id: str,
    secret: str | None = None,
    private_key: str | None = None,
    kid: str | None = None,
    roles: list[str] | None = None,
    role: str | None = None,
    algorithm: str = "HS256",
    issuer: str = "mcp-guardrail",
    audience: str = "mcp-guardrail-gateway",
    expires_delta_seconds: int = 3600,
    jti: str | None = None,
    scopes: list[str] | None = None,
    email: str | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Mint a signed JWT access token containing required guardrail claims."""
    if algorithm not in _SUPPORTED_ALGORITHMS:
        raise ValueError(f"Unsupported JWT algorithm: {algorithm!r}")

    signing_key: str
    if algorithm in _SYMMETRIC_ALGORITHMS:
        if private_key is not None:
            raise ValueError("Cannot pass private_key with symmetric JWT algorithm")
        if not secret:
            raise ValueError("JWT secret must not be empty")
        signing_key = secret
    else:
        if secret is not None:
            raise ValueError("Cannot pass secret with asymmetric JWT algorithm")
        if not private_key:
            raise ValueError("JWT private_key must not be empty for asymmetric algorithm")
        signing_key = _load_pem_key(private_key)

    resolved_roles = list(roles) if roles is not None else ([role] if role is not None else [])
    if not resolved_roles or any(not isinstance(r, str) or not r.strip() for r in resolved_roles):
        raise ValueError("At least one non-empty role must be provided")

    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": sub,
        "tenant_id": tenant_id,
        "roles": resolved_roles,
        "jti": jti or f"jti_{uuid.uuid4().hex[:16]}",
        "iss": issuer,
        "aud": audience,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=expires_delta_seconds)).timestamp()),
    }
    if scopes is not None:
        payload["scopes"] = list(scopes)
    if email is not None:
        payload["email"] = email
    if extra_claims:
        payload.update(extra_claims)

    headers = {"kid": kid} if kid else None
    return jwt.encode(payload, signing_key, algorithm=algorithm, headers=headers)


def mint_signed_token(
    settings: GatewaySettings,
    *,
    sub: str,
    tenant_id: str,
    roles: list[str],
    ttl_seconds: int,
    email: str | None = None,
    scopes: list[str] | None = None,
) -> str:
    """Mint a short-lived signed JWT using GatewaySettings (HS* or asymmetric private key)."""
    if isinstance(ttl_seconds, bool) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer")

    algorithm = settings.JWT_ALGORITHM
    if algorithm not in _SUPPORTED_ALGORITHMS:
        raise ValueError(f"Unsupported JWT algorithm: {algorithm!r}")

    fresh_jti = str(uuid.uuid4())
    if algorithm in _SYMMETRIC_ALGORITHMS:
        secret = settings.require_jwt_secret()
        return create_access_token(
            sub=sub,
            tenant_id=tenant_id,
            roles=roles,
            secret=secret,
            algorithm=algorithm,
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
            expires_delta_seconds=ttl_seconds,
            jti=fresh_jti,
            scopes=scopes,
            email=email,
        )

    private_key = settings.JWT_PRIVATE_KEY
    if not private_key or not private_key.strip():
        raise ValueError(
            "JWT_PRIVATE_KEY must be configured when minting tokens with an asymmetric algorithm"
        )
    return create_access_token(
        sub=sub,
        tenant_id=tenant_id,
        roles=roles,
        private_key=private_key,
        algorithm=algorithm,
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
        expires_delta_seconds=ttl_seconds,
        jti=fresh_jti,
        scopes=scopes,
        email=email,
    )


def _validate_workload_entry(
    *,
    client_id: str,
    client_secret: str,
    sub: str | None,
    tenant_id: str | None,
    roles: Any,
    is_prod: bool,
) -> WorkloadClientConfig:
    cleaned_id = validate_bounded_identifier(client_id, 128, "client_id")
    if not isinstance(client_secret, str) or not client_secret:
        raise ValueError(f"Workload client {cleaned_id!r} must configure a non-empty client_secret")
    if is_prod and len(client_secret) < 32:
        raise ValueError(
            f"Workload client {cleaned_id!r} client_secret must be at least 32 characters "
            "in production"
        )

    resolved_sub = sub.strip() if isinstance(sub, str) and sub.strip() else f"agent-{cleaned_id}"
    cleaned_sub = validate_bounded_identifier(resolved_sub, MAX_SUB_LEN, "sub")

    resolved_tenant = (
        tenant_id.strip() if isinstance(tenant_id, str) and tenant_id.strip() else "default"
    )
    cleaned_tenant = validate_bounded_identifier(resolved_tenant, MAX_TENANT_ID_LEN, "tenant_id")

    raw_roles = ["triage_agent"] if roles is None else roles
    if (
        not isinstance(raw_roles, list)
        or not raw_roles
        or any(not isinstance(r, str) for r in raw_roles)
    ):
        raise ValueError(
            f"Workload client {cleaned_id!r} roles must be a non-empty list of strings"
        )

    cleaned_roles: list[str] = []
    for r in raw_roles:
        role_name = validate_bounded_identifier(r, MAX_ROLE_LEN, "role")
        if role_name not in ALLOWED_WORKLOAD_ROLES:
            raise ValueError(
                f"Workload client {cleaned_id!r} requested forbidden role {role_name!r}; "
                f"allowed workload roles: {sorted(ALLOWED_WORKLOAD_ROLES)}"
            )
        if role_name not in cleaned_roles:
            cleaned_roles.append(role_name)

    return WorkloadClientConfig(
        client_id=cleaned_id,
        client_secret=client_secret,
        sub=cleaned_sub,
        tenant_id=cleaned_tenant,
        roles=cleaned_roles,
    )


def load_workload_clients(settings: GatewaySettings) -> dict[str, WorkloadClientConfig]:
    """Parse and strictly validate configured OAuth 2.0 workload client_credentials clients."""
    is_prod = settings.ENVIRONMENT.strip().lower() == "production"
    clients: dict[str, WorkloadClientConfig] = {}

    raw_json = settings.AGENT_WORKLOAD_CLIENTS_JSON
    if raw_json is not None and raw_json.strip():
        try:
            parsed = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid AGENT_WORKLOAD_CLIENTS_JSON: {exc}") from exc

        entries: list[tuple[str | None, dict[str, Any]]] = []
        if isinstance(parsed, dict):
            for key_id, val in parsed.items():
                if not isinstance(key_id, str) or not isinstance(val, dict):
                    raise ValueError("AGENT_WORKLOAD_CLIENTS_JSON dict values must be JSON objects")
                entries.append((key_id, val))
        elif isinstance(parsed, list):
            for item in parsed:
                if not isinstance(item, dict):
                    raise ValueError("AGENT_WORKLOAD_CLIENTS_JSON list items must be JSON objects")
                entries.append((None, item))
        else:
            raise ValueError("AGENT_WORKLOAD_CLIENTS_JSON must be a JSON object or array")

        for key_id, item in entries:
            raw_cid = item.get("client_id")
            if key_id is not None:
                if raw_cid is not None and raw_cid != key_id:
                    raise ValueError(
                        f"Workload client key {key_id!r} does not match "
                        f"nested client_id {raw_cid!r}"
                    )
                cid = key_id
            else:
                if not isinstance(raw_cid, str):
                    raise ValueError("Workload client entry missing string client_id")
                cid = raw_cid

            cfg_entry = _validate_workload_entry(
                client_id=cid,
                client_secret=item.get("client_secret", ""),
                sub=item.get("sub"),
                tenant_id=item.get("tenant_id"),
                roles=item.get("roles"),
                is_prod=is_prod,
            )
            if cfg_entry.client_id in clients:
                raise ValueError(f"Duplicate workload client_id: {cfg_entry.client_id!r}")
            clients[cfg_entry.client_id] = cfg_entry

    single_id = (settings.AGENT_CLIENT_ID or "").strip()
    single_secret = settings.AGENT_CLIENT_SECRET or ""
    if bool(single_id) != bool(single_secret.strip()):
        raise ValueError("Both AGENT_CLIENT_ID and AGENT_CLIENT_SECRET must be set together")
    if single_id:
        single_entry = _validate_workload_entry(
            client_id=single_id,
            client_secret=single_secret,
            sub=f"agent-{single_id}",
            tenant_id="default",
            roles=["triage_agent", *(["connector"] if enabled_connectors(settings) else [])],
            is_prod=is_prod,
        )
        if single_entry.client_id in clients:
            raise ValueError(f"Duplicate workload client_id: {single_entry.client_id!r}")
        clients[single_entry.client_id] = single_entry

    return clients


class JWTAuthenticator:
    """Strict JWT verifier enforcing signature, algorithm allowlist, and tenant/role claims."""

    def __init__(
        self,
        *,
        secret: str | None = None,
        public_key: str | None = None,
        jwks_url: str | None = None,
        jwk_client: Any | None = None,
        jwks_cache_ttl_seconds: int = 300,
        algorithm: str = "HS256",
        issuer: str = "mcp-guardrail",
        audience: str = "mcp-guardrail-gateway",
        revocation_checker: Callable[[str], Awaitable[bool]] | None = None,
        max_token_ttl_seconds: int | None = None,
    ) -> None:
        if algorithm.lower() == "none" or algorithm not in _SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsafe or unsupported JWT algorithm configured: {algorithm!r}")
        if max_token_ttl_seconds is not None and (
            isinstance(max_token_ttl_seconds, bool) or max_token_ttl_seconds <= 0
        ):
            raise ValueError("max_token_ttl_seconds must be a positive integer")

        has_secret = bool(secret and secret.strip())
        has_public_key = bool(public_key and public_key.strip())
        has_jwks_url = bool(jwks_url and jwks_url.strip())
        has_jwk_client = jwk_client is not None

        self._secret: str | None = None
        self._public_key: str | None = None
        self._jwk_client: Any | None = None

        if algorithm in _SYMMETRIC_ALGORITHMS:
            if has_public_key or has_jwks_url or has_jwk_client:
                raise ValueError(
                    "Cannot mix symmetric JWT algorithm with asymmetric public_key/jwks config"
                )
            validate_jwt_secret(secret, algorithm=algorithm, environment="test")
            self._secret = secret
        else:
            if has_secret:
                raise ValueError("Cannot mix asymmetric JWT algorithm with symmetric secret config")
            configured_sources = int(has_public_key) + int(has_jwks_url) + int(has_jwk_client)
            if configured_sources != 1:
                raise ValueError(
                    "Asymmetric JWT requires exactly one of public_key, jwks_url, or jwk_client"
                )
            if public_key is not None and public_key.strip():
                self._public_key = _load_pem_key(public_key)
            elif jwks_url is not None and jwks_url.strip():
                self._jwk_client = _SafeJWKSClient(
                    jwks_url,
                    cache_ttl_seconds=jwks_cache_ttl_seconds,
                    expected_algorithm=algorithm,
                )
            else:
                self._jwk_client = jwk_client

        self._algorithm = algorithm
        self._issuer = issuer
        self._audience = audience
        self._revocation_checker = revocation_checker
        self._max_token_ttl_seconds = max_token_ttl_seconds

    @property
    def has_revocation_checker(self) -> bool:
        """Return True if an async revocation checker callback is attached."""
        return self._revocation_checker is not None

    def set_revocation_checker(
        self,
        checker: Callable[[str], Awaitable[bool]] | None,
    ) -> None:
        """Attach or replace the async token revocation checker callback."""
        self._revocation_checker = checker

    def verify_token(self, token: str) -> Principal:
        """Verify JWT signature and standard/custom claims, returning an authenticated Principal."""
        if not token or not token.strip():
            raise AuthenticationError("Empty bearer token")

        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError(f"Malformed JWT header: {exc}") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg.lower() == "none" or alg != self._algorithm:
            raise AuthenticationError(
                f"Rejected JWT algorithm {alg!r}; expected {self._algorithm!r}"
            )

        verify_key: Any
        if self._secret is not None:
            verify_key = self._secret
        elif self._public_key is not None:
            verify_key = self._public_key
        elif self._jwk_client is not None:
            try:
                signing_key = self._jwk_client.get_signing_key_from_jwt(token)
            except GuardrailError:
                raise
            except (
                jwt.PyJWKClientError,
                jwt.InvalidTokenError,
                httpx.HTTPError,
                ValueError,
            ) as exc:
                raise AuthenticationError(f"JWKS key resolution failed: {exc}") from exc
            jwk_alg = getattr(signing_key, "algorithm_name", None)
            if isinstance(jwk_alg, str) and jwk_alg != self._algorithm:
                raise AuthenticationError(
                    f"JWK algorithm {jwk_alg!r} does not match expected {self._algorithm!r}"
                )
            verify_key = signing_key.key
        else:
            raise AuthenticationError("JWT authenticator has no verification key configured")

        try:
            claims = jwt.decode(
                token,
                verify_key,
                algorithms=[self._algorithm],
                issuer=self._issuer,
                audience=self._audience,
                options={"require": ["exp", "iss", "aud", "sub", "jti"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("JWT token has expired") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError(f"JWT verification failed: {exc}") from exc

        raw_exp = claims.get("exp")
        exp_float: float | None = None
        if (
            not isinstance(raw_exp, bool)
            and isinstance(raw_exp, (int, float))
            and math.isfinite(float(raw_exp))
        ):
            exp_float = float(raw_exp)

        if self._max_token_ttl_seconds is not None:
            raw_iat = claims.get("iat")
            if (
                isinstance(raw_iat, bool)
                or not isinstance(raw_iat, (int, float))
                or not math.isfinite(float(raw_iat))
            ):
                raise AuthenticationError("JWT missing valid numeric 'iat' claim")
            if exp_float is None:
                raise AuthenticationError("JWT missing valid numeric 'exp' claim")
            iat_float = float(raw_iat)
            if (
                iat_float > exp_float
                or (exp_float - iat_float) > self._max_token_ttl_seconds
                or (exp_float - time.time()) > (self._max_token_ttl_seconds + 60)
            ):
                raise AuthenticationError("JWT token TTL exceeds maximum allowed lifetime")

        token_exp = datetime.fromtimestamp(exp_float, tz=UTC) if exp_float is not None else None

        raw_sub = claims.get("sub")
        if not isinstance(raw_sub, str):
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT missing valid 'sub' claim",
                status_code=401,
            )
        try:
            sub = validate_bounded_identifier(raw_sub, MAX_SUB_LEN, "sub")
        except GuardrailError as exc:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"JWT invalid 'sub' claim: {exc.message}",
                status_code=401,
            ) from exc

        raw_tenant_id = claims.get("tenant_id")
        if not isinstance(raw_tenant_id, str):
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT missing required 'tenant_id' claim",
                status_code=401,
            )
        try:
            tenant_id = validate_bounded_identifier(raw_tenant_id, MAX_TENANT_ID_LEN, "tenant_id")
        except GuardrailError as exc:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"JWT invalid 'tenant_id' claim: {exc.message}",
                status_code=401,
            ) from exc

        raw_jti = claims.get("jti")
        if not isinstance(raw_jti, str):
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT missing valid 'jti' claim",
                status_code=401,
            )
        try:
            jti = validate_bounded_identifier(raw_jti, MAX_JTI_LEN, "jti")
        except GuardrailError as exc:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"JWT invalid 'jti' claim: {exc.message}",
                status_code=401,
            ) from exc

        raw_roles = claims.get("roles")
        if (
            not isinstance(raw_roles, list)
            or not raw_roles
            or len(raw_roles) > 32
            or any(not isinstance(r, str) for r in raw_roles)
        ):
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT missing valid bounded 'roles' claim",
                status_code=401,
            )
        try:
            roles = [validate_bounded_identifier(r, MAX_ROLE_LEN, "role") for r in raw_roles]
        except GuardrailError as exc:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"JWT invalid 'roles' claim: {exc.message}",
                status_code=401,
            ) from exc

        raw_scopes = claims.get("scopes", [])
        if (
            not isinstance(raw_scopes, list)
            or len(raw_scopes) > 64
            or any(not isinstance(s, str) for s in raw_scopes)
        ):
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT 'scopes' claim must be a bounded list of strings",
                status_code=401,
            )
        scopes: list[str] = []
        for s in raw_scopes:
            try:
                scopes.append(validate_bounded_identifier(s, 128, "scope"))
            except GuardrailError as exc:
                raise GuardrailError(
                    ErrorCode.UNAUTHORIZED,
                    f"JWT invalid 'scopes' claim: {exc.message}",
                    status_code=401,
                ) from exc

        raw_email = claims.get("email")
        email: str | None = None
        if raw_email is not None:
            if not isinstance(raw_email, str):
                raise GuardrailError(
                    ErrorCode.UNAUTHORIZED,
                    "JWT 'email' claim must be a string",
                    status_code=401,
                )
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_email):
                raise GuardrailError(
                    ErrorCode.UNAUTHORIZED,
                    "JWT 'email' claim must not contain control characters",
                    status_code=401,
                )
            cleaned_email = raw_email.strip()
            if len(cleaned_email) > MAX_EMAIL_LEN:
                raise GuardrailError(
                    ErrorCode.UNAUTHORIZED,
                    f"JWT 'email' claim exceeds maximum length ({MAX_EMAIL_LEN})",
                    status_code=401,
                )
            email = cleaned_email or None

        return Principal(
            sub=sub,
            tenant_id=tenant_id,
            role=roles[0],
            roles=roles,
            scopes=scopes,
            email=email,
            jti=jti,
            token_exp=token_exp,
        )

    async def averify_token(self, token: str) -> Principal:
        """Asynchronously verify a JWT, enforcing signature, TTL, and fail-closed revocation."""
        if self._jwk_client is not None:
            principal = await asyncio.to_thread(self.verify_token, token)
        else:
            principal = self.verify_token(token)

        if self._revocation_checker is not None:
            try:
                is_revoked = await self._revocation_checker(principal.jti or "")
            except Exception as exc:
                raise AuthenticationError("Unable to verify token revocation status") from exc
            if is_revoked:
                raise AuthenticationError("JWT token has been revoked")

        return principal
