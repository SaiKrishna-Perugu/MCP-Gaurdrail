"""JWT authentication, bearer extraction, and per-request context propagation."""

import asyncio
import json
import threading
import time
import uuid
from collections.abc import Callable
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import jwt
from pydantic import BaseModel

from apps.shared.config import validate_jwt_secret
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
from apps.shared.http_utils import validate_base_url

_SYMMETRIC_ALGORITHMS: frozenset[str] = frozenset({"HS256", "HS384", "HS512"})
_ASYMMETRIC_ALGORITHMS: frozenset[str] = frozenset({"RS256", "ES256", "ES384", "EdDSA"})
_SUPPORTED_ALGORITHMS: frozenset[str] = _SYMMETRIC_ALGORITHMS | _ASYMMETRIC_ALGORITHMS
_MAX_JWKS_BYTES = 262_144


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
        transport: httpx.BaseTransport | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._jwks_url = validate_base_url(jwks_url, allow_http=False)
        if cache_ttl_seconds <= 0:
            raise ValueError("cache_ttl_seconds must be positive")
        self._cache_ttl_seconds = cache_ttl_seconds
        self._expected_algorithm = expected_algorithm
        self._refresh_cooldown_seconds = refresh_cooldown_seconds
        self._transport = transport
        self._clock = monotonic_clock
        self._lock = threading.Lock()
        self._jwk_set: jwt.PyJWKSet | None = None
        self._fetched_at: float | None = None
        self._last_forced_refresh_at: float | None = None

    def _fetch_jwk_set(self) -> jwt.PyJWKSet:
        client_kwargs: dict[str, Any] = {
            "follow_redirects": False,
            "timeout": 5.0,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        with httpx.Client(**client_kwargs) as client, client.stream("GET", self._jwks_url) as resp:
            if resp.status_code >= 400:
                raise GuardrailError(
                    ErrorCode.UNAUTHORIZED,
                    f"Failed to fetch JWKS endpoint (HTTP {resp.status_code})",
                    status_code=401,
                )
            raw_len = resp.headers.get("content-length")
            if raw_len is not None:
                try:
                    if int(raw_len) > _MAX_JWKS_BYTES:
                        raise GuardrailError(
                            ErrorCode.UNAUTHORIZED,
                            "JWKS response exceeds maximum allowed size",
                            status_code=401,
                        )
                except ValueError:
                    pass

            buf = bytearray()
            for chunk in resp.iter_bytes():
                if not chunk:
                    continue
                if len(buf) + len(chunk) > _MAX_JWKS_BYTES:
                    raise GuardrailError(
                        ErrorCode.UNAUTHORIZED,
                        "JWKS response exceeds maximum allowed size",
                        status_code=401,
                    )
                buf.extend(chunk)

        try:
            payload = json.loads(bytes(buf).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JWKS payload must be a JSON object")
            return jwt.PyJWKSet.from_dict(payload)
        except (UnicodeDecodeError, json.JSONDecodeError, jwt.PyJWKSetError, ValueError) as exc:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"Invalid JWKS document: {exc}",
                status_code=401,
            ) from exc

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
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"Malformed JWT header: {exc}",
                status_code=401,
            ) from exc

        raw_kid = header.get("kid")
        kid = raw_kid if isinstance(raw_kid, str) and raw_kid.strip() else None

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

        if matched is None:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"Signing key not found in JWKS for kid={kid!r}",
                status_code=401,
            )

        jwk_alg = matched.algorithm_name
        if (
            self._expected_algorithm is not None
            and isinstance(jwk_alg, str)
            and jwk_alg != self._expected_algorithm
        ):
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"JWK algorithm {jwk_alg!r} does not match expected {self._expected_algorithm!r}",
                status_code=401,
            )
        return matched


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
    ) -> None:
        if algorithm.lower() == "none" or algorithm not in _SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsafe or unsupported JWT algorithm configured: {algorithm!r}")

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

    def verify_token(self, token: str) -> Principal:
        """Verify JWT signature and standard/custom claims, returning an authenticated Principal."""
        if not token or not token.strip():
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "Empty bearer token",
                status_code=401,
            )

        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"Malformed JWT header: {exc}",
                status_code=401,
            ) from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg.lower() == "none" or alg != self._algorithm:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"Rejected JWT algorithm {alg!r}; expected {self._algorithm!r}",
                status_code=401,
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
                raise GuardrailError(
                    ErrorCode.UNAUTHORIZED,
                    f"JWKS key resolution failed: {exc}",
                    status_code=401,
                ) from exc
            jwk_alg = getattr(signing_key, "algorithm_name", None)
            if isinstance(jwk_alg, str) and jwk_alg != self._algorithm:
                raise GuardrailError(
                    ErrorCode.UNAUTHORIZED,
                    f"JWK algorithm {jwk_alg!r} does not match expected {self._algorithm!r}",
                    status_code=401,
                )
            verify_key = signing_key.key
        else:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT authenticator has no verification key configured",
                status_code=401,
            )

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
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT token has expired",
                status_code=401,
            ) from exc
        except jwt.InvalidTokenError as exc:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                f"JWT verification failed: {exc}",
                status_code=401,
            ) from exc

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
        )

    async def averify_token(self, token: str) -> Principal:
        """Asynchronously verify a JWT, offloading JWKS HTTP lookups to a worker thread."""
        if self._jwk_client is not None:
            return await asyncio.to_thread(self.verify_token, token)
        return self.verify_token(token)
