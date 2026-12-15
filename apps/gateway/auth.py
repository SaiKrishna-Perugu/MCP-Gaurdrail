"""JWT authentication, bearer extraction, and per-request context propagation."""

import uuid
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from pydantic import BaseModel

from apps.shared.contracts import ErrorCode, GuardrailError, Principal

_SUPPORTED_ALGORITHMS: frozenset[str] = frozenset({"HS256", "HS384", "HS512"})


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
    secret: str,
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
    if not secret:
        raise ValueError("JWT secret must not be empty")
    if algorithm not in _SUPPORTED_ALGORITHMS:
        raise ValueError(f"Unsupported JWT algorithm: {algorithm!r}")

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

    return jwt.encode(payload, secret, algorithm=algorithm)


class JWTAuthenticator:
    """Strict JWT verifier enforcing signature, algorithm allowlist, and tenant/role claims."""

    def __init__(
        self,
        *,
        secret: str,
        algorithm: str = "HS256",
        issuer: str = "mcp-guardrail",
        audience: str = "mcp-guardrail-gateway",
    ) -> None:
        if not secret:
            raise ValueError("JWT secret must not be empty")
        if algorithm.lower() == "none" or algorithm not in _SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsafe or unsupported JWT algorithm configured: {algorithm!r}")
        self._secret = secret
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

        try:
            claims = jwt.decode(
                token,
                self._secret,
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

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT missing valid 'sub' claim",
                status_code=401,
            )

        tenant_id = claims.get("tenant_id")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT missing required 'tenant_id' claim",
                status_code=401,
            )

        jti = claims.get("jti")
        if not isinstance(jti, str) or not jti.strip():
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT missing valid 'jti' claim",
                status_code=401,
            )

        raw_roles = claims.get("roles")
        if (
            not isinstance(raw_roles, list)
            or not raw_roles
            or any(not isinstance(r, str) or not r.strip() for r in raw_roles)
        ):
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT missing non-empty 'roles' claim",
                status_code=401,
            )
        roles = [r.strip() for r in raw_roles]

        raw_scopes = claims.get("scopes", [])
        if not isinstance(raw_scopes, list) or any(not isinstance(s, str) for s in raw_scopes):
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "JWT 'scopes' claim must be a list of strings",
                status_code=401,
            )

        raw_email = claims.get("email")
        email = raw_email if isinstance(raw_email, str) else None

        return Principal(
            sub=sub.strip(),
            tenant_id=tenant_id.strip(),
            role=roles[0],
            roles=roles,
            scopes=list(raw_scopes),
            email=email,
            jti=jti.strip(),
        )
