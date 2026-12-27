"""OIDC Authorization Code + PKCE S256 client with strict ID token and claim validation."""

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from apps.gateway.auth import _ASYMMETRIC_ALGORITHMS, AuthenticationError, _SafeJWKSClient
from apps.gateway.policy import PolicyEngine
from apps.shared.config import GatewaySettings
from apps.shared.contracts import (
    MAX_EMAIL_LEN,
    MAX_SUB_LEN,
    MAX_TENANT_ID_LEN,
    ErrorCode,
    GuardrailError,
    validate_bounded_identifier,
)
from apps.shared.http_utils import read_bounded_response, validate_base_url

_MAX_OIDC_RESPONSE_BYTES = 262_144
_DISCOVERY_CACHE_TTL_SECONDS = 300


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _parse_role_mapping(
    raw_json: str | None, setting: str = "OIDC_ROLE_MAPPING_JSON"
) -> dict[str, list[str]] | None:
    if raw_json is None or not raw_json.strip():
        return None
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid {setting}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"{setting} must be a JSON object")

    mapping: dict[str, list[str]] = {}
    for ext_role, target in parsed.items():
        if not isinstance(ext_role, str) or not ext_role.strip():
            raise ValueError(f"{setting} keys must be non-empty strings")
        if isinstance(target, str):
            targets = [target.strip()] if target.strip() else []
        elif isinstance(target, list) and all(isinstance(t, str) for t in target):
            targets = [t.strip() for t in target if t.strip()]
        else:
            raise ValueError(f"{setting} values must be a role string or list of role strings")
        if not targets:
            raise ValueError(f"{setting} entry for {ext_role!r} must map to at least one role")
        mapping[ext_role.strip()] = targets
    return mapping


def _parse_email_roles(raw_json: str | None) -> dict[str, list[str]]:
    """Parse the email-to-roles list used with providers that send no roles, such as Google."""
    setting = "OIDC_EMAIL_ROLES_JSON"
    email_roles: dict[str, list[str]] = {}
    for raw_email, roles in (_parse_role_mapping(raw_json, setting) or {}).items():
        email = raw_email.lower()
        if "@" not in email:
            raise ValueError(f"{setting} key {raw_email!r} is not an email address")
        if email in email_roles:
            raise ValueError(f"{setting} lists {email!r} more than once")
        email_roles[email] = roles
    return email_roles


class OIDCClient:
    """Async OIDC RP client supporting discovery caching, PKCE S256, and signed state cookies."""

    def __init__(
        self,
        *,
        issuer_url: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        scopes: str = "openid email profile",
        roles_claim: str = "roles",
        tenant_claim: str = "tenant_id",
        default_tenant_id: str | None = None,
        role_mapping: dict[str, list[str]] | None = None,
        email_roles: dict[str, list[str]] | None = None,
        environment: str = "production",
        transport: httpx.AsyncBaseTransport | None = None,
        discovery_ttl_seconds: int = _DISCOVERY_CACHE_TTL_SECONDS,
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        allow_http = environment.strip().lower() != "production"
        self._allow_http = allow_http
        self._issuer = validate_base_url(issuer_url, allow_http=allow_http)
        self._redirect_uri = validate_base_url(redirect_uri, allow_http=allow_http)

        cleaned_client_id = client_id.strip()
        if not cleaned_client_id:
            raise ValueError("OIDC_CLIENT_ID must not be empty")
        if not client_secret or not client_secret.strip():
            raise ValueError("OIDC_CLIENT_SECRET must not be empty")

        self._client_id = cleaned_client_id
        self._client_secret = client_secret
        self._scopes = scopes.strip() or "openid email profile"
        self._roles_claim = roles_claim.strip() or "roles"
        self._tenant_claim = tenant_claim.strip() or "tenant_id"
        self._default_tenant_id = (
            default_tenant_id.strip()
            if isinstance(default_tenant_id, str) and default_tenant_id.strip()
            else None
        )
        self._role_mapping = role_mapping
        self._email_roles = email_roles or {}
        self._transport = transport
        self._discovery_ttl_seconds = discovery_ttl_seconds
        self._monotonic_clock = monotonic_clock
        self._wall_clock = wall_clock

        self._discovery_lock = asyncio.Lock()
        self._discovery_doc: dict[str, Any] | None = None
        self._discovery_fetched_at: float | None = None
        self._jwks_client: _SafeJWKSClient | None = None
        self._jwks_uri: str | None = None

    @classmethod
    def from_settings(
        cls,
        settings: GatewaySettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> "OIDCClient | None":
        """Construct OIDCClient if all 4 required OIDC settings are set; raise on partial config."""
        required_vals = {
            "OIDC_ISSUER_URL": settings.OIDC_ISSUER_URL,
            "OIDC_CLIENT_ID": settings.OIDC_CLIENT_ID,
            "OIDC_CLIENT_SECRET": settings.OIDC_CLIENT_SECRET,
            "OIDC_REDIRECT_URI": settings.OIDC_REDIRECT_URI,
        }
        configured = [
            name for name, val in required_vals.items() if isinstance(val, str) and val.strip()
        ]
        if not configured:
            return None
        if len(configured) != len(required_vals):
            missing = [name for name in required_vals if name not in configured]
            raise ValueError(
                "Partial OIDC configuration is not allowed; missing: " + ", ".join(missing)
            )

        role_mapping = _parse_role_mapping(settings.OIDC_ROLE_MAPPING_JSON)
        return cls(
            issuer_url=str(settings.OIDC_ISSUER_URL),
            client_id=str(settings.OIDC_CLIENT_ID),
            client_secret=str(settings.OIDC_CLIENT_SECRET),
            redirect_uri=str(settings.OIDC_REDIRECT_URI),
            scopes=settings.OIDC_SCOPES,
            roles_claim=settings.OIDC_ROLES_CLAIM,
            tenant_claim=settings.OIDC_TENANT_CLAIM,
            default_tenant_id=settings.OIDC_DEFAULT_TENANT_ID,
            role_mapping=role_mapping,
            email_roles=_parse_email_roles(settings.OIDC_EMAIL_ROLES_JSON),
            environment=settings.ENVIRONMENT,
            transport=transport,
            monotonic_clock=monotonic_clock,
            wall_clock=wall_clock,
        )

    @property
    def public_origin(self) -> str:
        """Origin users see in their browser, taken from the registered redirect URL."""
        parsed = urlsplit(self._redirect_uri)
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"

    def check_email_roles(self, policy: PolicyEngine) -> None:
        """Reject misspelled roles at startup instead of locking people out at sign-in."""
        listed = {role for roles in self._email_roles.values() for role in roles}
        unknown = sorted(listed - set(policy.config.roles))
        if unknown:
            raise ValueError(f"OIDC_EMAIL_ROLES_JSON uses unknown roles: {', '.join(unknown)}")

    def _state_signing_key(self) -> bytes:
        return hashlib.sha256(
            f"mcp-guardrail-oidc-state-v1:{self._client_secret}".encode()
        ).digest()

    async def get_discovery(self) -> dict[str, Any]:
        """Fetch, validate, and cache OIDC provider metadata under an asyncio.Lock."""
        async with self._discovery_lock:
            now = self._monotonic_clock()
            if (
                self._discovery_doc is not None
                and self._discovery_fetched_at is not None
                and (now - self._discovery_fetched_at) < self._discovery_ttl_seconds
            ):
                return dict(self._discovery_doc)

            discovery_url = f"{self._issuer.rstrip('/')}/.well-known/openid-configuration"
            client_kwargs: dict[str, Any] = {
                "follow_redirects": False,
                "timeout": 5.0,
            }
            if self._transport is not None:
                client_kwargs["transport"] = self._transport

            try:
                async with (
                    httpx.AsyncClient(**client_kwargs) as client,
                    client.stream("GET", discovery_url) as resp,
                ):
                    if resp.status_code != 200:
                        raise AuthenticationError(
                            f"Failed to fetch OIDC discovery metadata (HTTP {resp.status_code})"
                        )
                    raw_bytes = await read_bounded_response(
                        resp, max_bytes=_MAX_OIDC_RESPONSE_BYTES, label="OIDC discovery response"
                    )
            except AuthenticationError:
                raise
            except (httpx.HTTPError, ValueError) as exc:
                raise AuthenticationError(f"OIDC discovery request failed: {exc}") from exc

            try:
                doc = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise AuthenticationError(f"Invalid OIDC discovery JSON: {exc}") from exc

            if not isinstance(doc, dict):
                raise AuthenticationError("OIDC discovery document must be a JSON object")

            if doc.get("issuer") != self._issuer:
                raise AuthenticationError("OIDC discovery issuer mismatch")

            validated_doc = dict(doc)
            for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                raw_endpoint = doc.get(field)
                if not isinstance(raw_endpoint, str) or not raw_endpoint.strip():
                    raise AuthenticationError(f"OIDC discovery missing required {field}")
                try:
                    validated_doc[field] = validate_base_url(
                        raw_endpoint, allow_http=self._allow_http
                    )
                except ValueError as exc:
                    raise AuthenticationError(f"OIDC discovery invalid {field}: {exc}") from exc

            self._discovery_doc = validated_doc
            self._discovery_fetched_at = now
            return dict(validated_doc)

    async def build_authorization_redirect(self) -> tuple[str, str]:
        """Build OIDC PKCE S256 authorization URL and HMAC-signed state cookie value."""
        discovery = await self.get_discovery()
        auth_endpoint = str(discovery["authorization_endpoint"])

        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(48)
        code_challenge = _b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
        issued_at = int(self._wall_clock())

        payload_bytes = json.dumps(
            {
                "state": state,
                "nonce": nonce,
                "code_verifier": code_verifier,
                "issued_at": issued_at,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig_b64 = _b64url_encode(
            hmac.new(
                self._state_signing_key(),
                payload_b64.encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        signed_cookie = f"{payload_b64}.{sig_b64}"

        query = urlencode(
            {
                "response_type": "code",
                "client_id": self._client_id,
                "redirect_uri": self._redirect_uri,
                "scope": self._scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        return f"{auth_endpoint}?{query}", signed_cookie

    def verify_state_cookie(
        self,
        cookie_value: str,
        expected_state: str,
        *,
        max_age_seconds: int = 300,
    ) -> dict[str, Any]:
        """Verify HMAC signature, TTL, and state match on the signed OIDC state cookie."""
        if (
            not isinstance(cookie_value, str)
            or not cookie_value.strip()
            or not isinstance(expected_state, str)
            or not expected_state.strip()
        ):
            raise AuthenticationError("Missing OIDC state cookie or state parameter")

        parts = cookie_value.strip().split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise AuthenticationError("Malformed OIDC state cookie")

        payload_b64, sig_b64 = parts
        expected_sig = _b64url_encode(
            hmac.new(
                self._state_signing_key(),
                payload_b64.encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        if not hmac.compare_digest(sig_b64, expected_sig):
            raise AuthenticationError("Invalid OIDC state cookie signature")

        try:
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthenticationError("Corrupt OIDC state cookie payload") from exc

        if not isinstance(payload, dict):
            raise AuthenticationError("Invalid OIDC state cookie structure")

        issued_at = payload.get("issued_at")
        if isinstance(issued_at, bool) or not isinstance(issued_at, int):
            raise AuthenticationError("OIDC state cookie missing issued_at")

        now = int(self._wall_clock())
        if issued_at > now + 60 or (now - issued_at) > max_age_seconds:
            raise AuthenticationError("OIDC state cookie has expired")

        state = payload.get("state")
        nonce = payload.get("nonce")
        code_verifier = payload.get("code_verifier")
        if (
            not isinstance(state, str)
            or not state
            or not isinstance(nonce, str)
            or not nonce
            or not isinstance(code_verifier, str)
            or not code_verifier
        ):
            raise AuthenticationError("OIDC state cookie missing required fields")

        if not hmac.compare_digest(state, expected_state.strip()):
            raise AuthenticationError("OIDC state mismatch")

        return {
            "state": state,
            "nonce": nonce,
            "code_verifier": code_verifier,
        }

    def _get_jwks_client(self, jwks_uri: str) -> _SafeJWKSClient:
        if self._jwks_client is None or self._jwks_uri != jwks_uri:
            self._jwks_uri = jwks_uri
            self._jwks_client = _SafeJWKSClient(
                jwks_uri,
                cache_ttl_seconds=300,
                allow_http=self._allow_http,
                async_transport=self._transport,
                monotonic_clock=self._monotonic_clock,
            )
        return self._jwks_client

    def _extract_roles(self, claims: dict[str, Any], policy: PolicyEngine) -> list[str]:
        raw_roles = claims.get(self._roles_claim)
        if isinstance(raw_roles, list):
            extracted = [r.strip() for r in raw_roles if isinstance(r, str) and r.strip()]
        elif isinstance(raw_roles, str):
            extracted = [part.strip() for part in raw_roles.split() if part.strip()]
        else:
            extracted = []

        mapped: list[str] = []
        if self._role_mapping is not None:
            for ext in extracted:
                mapped.extend(self._role_mapping.get(ext, []))
        else:
            mapped = extracted

        # Only an address the provider has verified proves who is signing in.
        email = claims.get("email")
        if claims.get("email_verified") is True and isinstance(email, str):
            mapped = [*mapped, *self._email_roles.get(email.strip().lower(), [])]

        allowed_policy_roles = policy.config.roles
        resolved: list[str] = []
        for role_name in mapped:
            if role_name in allowed_policy_roles and role_name not in resolved:
                resolved.append(role_name)
        return resolved

    async def exchange_code_and_verify_id_token(
        self,
        code: str,
        code_verifier: str,
        expected_nonce: str,
        *,
        policy: PolicyEngine,
    ) -> dict[str, Any]:
        """Exchange authorization code for tokens and strictly verify ID token claims."""
        if not code.strip() or not code_verifier.strip() or not expected_nonce.strip():
            raise AuthenticationError("Missing authorization code, PKCE verifier, or nonce")

        discovery = await self.get_discovery()
        token_endpoint = str(discovery["token_endpoint"])
        jwks_uri = str(discovery["jwks_uri"])

        client_kwargs: dict[str, Any] = {
            "follow_redirects": False,
            "timeout": 10.0,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        form_data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self._redirect_uri,
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "code_verifier": code_verifier,
        }

        try:
            async with (
                httpx.AsyncClient(**client_kwargs) as client,
                client.stream("POST", token_endpoint, data=form_data) as resp,
            ):
                if resp.status_code != 200:
                    raise AuthenticationError(
                        f"OIDC token exchange failed (HTTP {resp.status_code})"
                    )
                raw_bytes = await read_bounded_response(
                    resp, max_bytes=_MAX_OIDC_RESPONSE_BYTES, label="OIDC token response"
                )
        except AuthenticationError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            raise AuthenticationError(f"OIDC token exchange request failed: {exc}") from exc

        try:
            token_payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthenticationError(f"Invalid OIDC token response JSON: {exc}") from exc

        if not isinstance(token_payload, dict):
            raise AuthenticationError("OIDC token response must be a JSON object")

        id_token = token_payload.get("id_token")
        if not isinstance(id_token, str) or not id_token.strip():
            raise AuthenticationError("OIDC token response missing id_token")

        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError(f"Malformed OIDC id_token header: {exc}") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in _ASYMMETRIC_ALGORITHMS:
            raise AuthenticationError(f"Rejected OIDC id_token algorithm: {alg!r}")

        jwks_client = self._get_jwks_client(jwks_uri)
        signing_key = await jwks_client.aget_signing_key_from_jwt(id_token)
        jwk_alg = getattr(signing_key, "algorithm_name", None)
        if isinstance(jwk_alg, str) and jwk_alg != alg:
            raise AuthenticationError(
                f"OIDC JWK algorithm {jwk_alg!r} does not match token header {alg!r}"
            )

        try:
            claims = jwt.decode(
                id_token,
                signing_key.key,
                algorithms=[alg],
                issuer=self._issuer,
                audience=self._client_id,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("OIDC id_token has expired") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError(f"OIDC id_token verification failed: {exc}") from exc

        raw_nonce = claims.get("nonce")
        if not isinstance(raw_nonce, str) or not hmac.compare_digest(raw_nonce, expected_nonce):
            raise AuthenticationError("OIDC id_token nonce mismatch")

        raw_sub = claims.get("sub")
        if not isinstance(raw_sub, str):
            raise AuthenticationError("OIDC id_token missing valid 'sub' claim")
        try:
            sub = validate_bounded_identifier(raw_sub, MAX_SUB_LEN, "sub")
        except GuardrailError as exc:
            raise AuthenticationError(f"Invalid OIDC 'sub' claim: {exc.message}") from exc

        raw_email = claims.get("email")
        email: str | None = None
        if raw_email is not None:
            if not isinstance(raw_email, str):
                raise AuthenticationError("OIDC id_token 'email' claim must be a string")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_email):
                raise AuthenticationError("OIDC id_token 'email' contains control characters")
            cleaned_email = raw_email.strip()
            if len(cleaned_email) > MAX_EMAIL_LEN:
                raise AuthenticationError("OIDC id_token 'email' exceeds maximum length")
            email = cleaned_email or None

        raw_tenant = claims.get(self._tenant_claim)
        if not isinstance(raw_tenant, str) or not raw_tenant.strip():
            raw_tenant = self._default_tenant_id
        if not isinstance(raw_tenant, str) or not raw_tenant.strip():
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "OIDC id_token missing required tenant claim",
                status_code=403,
            )
        tenant_id = validate_bounded_identifier(raw_tenant, MAX_TENANT_ID_LEN, "tenant_id")

        roles = self._extract_roles(claims, policy)
        if not roles:
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "OIDC user has no authorized gateway roles",
                status_code=403,
            )

        return {
            "sub": sub,
            "email": email,
            "tenant_id": tenant_id,
            "roles": roles,
        }
