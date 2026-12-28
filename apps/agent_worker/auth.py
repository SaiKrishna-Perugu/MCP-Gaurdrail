"""Workload authentication provider supporting OAuth 2.0 client_credentials and static tokens."""

import asyncio
import json
import os
import time
from collections.abc import Callable
from typing import Any

import httpx

from apps.gateway.auth import create_access_token
from apps.shared.config import GatewaySettings
from apps.shared.connectors import enabled_connectors
from apps.shared.http_utils import read_bounded_response, validate_base_url

_MAX_TOKEN_RESPONSE_BYTES = 65_536


class AgentTokenProvider:
    """Thread/async-safe JWT provider with cached client_credentials exchange and auto-refresh."""

    def __init__(
        self,
        *,
        static_token: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        token_url: str | None = None,
        gateway_url: str | None = None,
        scope: str | None = None,
        environment: str = "production",
        transport: httpx.AsyncBaseTransport | None = None,
        asgi_app: Any | None = None,
        timeout_seconds: float = 10.0,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        cleaned_static = static_token.strip() if isinstance(static_token, str) else ""
        cleaned_id = client_id.strip() if isinstance(client_id, str) else ""
        cleaned_secret = client_secret if isinstance(client_secret, str) else ""

        self._lock = asyncio.Lock()
        self._clock = monotonic_clock
        self._transport = transport
        self._asgi_app = asgi_app
        self._timeout_seconds = timeout_seconds
        self._scope = scope

        self._static_token: str | None = None
        self._client_id: str | None = None
        self._client_secret: str | None = None
        self._token_url: str | None = None
        self._access_token: str | None = None
        self._expires_at_mono: float | None = None
        self._refresh_at_mono: float | None = None

        if cleaned_static:
            if cleaned_id or cleaned_secret.strip():
                raise ValueError("Cannot mix static_token with client_id/client_secret")
            self._static_token = cleaned_static
            return

        if not cleaned_id or not cleaned_secret.strip():
            raise ValueError(
                "AgentTokenProvider requires either static_token or client_id + client_secret"
            )

        raw_token_url = (
            token_url.strip()
            if isinstance(token_url, str) and token_url.strip()
            else (
                f"{gateway_url.rstrip('/')}/v1/auth/token"
                if isinstance(gateway_url, str) and gateway_url.strip()
                else ""
            )
        )
        if not raw_token_url:
            raise ValueError("token_url or gateway_url must be provided for client_credentials")

        allow_http = environment.strip().lower() != "production"
        self._token_url = validate_base_url(raw_token_url, allow_http=allow_http)
        self._client_id = cleaned_id
        self._client_secret = cleaned_secret

    @property
    def supports_refresh(self) -> bool:
        """Return True when tokens are obtained via client_credentials and can be refreshed."""
        return self._static_token is None

    @classmethod
    def from_settings(
        cls,
        settings: GatewaySettings,
        *,
        gateway_url: str,
        tenant_id: str = "default",
        role: str = "triage_agent",
        transport: httpx.AsyncBaseTransport | None = None,
        asgi_app: Any | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> "AgentTokenProvider":
        """Build an AgentTokenProvider from GatewaySettings and environment variables."""
        client_id = (settings.AGENT_CLIENT_ID or os.getenv("AGENT_CLIENT_ID") or "").strip()
        client_secret = settings.AGENT_CLIENT_SECRET or os.getenv("AGENT_CLIENT_SECRET") or ""
        has_id = bool(client_id)
        has_secret = bool(client_secret.strip())

        if has_id != has_secret:
            raise ValueError("Both AGENT_CLIENT_ID and AGENT_CLIENT_SECRET must be set together")

        if has_id and has_secret:
            explicit_url = (settings.AGENT_TOKEN_URL or os.getenv("AGENT_TOKEN_URL") or "").strip()
            token_url = explicit_url or f"{gateway_url.rstrip('/')}/v1/auth/token"
            return cls(
                client_id=client_id,
                client_secret=client_secret,
                token_url=token_url,
                environment=settings.ENVIRONMENT,
                transport=transport,
                asgi_app=asgi_app,
                monotonic_clock=monotonic_clock,
            )

        static_tok = (os.getenv("AGENT_JWT_TOKEN") or "").strip()
        if static_tok:
            return cls(static_token=static_tok)

        if settings.ENVIRONMENT.strip().lower() == "production":
            raise ValueError(
                "AGENT_JWT_TOKEN must be set in production; "
                "configure AGENT_CLIENT_ID/AGENT_CLIENT_SECRET or AGENT_JWT_TOKEN "
                "(workers must never mint tokens from JWT_SECRET)"
            )

        if not settings.JWT_SECRET:
            raise ValueError(
                "AGENT_JWT_TOKEN must be set "
                "(or JWT_SECRET for local development token minting only)"
            )

        dev_token = create_access_token(
            sub="triage-agent-cli",
            tenant_id=tenant_id,
            roles=[role, *(["connector"] if enabled_connectors(settings) else [])],
            secret=settings.JWT_SECRET,
            algorithm=settings.JWT_ALGORITHM,
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
        )
        return cls(static_token=dev_token)

    async def _fetch_token_locked(self) -> str:
        if not self._token_url or not self._client_id or not self._client_secret:
            raise ValueError("Client credentials are not configured")

        client_kwargs: dict[str, Any] = {
            "follow_redirects": False,
            "timeout": self._timeout_seconds,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        elif self._asgi_app is not None:
            client_kwargs["transport"] = httpx.ASGITransport(app=self._asgi_app)

        form_data = {
            "grant_type": "client_credentials",
            "client_id": self._client_id,
            "client_secret": self._client_secret,
        }
        if self._scope:
            form_data["scope"] = self._scope
        async with (
            httpx.AsyncClient(**client_kwargs) as client,
            client.stream("POST", self._token_url, data=form_data) as resp,
        ):
            resp.raise_for_status()
            raw_bytes = await read_bounded_response(
                resp, max_bytes=_MAX_TOKEN_RESPONSE_BYTES, label="workload token response"
            )

        payload = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Workload token response must be a JSON object")

        access_token = payload.get("access_token")
        if not isinstance(access_token, str) or not access_token.strip():
            raise ValueError("Workload token response missing valid access_token")

        raw_expires_in = payload.get("expires_in")
        if (
            isinstance(raw_expires_in, bool)
            or not isinstance(raw_expires_in, (int, float))
            or raw_expires_in <= 0
        ):
            raise ValueError("Workload token response missing positive numeric expires_in")

        ttl = float(raw_expires_in)
        lead = min(60.0, ttl / 2.0)
        now = self._clock()
        self._access_token = access_token.strip()
        self._expires_at_mono = now + ttl
        self._refresh_at_mono = now + max(0.0, ttl - lead)
        return self._access_token

    async def get_token(self) -> str:
        """Return a valid cached access token, refreshing before expiry if needed."""
        if self._static_token is not None:
            return self._static_token

        async with self._lock:
            now = self._clock()
            if (
                self._access_token is not None
                and self._refresh_at_mono is not None
                and now < self._refresh_at_mono
            ):
                return self._access_token
            return await self._fetch_token_locked()

    async def force_refresh(self) -> str:
        """Force an immediate client_credentials token refresh (no-op for static tokens)."""
        if self._static_token is not None:
            return self._static_token

        async with self._lock:
            return await self._fetch_token_locked()
