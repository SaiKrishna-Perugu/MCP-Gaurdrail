"""Small HTTPS client for outside services that use OAuth."""

import json
import re
from typing import Any, Protocol

import httpx

from apps.agent_worker.auth import AgentTokenProvider
from apps.shared.http_utils import read_bounded_response, validate_base_url

_MAX_RESPONSE_BYTES = 2_097_152
_TIMEOUT_SECONDS = 20.0


class ConnectorError(Exception):
    """A failed call, described without addresses, tokens, or message text."""


class TokenSource(Protocol):
    """Supplies access tokens."""

    async def get_token(self) -> str: ...

    async def force_refresh(self) -> str: ...


def client_credentials(
    *,
    client_id: str,
    client_secret: str,
    token_url: str,
    scope: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> TokenSource:
    """Sign in as the application itself."""
    return AgentTokenProvider(
        client_id=client_id,
        client_secret=client_secret,
        token_url=token_url,
        scope=scope,
        transport=transport,
    )


def required(value: str | None, setting: str) -> str:
    """Return a setting, or explain which one is missing."""
    cleaned = (value or "").strip()
    if not cleaned:
        raise ValueError(f"{setting} must be set when its connector is on")
    return cleaned


class OAuthApi:
    """Signs in, sends one request at a time, and signs in again if a token is refused."""

    def __init__(
        self,
        name: str,
        *,
        base_url: str,
        tokens: TokenSource,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._name = name
        self._base_url = validate_base_url(base_url)
        self._transport = transport
        self._tokens = tokens

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> bytes:
        """Return the reply, or raise ConnectorError."""
        try:
            token = await self._tokens.get_token()
            status, reply = await self._send(token, method, path, params, body)
            if status == 401:
                token = await self._tokens.force_refresh()
                status, reply = await self._send(token, method, path, params, body)
        except httpx.HTTPStatusError as exc:
            raise ConnectorError(
                f"{self._name} refused the sign-in (HTTP {exc.response.status_code})"
            ) from None
        except httpx.HTTPError as exc:
            raise ConnectorError(
                f"{self._name} could not be reached ({type(exc).__name__})"
            ) from None
        except ValueError as exc:
            raise ConnectorError(
                f"{self._name} sent an unexpected reply ({type(exc).__name__})"
            ) from None
        if not 200 <= status < 300:
            raise ConnectorError(f"{self._name} answered HTTP {status}{_error_code(reply)}")
        return reply

    async def _send(
        self,
        token: str,
        method: str,
        path: str,
        params: dict[str, str] | None,
        body: dict[str, Any] | None,
    ) -> tuple[int, bytes]:
        async with (
            httpx.AsyncClient(
                transport=self._transport, timeout=_TIMEOUT_SECONDS, follow_redirects=False
            ) as client,
            client.stream(
                method,
                self._base_url + path,
                params=params,
                json=body,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            ) as resp,
        ):
            return resp.status_code, await read_bounded_response(
                resp, max_bytes=_MAX_RESPONSE_BYTES, label=self._name
            )


def _error_code(reply: bytes) -> str:
    """Pick out Microsoft's error code or ServiceNow's short error message."""
    try:
        error = json.loads(reply)["error"]
        text = str(error.get("code") or error.get("message") or "")
    except (ValueError, KeyError, TypeError, AttributeError):
        return ""
    text = re.sub(r"[^\w .,-]", "", text)[:80]
    return f" ({text})" if text else ""
