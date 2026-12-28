"""Sign in to a personal Outlook.com account once, and keep that sign-in working.

Personal accounts cannot use a client secret, so a person approves the app in a browser. Run
`python -m apps.agent_worker.outlook_account` to do that. This suits tests and demos.
"""

import asyncio
import base64
import json
import os
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx

from apps.agent_worker.oauth_api import ConnectorError, required
from apps.shared.config import GatewaySettings, get_settings
from apps.shared.http_utils import read_bounded_response
from apps.shared.telemetry import get_logger

logger = get_logger(__name__)

SIGN_IN_FILE = Path.home() / ".mcp-guardrail" / "outlook-sign-in.json"

_AUTHORITY = "https://login.microsoftonline.com/consumers/oauth2/v2.0"
_MAIL_SCOPE = "https://graph.microsoft.com/Mail.Send"
_COMMAND = "python -m apps.agent_worker.outlook_account"
_MAX_REPLY_BYTES = 65_536


class OutlookSignIn:
    """Swaps the saved sign-in for short-lived access tokens."""

    def __init__(
        self,
        client_id: str,
        *,
        path: Path | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._client_id = client_id
        self._path = path or SIGN_IN_FILE
        self._transport = transport
        self._clock = monotonic_clock
        self._lock = asyncio.Lock()
        self._token = ""
        self._renew_at = float("-inf")

    async def get_token(self) -> str:
        """Return an access token, renewing it shortly before it expires."""
        async with self._lock:
            return self._token if self._clock() < self._renew_at else await self._renew()

    async def force_refresh(self) -> str:
        """Replace a token that Microsoft refused."""
        async with self._lock:
            return await self._renew()

    async def _renew(self) -> str:
        status, reply = await _post(
            "token",
            {
                "grant_type": "refresh_token",
                "client_id": self._client_id,
                "refresh_token": self._saved_token(),
                "scope": f"{_MAIL_SCOPE} offline_access",
            },
            self._transport,
        )
        if status == 400 and reply.get("error") in ("invalid_grant", "interaction_required"):
            raise ConnectorError(f"The Outlook sign-in has ended. Run: {_COMMAND}")
        if status != 200:
            raise ConnectorError(f"Microsoft refused the Outlook sign-in (HTTP {status})")
        token, lifetime = reply.get("access_token"), reply.get("expires_in")
        if not isinstance(token, str) or not token or not isinstance(lifetime, int):
            raise ConnectorError("Microsoft sent an unexpected sign-in reply")
        # Microsoft sends a new refresh token each time. Keeping the newest keeps us signed in.
        if isinstance(reply.get("refresh_token"), str):
            try:
                _save(self._path, self._client_id, reply["refresh_token"])
            except OSError as exc:
                logger.warning("outlook_sign_in_not_saved", error=type(exc).__name__)
        self._token = token
        self._renew_at = self._clock() + lifetime - min(60.0, lifetime / 2)
        return token

    def _saved_token(self) -> str:
        try:
            saved = json.loads(self._path.read_text(encoding="utf-8"))
            if saved["client_id"] == self._client_id:
                return str(saved["refresh_token"])
        except (OSError, ValueError, KeyError, TypeError):
            pass
        raise ConnectorError(f"Nobody has signed in to Outlook yet. Run: {_COMMAND}")


async def sign_in(
    settings: GatewaySettings,
    *,
    path: Path | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> None:
    """Show a code, wait for the person to approve it, and save the sign-in."""
    client_id = required(settings.GRAPH_CLIENT_ID, "GRAPH_CLIENT_ID")
    sender = required(settings.GRAPH_SENDER, "GRAPH_SENDER")
    status, start = await _post(
        "devicecode",
        {"client_id": client_id, "scope": f"{_MAIL_SCOPE} offline_access openid profile"},
        transport,
    )
    if status != 200:
        raise ConnectorError(
            f"Microsoft did not start the sign-in (HTTP {status}{_reason(start)}). Check "
            "GRAPH_CLIENT_ID, and that the app allows personal accounts and public client flows"
        )
    try:
        page, code = str(start["verification_uri"]), str(start["user_code"])
        device_code, wait = str(start["device_code"]), float(start.get("interval", 5))
        tries = int(float(start["expires_in"]) / max(wait, 1.0))
    except (KeyError, TypeError, ValueError):
        raise ConnectorError("Microsoft sent an unexpected sign-in reply") from None
    print(f"Open {page} and enter the code {code}\nSign in as {sender}.", flush=True)

    for _ in range(tries):
        await sleep(wait)
        status, reply = await _post(
            "token",
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": client_id,
                "device_code": device_code,
            },
            transport,
        )
        if status == 200:
            break
        if reply.get("error") == "slow_down":
            wait += 5
        elif reply.get("error") != "authorization_pending":
            raise ConnectorError(f"The sign-in did not finish (HTTP {status}{_reason(reply)})")
    else:
        raise ConnectorError("The code expired. Run the command again")

    account = _account(reply.get("id_token"))
    if account.lower() != sender.lower():
        raise ConnectorError(
            f"You signed in as {account or 'an unknown account'}, but GRAPH_SENDER is {sender}. "
            "Nothing was saved"
        )
    if not isinstance(reply.get("refresh_token"), str):
        raise ConnectorError("Microsoft did not allow the sign-in to be kept")
    _save(path or SIGN_IN_FILE, client_id, reply["refresh_token"])
    print("Signed in. The agent can now send email from this account.")


async def _post(
    endpoint: str, form: dict[str, str], transport: httpx.AsyncBaseTransport | None
) -> tuple[int, dict[str, Any]]:
    try:
        async with (
            httpx.AsyncClient(transport=transport, timeout=20.0, follow_redirects=False) as client,
            client.stream("POST", f"{_AUTHORITY}/{endpoint}", data=form) as resp,
        ):
            raw = await read_bounded_response(
                resp, max_bytes=_MAX_REPLY_BYTES, label="Microsoft sign-in"
            )
            reply = json.loads(raw)
    except httpx.HTTPError as exc:
        raise ConnectorError(
            f"Microsoft sign-in could not be reached ({type(exc).__name__})"
        ) from None
    except ValueError:
        raise ConnectorError("Microsoft sent an unexpected sign-in reply") from None
    return resp.status_code, reply if isinstance(reply, dict) else {}


def _reason(reply: dict[str, Any]) -> str:
    """Microsoft's error name and number, without the rest of its message."""
    number = str(reply.get("error_description", "")).partition(":")[0]
    parts = [str(reply.get("error", ""))[:40], number if number.startswith("AADSTS") else ""]
    text = " ".join(part for part in parts if part)
    return f", {text}" if text else ""


def _account(id_token: Any) -> str:
    """Read the account name. The token came straight from Microsoft over HTTPS."""
    try:
        part = str(id_token).split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return str(claims.get("preferred_username") or claims.get("email") or "")
    except (IndexError, ValueError, AttributeError):
        return ""


def _save(path: Path, client_id: str, refresh_token: str) -> None:
    """Replace the file in one step, readable only by this user where the system supports it."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    draft = path.with_suffix(".tmp")
    draft.unlink(missing_ok=True)
    with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
        json.dump({"client_id": client_id, "refresh_token": refresh_token}, file)
    draft.replace(path)


def main() -> int:
    """Run the sign-in and explain a failure in one line."""
    try:
        asyncio.run(sign_in(get_settings()))
    except (ConnectorError, ValueError) as exc:
        print(f"Not signed in. {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
