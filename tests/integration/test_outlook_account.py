"""Sending email from a personal Outlook.com account, against a stand-in for Microsoft."""

import base64
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from apps.agent_worker import outlook_account
from apps.agent_worker.connectors import check
from apps.agent_worker.oauth_api import ConnectorError
from apps.agent_worker.outlook_account import OutlookSignIn, sign_in
from apps.shared.config import GatewaySettings
from tests.conftest import TEST_JWT_SECRET

SENDER = "assistant@outlook.example"
LOGIN = "https://login.microsoftonline.com/consumers/oauth2/v2.0"


def _settings(**overrides: Any) -> GatewaySettings:
    values: dict[str, Any] = {
        "ENVIRONMENT": "test",
        "JWT_SECRET": TEST_JWT_SECRET,
        "CONNECTORS": "email",
        "GRAPH_PERSONAL_ACCOUNT": True,
        "GRAPH_TENANT_ID": None,
        "GRAPH_CLIENT_ID": "app-1",
        "GRAPH_CLIENT_SECRET": None,
        "GRAPH_SENDER": SENDER,
        "EMAIL_RECIPIENTS": "me@example.com",
    }
    return GatewaySettings(**{**values, **overrides})


class Microsoft:
    """Approves a sign-in after two polls and hands out numbered tokens."""

    def __init__(self) -> None:
        self.account = SENDER
        self.polls = ["authorization_pending", "slow_down"]
        self.ended = False
        self.refuse_mail_once = False
        self.renewals: list[str] = []
        self.mails: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://graph.microsoft.com/v1.0/me/sendMail":
            assert request.headers["Authorization"] == f"Bearer access-{len(self.renewals)}"
            if self.refuse_mail_once:
                self.refuse_mail_once = False
                return httpx.Response(401, json={})
            self.mails.append(json.loads(request.content))
            return httpx.Response(202)
        form = {key: value[0] for key, value in parse_qs(request.content.decode()).items()}
        assert form["client_id"] == "app-1"
        assert "client_secret" not in form
        if url == f"{LOGIN}/devicecode":
            assert "https://graph.microsoft.com/Mail.Send" in form["scope"]
            return httpx.Response(
                200,
                json={
                    "device_code": "device-secret",
                    "user_code": "ABCD1234",
                    "verification_uri": "https://microsoft.com/devicelogin",
                    "expires_in": 900,
                    "interval": 5,
                },
            )
        assert url == f"{LOGIN}/token"
        if form["grant_type"] == "refresh_token":
            if self.ended:
                return httpx.Response(400, json={"error": "invalid_grant"})
            self.renewals.append(form["refresh_token"])
            number = len(self.renewals)
            return httpx.Response(
                200,
                json={
                    "access_token": f"access-{number}",
                    "expires_in": 3600,
                    "refresh_token": f"refresh-{number}",
                },
            )
        assert form["device_code"] == "device-secret"
        if self.polls:
            return httpx.Response(400, json={"error": self.polls.pop(0)})
        claims = base64.urlsafe_b64encode(json.dumps({"preferred_username": self.account}).encode())
        return httpx.Response(
            200,
            json={
                "access_token": "first",
                "expires_in": 3600,
                "refresh_token": "refresh-0",
                "id_token": f"head.{claims.decode().rstrip('=')}.signature",
            },
        )


@pytest.fixture
def saved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "home" / "outlook-sign-in.json"
    monkeypatch.setattr(outlook_account, "SIGN_IN_FILE", path)
    return path


async def _sign_in(microsoft: Microsoft, **overrides: Any) -> list[float]:
    waits: list[float] = []

    async def _sleep(seconds: float) -> None:
        waits.append(seconds)

    await sign_in(_settings(**overrides), transport=httpx.MockTransport(microsoft), sleep=_sleep)
    return waits


async def test_sign_in_once_then_send(saved: Path, capsys: pytest.CaptureFixture[str]) -> None:
    microsoft = Microsoft()
    assert await _sign_in(microsoft) == [5, 5, 10]
    assert await check(_settings(), transport=httpx.MockTransport(microsoft)) is True
    assert [mail["message"]["toRecipients"] for mail in microsoft.mails] == [
        [{"emailAddress": {"address": "me@example.com"}}]
    ]
    assert json.loads(saved.read_text()) == {"client_id": "app-1", "refresh_token": "refresh-1"}
    printed = capsys.readouterr().out
    assert "ABCD1234" in printed and SENDER in printed
    assert not any(secret in printed for secret in ("device-secret", "refresh-", "access-"))


async def test_token_is_reused_until_it_is_old_or_refused(saved: Path) -> None:
    microsoft, now = Microsoft(), 0.0
    await _sign_in(microsoft)
    tokens = OutlookSignIn(
        "app-1", transport=httpx.MockTransport(microsoft), monotonic_clock=lambda: now
    )
    assert [await tokens.get_token(), await tokens.get_token()] == ["access-1", "access-1"]
    now = 3541.0
    assert await tokens.get_token() == "access-2"
    assert await tokens.force_refresh() == "access-3"
    assert microsoft.renewals == ["refresh-0", "refresh-1", "refresh-2"]


async def test_refused_token_is_replaced_before_sending(saved: Path) -> None:
    microsoft = Microsoft()
    await _sign_in(microsoft)
    microsoft.refuse_mail_once = True
    assert await check(_settings(), transport=httpx.MockTransport(microsoft)) is True
    assert len(microsoft.mails) == 1


async def test_wrong_account_is_not_saved(saved: Path) -> None:
    microsoft = Microsoft()
    microsoft.account = "someone@else.example"
    with pytest.raises(ConnectorError, match=r"signed in as someone@else\.example"):
        await _sign_in(microsoft)
    assert not saved.exists()


@pytest.mark.parametrize(
    ("polls", "message"),
    [
        (["authorization_declined"], "authorization_declined"),
        (["authorization_pending"] * 200, "code expired"),
    ],
)
async def test_unfinished_sign_in_is_explained(saved: Path, polls: list[str], message: str) -> None:
    microsoft = Microsoft()
    microsoft.polls = polls
    with pytest.raises(ConnectorError, match=message):
        await _sign_in(microsoft)
    assert not saved.exists()


async def test_missing_or_ended_sign_in_says_what_to_run(
    saved: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    microsoft = Microsoft()
    transport = httpx.MockTransport(microsoft)
    assert await check(_settings(), transport=transport) is False
    assert "Nobody has signed in to Outlook yet" in capsys.readouterr().out
    await _sign_in(microsoft)
    assert await check(_settings(GRAPH_CLIENT_ID="app-2"), transport=transport) is False
    microsoft.ended = True
    assert await check(_settings(), transport=transport) is False
    printed = capsys.readouterr().out
    assert "sign-in has ended. Run: python -m apps.agent_worker.outlook_account" in printed
    assert microsoft.mails == []


async def test_app_that_is_not_ready_is_explained(saved: Path) -> None:
    def _refuse(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            json={
                "error": "invalid_client",
                "error_description": "AADSTS70002: private detail",
            },
        )

    with pytest.raises(ConnectorError, match=r"invalid_client AADSTS70002\).*public") as caught:
        await sign_in(_settings(), transport=httpx.MockTransport(_refuse))
    assert "private detail" not in str(caught.value)
