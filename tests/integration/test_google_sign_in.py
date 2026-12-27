"""Google-style sign-in: verified email decides the role, and the public URL survives a proxy."""

import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from apps.gateway.app import create_gateway_app
from apps.gateway.oidc import OIDCClient
from apps.shared.config import GatewaySettings
from tests.conftest import TEST_JWT_SECRET, GatewayTestEnv, build_gateway_test_env

ISSUER = "https://accounts.google.com"
PUBLIC_ORIGIN = "https://gateway.example.com"
_EMAIL_ROLES = json.dumps({"Alice@Acme.io": ["approver"], "vera@acme.io": "viewer"})


def _settings(**overrides: Any) -> GatewaySettings:
    values: dict[str, Any] = {
        "ENVIRONMENT": "test",
        "JWT_SECRET": TEST_JWT_SECRET,
        "OIDC_ISSUER_URL": ISSUER,
        "OIDC_CLIENT_ID": "google-client",
        "OIDC_CLIENT_SECRET": "google-client-secret-at-least-32-chars",
        "OIDC_REDIRECT_URI": f"{PUBLIC_ORIGIN}/v1/auth/oidc/callback",
        "OIDC_DEFAULT_TENANT_ID": "default",
        "OIDC_EMAIL_ROLES_JSON": _EMAIL_ROLES,
        "OIDC_COOKIE_SECURE": False,
    }
    return GatewaySettings(**{**values, **overrides})


SignIn = Callable[[httpx.AsyncClient, dict[str, Any]], Any]


@asynccontextmanager
async def _google_env(
    monkeypatch: pytest.MonkeyPatch, **overrides: Any
) -> AsyncIterator[tuple[GatewayTestEnv, SignIn]]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    jwk = {
        **json.loads(RSAAlgorithm.to_jwk(key.public_key())),
        "kid": "google-1",
        "use": "sig",
        "alg": "RS256",
    }
    pending: dict[str, Any] = {}

    def _google(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/o/oauth2/v2/auth",
                    "token_endpoint": "https://oauth2.googleapis.com/token",
                    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
                },
            )
        if request.url.path == "/oauth2/v3/certs":
            return httpx.Response(200, json={"keys": [jwk]})
        if request.url.path == "/token":
            now = int(datetime.now(UTC).timestamp())
            claims = {
                "iss": ISSUER,
                "aud": "google-client",
                "sub": "110248495921238986420",
                "iat": now,
                "exp": now + 300,
                **pending,
            }
            token = jwt.encode(claims, pem, algorithm="RS256", headers={"kid": "google-1"})
            return httpx.Response(200, json={"id_token": token})
        return httpx.Response(404)

    real_from_settings = OIDCClient.from_settings
    monkeypatch.setattr(
        OIDCClient,
        "from_settings",
        staticmethod(
            lambda cfg, **kw: real_from_settings(cfg, transport=httpx.MockTransport(_google), **kw)
        ),
    )

    async def _sign_in(client: httpx.AsyncClient, identity: dict[str, Any]) -> httpx.Response:
        login = await client.get("/v1/auth/oidc/login", follow_redirects=False)
        assert login.status_code == 302
        query = parse_qs(urlsplit(login.headers["location"]).query)
        pending.clear()
        pending.update({"nonce": query["nonce"][0], **identity})
        return await client.get(
            f"/v1/auth/oidc/callback?code=c&state={query['state'][0]}", follow_redirects=False
        )

    async with build_gateway_test_env(settings_override=_settings(**overrides)) as env:
        yield env, _sign_in


def _proxied_client(env: GatewayTestEnv, host: str = "gateway.example.com") -> httpx.AsyncClient:
    """Reach the app as Cloud Run does: TLS ends at the proxy, so the app sees plain http."""
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=env.app), base_url=f"http://{host}", timeout=15.0
    )


async def test_listed_verified_email_gets_its_role(monkeypatch: pytest.MonkeyPatch) -> None:
    async with _google_env(monkeypatch) as (env, sign_in), _proxied_client(env) as client:
        resp = await sign_in(client, {"email": "alice@acme.io", "email_verified": True})
        assert resp.status_code == 302
        assert resp.headers["location"] == "/ui"
        me = (await client.get("/v1/auth/me")).json()
        assert me["roles"] == ["approver"]
        assert me["tenant_id"] == "default"


@pytest.mark.parametrize(
    "identity",
    [
        {"email": "mallory@acme.io", "email_verified": True},
        {"email": "alice@acme.io", "email_verified": False},
        {"email": "alice@acme.io", "email_verified": "true"},
        {"email": "alice@acme.io"},
        {"email_verified": True},
    ],
    ids=["not-listed", "unverified", "verified-as-text", "verified-missing", "no-email"],
)
async def test_unlisted_or_unverified_email_is_refused(
    monkeypatch: pytest.MonkeyPatch, identity: dict[str, Any]
) -> None:
    async with _google_env(monkeypatch) as (env, sign_in), _proxied_client(env) as client:
        resp = await sign_in(client, identity)
        assert resp.status_code == 403
        assert env.settings.OIDC_SESSION_COOKIE_NAME not in client.cookies


async def test_signed_in_browser_can_post_behind_a_tls_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _google_env(monkeypatch) as (env, sign_in), _proxied_client(env) as client:
        await sign_in(client, {"email": "alice@acme.io", "email_verified": True})
        url = "/v1/approvals/apr_missing/approve"
        headers = {"X-Requested-With": "mcp-guardrail-ui"}

        # 404 means the request passed the cross-site check and reached the approval lookup.
        same_site = await client.post(url, headers={**headers, "Origin": PUBLIC_ORIGIN})
        assert same_site.status_code == 404

        other_site = await client.post(url, headers={**headers, "Origin": "https://evil.example"})
        assert other_site.status_code == 403


async def test_viewer_cannot_approve(monkeypatch: pytest.MonkeyPatch) -> None:
    async with _google_env(monkeypatch) as (env, sign_in), _proxied_client(env) as client:
        await sign_in(client, {"email": "vera@acme.io", "email_verified": True})
        resp = await client.post(
            "/v1/approvals/apr_missing/approve",
            headers={"X-Requested-With": "mcp-guardrail-ui", "Origin": PUBLIC_ORIGIN},
        )
        assert resp.status_code == 403


async def test_login_from_the_other_url_moves_to_the_public_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _google_env(monkeypatch) as (env, _), _proxied_client(env, "alias.run.app") as c:
        moved = await c.get("/v1/auth/oidc/login", follow_redirects=False)
        assert moved.status_code == 302
        assert moved.headers["location"] == f"{PUBLIC_ORIGIN}/v1/auth/oidc/login?moved=1"
        assert "set-cookie" not in moved.headers

        # A proxy that rewrites Host must not cause an endless redirect.
        second = await c.get("/v1/auth/oidc/login?moved=1", follow_redirects=False)
        assert second.headers["location"].startswith(f"{ISSUER}/o/oauth2/v2/auth?")


@pytest.mark.parametrize(
    "raw",
    [
        "[]",
        '{"not-an-email": "viewer"}',
        '{"a@x.io": "viewer", "A@x.io": "admin"}',
        '{"a@x.io": []}',
    ],
)
def test_bad_email_role_list_stops_startup(raw: str) -> None:
    with pytest.raises(ValueError, match="OIDC_EMAIL_ROLES_JSON"):
        OIDCClient.from_settings(_settings(OIDC_EMAIL_ROLES_JSON=raw))


def test_unknown_role_in_email_list_stops_startup() -> None:
    with pytest.raises(ValueError, match="aprover"):
        create_gateway_app(settings=_settings(OIDC_EMAIL_ROLES_JSON='{"a@x.io": "aprover"}'))
