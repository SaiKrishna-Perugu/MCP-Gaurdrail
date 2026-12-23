"""Integration and security tests for Phase B (Workstream 2.2): OIDC, TTL, revocation, tokens."""

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from apps.agent_worker.auth import AgentTokenProvider
from apps.agent_worker.mcp_client import McpGatewayClient
from apps.gateway.auth import (
    AuthenticationError,
    JWTAuthenticator,
    load_workload_clients,
    mint_signed_token,
)
from apps.gateway.oidc import OIDCClient
from apps.gateway.policy import PolicyEngine
from apps.shared.config import GatewaySettings
from apps.shared.contracts import ErrorCode, GuardrailError
from apps.shared.db.repositories import AuditRepo, TokenRevocationRepo
from tests.conftest import TEST_JWT_SECRET, build_gateway_test_env, mint_jwt


def _generate_rsa_3072() -> tuple[str, str]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return priv_pem, pub_pem


async def test_max_token_ttl_and_mint_signed_token() -> None:
    now = int(datetime.now(UTC).timestamp())
    auth = JWTAuthenticator(
        secret=TEST_JWT_SECRET,
        algorithm="HS256",
        max_token_ttl_seconds=900,
    )

    ok_tok = mint_jwt(expires_delta_seconds=900)
    principal = await auth.averify_token(ok_tok)
    assert principal.token_exp is not None

    # Missing iat -> 401
    no_iat_tok = jwt.encode(
        {
            "sub": "u1",
            "tenant_id": "default",
            "roles": ["viewer"],
            "jti": "jti-no-iat",
            "iss": "mcp-guardrail",
            "aud": "mcp-guardrail-gateway",
            "exp": now + 300,
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError):
        await auth.averify_token(no_iat_tok)

    # Boolean iat -> 401
    bool_iat_tok = jwt.encode(
        {
            "sub": "u1",
            "tenant_id": "default",
            "roles": ["viewer"],
            "jti": "jti-bool-iat",
            "iss": "mcp-guardrail",
            "aud": "mcp-guardrail-gateway",
            "iat": True,
            "exp": now + 300,
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError):
        await auth.averify_token(bool_iat_tok)

    # iat > exp -> 401
    bad_order_tok = jwt.encode(
        {
            "sub": "u1",
            "tenant_id": "default",
            "roles": ["viewer"],
            "jti": "jti-bad-order",
            "iss": "mcp-guardrail",
            "aud": "mcp-guardrail-gateway",
            "iat": now + 600,
            "exp": now + 300,
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError):
        await auth.averify_token(bad_order_tok)

    # Excess (exp - iat) -> 401
    long_tok = mint_jwt(expires_delta_seconds=3600)
    with pytest.raises(AuthenticationError, match="JWT token TTL exceeds maximum allowed lifetime"):
        await auth.averify_token(long_tok)

    # Backdated iat with exp > iat + max_ttl -> 401
    future_tok = jwt.encode(
        {
            "sub": "u1",
            "tenant_id": "default",
            "roles": ["viewer"],
            "jti": "jti-far-exp",
            "iss": "mcp-guardrail",
            "aud": "mcp-guardrail-gateway",
            "iat": now - 10,
            "exp": now + 901,
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError, match="JWT token TTL exceeds maximum allowed lifetime"):
        await auth.averify_token(future_tok)

    # mint_signed_token HS256 & RS256 + fail fast without key
    hs_settings = GatewaySettings(ENVIRONMENT="test", JWT_SECRET=TEST_JWT_SECRET)
    minted_hs = mint_signed_token(
        hs_settings,
        sub="oidc-u1",
        tenant_id="tenant-a",
        roles=["approver"],
        ttl_seconds=600,
        email="u1@example.com",
    )
    p_hs = await auth.averify_token(minted_hs)
    assert p_hs.sub == "oidc-u1"
    assert p_hs.email == "u1@example.com"

    priv_pem, pub_pem = _generate_rsa_3072()
    rs_settings = GatewaySettings(
        ENVIRONMENT="test",
        JWT_ALGORITHM="RS256",
        JWT_PRIVATE_KEY=priv_pem,
        JWT_PUBLIC_KEY=pub_pem,
    )
    minted_rs = mint_signed_token(
        rs_settings,
        sub="oidc-rs",
        tenant_id="default",
        roles=["viewer"],
        ttl_seconds=300,
    )
    rs_auth = JWTAuthenticator(algorithm="RS256", public_key=pub_pem, max_token_ttl_seconds=900)
    assert (await rs_auth.averify_token(minted_rs)).sub == "oidc-rs"

    missing_key_settings = GatewaySettings(ENVIRONMENT="test", JWT_ALGORITHM="RS256")
    with pytest.raises(ValueError, match="JWT_PRIVATE_KEY"):
        mint_signed_token(
            missing_key_settings,
            sub="u",
            tenant_id="default",
            roles=["viewer"],
            ttl_seconds=300,
        )


async def test_jti_revocation_fail_closed_and_endpoints() -> None:
    async def _broken_checker(_jti: str) -> bool:
        raise RuntimeError("DB unreachable")

    fail_closed_auth = JWTAuthenticator(
        secret=TEST_JWT_SECRET,
        revocation_checker=_broken_checker,
    )
    tok = mint_jwt(role="viewer", sub="v-broken")
    with pytest.raises(AuthenticationError, match="Unable to verify token revocation status"):
        await fail_closed_auth.averify_token(tok)

    async with build_gateway_test_env() as env:
        viewer_tok = env.mint_jwt(role="viewer", sub="viewer-1", jti="jti-viewer-1")
        other_viewer_tok = env.mint_jwt(role="viewer", sub="viewer-2", jti="jti-viewer-2")
        admin_tok = env.mint_jwt(role="admin", sub="admin-1", jti="jti-admin-1")
        triage_tok = env.mint_jwt(role="triage_agent", sub="triage-1", jti="jti-triage-1")

        async with env.http_client() as client:
            # Viewer cannot revoke another jti or list revoked tokens
            r_forbid_rev = await client.post(
                "/v1/auth/revoke",
                headers={"Authorization": f"Bearer {viewer_tok}"},
                json={"jti": "jti-other"},
            )
            assert r_forbid_rev.status_code == 403

            r_forbid_list = await client.get(
                "/v1/auth/revoked",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
            assert r_forbid_list.status_code == 403

            # Viewer CAN self-revoke
            r_self = await client.post(
                "/v1/auth/revoke",
                headers={"Authorization": f"Bearer {viewer_tok}"},
                json={"reason": "user rotated session"},
            )
            assert r_self.status_code == 200
            assert r_self.json()["jti"] == "jti-viewer-1"

            # Revoked token rejected on Control Plane
            r_after = await client.get(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
            assert r_after.status_code == 401
            assert "revoked" in r_after.json()["error"]["message"].lower()

            # Admin revokes triage_agent jti and lists revoked tokens
            r_admin_rev = await client.post(
                "/v1/auth/revoke",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"jti": "jti-triage-1", "reason": "compromised agent"},
            )
            assert r_admin_rev.status_code == 200

            r_list = await client.get(
                "/v1/auth/revoked",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert r_list.status_code == 200
            jtis = {item["jti"] for item in r_list.json()}
            assert {"jti-viewer-1", "jti-triage-1"} <= jtis

            # Revoked triage_agent token rejected on /mcp as well
            r_mcp = await client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {triage_tok}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert r_mcp.status_code == 401

            # Non-revoked viewer still works
            assert (
                await client.get(
                    "/v1/incidents",
                    headers={"Authorization": f"Bearer {other_viewer_tok}"},
                )
            ).status_code == 200

        async with env.session_factory() as session:
            events = await AuditRepo(session).list_events("default", limit=20)
            assert sum(1 for ev in events if ev.event_type == "token_revoked") == 2


async def test_oidc_client_validation_pkce_discovery_and_id_token_checks() -> None:
    # Partial configuration rejected
    partial_cfg = GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        OIDC_ISSUER_URL="https://idp.example.com",
        OIDC_CLIENT_ID="client-1",
    )
    with pytest.raises(ValueError, match="Partial OIDC"):
        OIDCClient.from_settings(partial_cfg)

    # HTTP blocked in production
    prod_http_cfg = GatewaySettings(
        ENVIRONMENT="production",
        JWT_SECRET="prod-jwt-secret-key-at-least-32-bytes!!",
        OIDC_ISSUER_URL="http://idp.example.com",
        OIDC_CLIENT_ID="client-1",
        OIDC_CLIENT_SECRET="prod-oidc-client-secret-at-least-32-chars",
        OIDC_REDIRECT_URI="https://gw.example.com/v1/auth/oidc/callback",
    )
    with pytest.raises(ValueError, match="Unsupported URL scheme"):
        OIDCClient.from_settings(prod_http_cfg)

    priv_pem, pub_pem = _generate_rsa_3072()
    rsa_alg = RSAAlgorithm(RSAAlgorithm.SHA256)
    jwk = {
        **json.loads(RSAAlgorithm.to_jwk(rsa_alg.prepare_key(pub_pem))),
        "kid": "oidc-k1",
        "use": "sig",
        "alg": "RS256",
    }

    mono = [100.0]
    wall = [1_700_000_000.0]
    discovery_hits = [0]
    state_holder: dict[str, Any] = {"issuer": "https://idp.example.com", "id_token": ""}

    def _idp_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            discovery_hits[0] += 1
            return httpx.Response(
                200,
                json={
                    "issuer": state_holder["issuer"],
                    "authorization_endpoint": "https://idp.example.com/authorize",
                    "token_endpoint": "https://idp.example.com/token",
                    "jwks_uri": "https://idp.example.com/jwks",
                },
            )
        if request.url.path == "/jwks":
            return httpx.Response(200, json={"keys": [jwk]})
        if request.url.path == "/token":
            return httpx.Response(200, json={"id_token": state_holder["id_token"]})
        return httpx.Response(404)

    oidc = OIDCClient(
        issuer_url="https://idp.example.com",
        client_id="gw-client",
        client_secret="oidc-test-client-secret-at-least-32-chars",
        redirect_uri="https://gw.example.com/v1/auth/oidc/callback",
        role_mapping={"idp-approvers": ["approver"], "idp-viewers": ["viewer"]},
        environment="production",
        transport=httpx.MockTransport(_idp_handler),
        monotonic_clock=lambda: mono[0],
        wall_clock=lambda: wall[0],
    )

    # Discovery caching + PKCE S256 redirect
    auth_url, state_cookie = await oidc.build_authorization_redirect()
    await oidc.get_discovery()
    assert discovery_hits[0] == 1
    mono[0] += 301.0
    await oidc.get_discovery()
    assert discovery_hits[0] == 2

    parsed = urlsplit(auth_url)
    qs = parse_qs(parsed.query)
    assert qs["code_challenge_method"] == ["S256"]
    expected_state = qs["state"][0]
    expected_nonce = qs["nonce"][0]

    verified_state = oidc.verify_state_cookie(state_cookie, expected_state)
    expected_challenge = (
        base64.urlsafe_b64encode(
            hashlib.sha256(verified_state["code_verifier"].encode("ascii")).digest()
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    assert qs["code_challenge"][0] == expected_challenge

    # Tampered / mismatched / expired state cookie rejected
    with pytest.raises(AuthenticationError):
        oidc.verify_state_cookie(state_cookie + "tamper", expected_state)
    with pytest.raises(AuthenticationError):
        oidc.verify_state_cookie(state_cookie, "wrong-state")
    wall[0] += 301.0
    with pytest.raises(AuthenticationError, match="expired"):
        oidc.verify_state_cookie(state_cookie, expected_state)
    wall[0] -= 301.0

    policy = PolicyEngine.from_yaml_file("policies/rbac.yaml")
    now = int(datetime.now(UTC).timestamp())

    # Valid RS256 ID token -> mapped role & tenant extracted
    state_holder["id_token"] = jwt.encode(
        {
            "iss": "https://idp.example.com",
            "aud": "gw-client",
            "sub": "alice",
            "email": "alice@acme.io",
            "tenant_id": "tenant-1",
            "roles": ["idp-approvers", "unknown-idp-group"],
            "nonce": expected_nonce,
            "iat": now,
            "exp": now + 300,
        },
        priv_pem,
        algorithm="RS256",
        headers={"kid": "oidc-k1"},
    )
    identity = await oidc.exchange_code_and_verify_id_token(
        "auth-code-1",
        verified_state["code_verifier"],
        expected_nonce,
        policy=policy,
    )
    assert identity == {
        "sub": "alice",
        "email": "alice@acme.io",
        "tenant_id": "tenant-1",
        "roles": ["approver"],
    }

    # Wrong nonce -> 401
    with pytest.raises(AuthenticationError, match="nonce"):
        await oidc.exchange_code_and_verify_id_token(
            "auth-code-1",
            verified_state["code_verifier"],
            "wrong-nonce",
            policy=policy,
        )

    # Missing tenant claim without default -> 403 FORBIDDEN
    state_holder["id_token"] = jwt.encode(
        {
            "iss": "https://idp.example.com",
            "aud": "gw-client",
            "sub": "alice",
            "roles": ["idp-approvers"],
            "nonce": expected_nonce,
            "iat": now,
            "exp": now + 300,
        },
        priv_pem,
        algorithm="RS256",
        headers={"kid": "oidc-k1"},
    )
    with pytest.raises(GuardrailError) as exc_tenant:
        await oidc.exchange_code_and_verify_id_token(
            "auth-code-1",
            verified_state["code_verifier"],
            expected_nonce,
            policy=policy,
        )
    assert exc_tenant.value.code == ErrorCode.FORBIDDEN
    assert exc_tenant.value.status_code == 403

    # Empty mapped roles -> 403 FORBIDDEN
    state_holder["id_token"] = jwt.encode(
        {
            "iss": "https://idp.example.com",
            "aud": "gw-client",
            "sub": "alice",
            "tenant_id": "tenant-1",
            "roles": ["unmapped-group"],
            "nonce": expected_nonce,
            "iat": now,
            "exp": now + 300,
        },
        priv_pem,
        algorithm="RS256",
        headers={"kid": "oidc-k1"},
    )
    with pytest.raises(GuardrailError) as exc_roles:
        await oidc.exchange_code_and_verify_id_token(
            "auth-code-1",
            verified_state["code_verifier"],
            expected_nonce,
            policy=policy,
        )
    assert exc_roles.value.code == ErrorCode.FORBIDDEN
    assert exc_roles.value.status_code == 403

    # Issuer mismatch in discovery fails closed
    mono[0] += 400.0
    state_holder["issuer"] = "https://evil-idp.example.com"
    with pytest.raises(AuthenticationError, match="issuer mismatch"):
        await oidc.get_discovery()


async def test_oidc_end_to_end_gateway_cookies_csrf_and_mcp_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv_pem, pub_pem = _generate_rsa_3072()
    rsa_alg = RSAAlgorithm(RSAAlgorithm.SHA256)
    jwk = {
        **json.loads(RSAAlgorithm.to_jwk(rsa_alg.prepare_key(pub_pem))),
        "kid": "idp-e2e-1",
        "use": "sig",
        "alg": "RS256",
    }
    captured_nonce: list[str] = []

    def _idp_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "http://idp.local",
                    "authorization_endpoint": "http://idp.local/authorize",
                    "token_endpoint": "http://idp.local/token",
                    "jwks_uri": "http://idp.local/jwks",
                },
            )
        if request.url.path == "/jwks":
            return httpx.Response(200, json={"keys": [jwk]})
        if request.url.path == "/token":
            now = int(datetime.now(UTC).timestamp())
            id_tok = jwt.encode(
                {
                    "iss": "http://idp.local",
                    "aud": "gw-e2e-client",
                    "sub": "sso-operator",
                    "email": "sso-operator@acme.io",
                    "tenant_id": "default",
                    "roles": ["approver", "intake"],
                    "nonce": captured_nonce[-1],
                    "iat": now,
                    "exp": now + 300,
                },
                priv_pem,
                algorithm="RS256",
                headers={"kid": "idp-e2e-1"},
            )
            return httpx.Response(200, json={"id_token": id_tok})
        return httpx.Response(404)

    settings_override = GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        OIDC_ISSUER_URL="http://idp.local",
        OIDC_CLIENT_ID="gw-e2e-client",
        OIDC_CLIENT_SECRET="e2e-oidc-client-secret-at-least-32-chars",
        OIDC_REDIRECT_URI="http://testserver/v1/auth/oidc/callback",
        OIDC_SESSION_TTL_SECONDS=1200,
        MAX_TOKEN_TTL_SECONDS=900,
    )

    real_from_settings = OIDCClient.from_settings

    def _from_settings_with_mock(cfg: GatewaySettings, **kwargs: Any) -> OIDCClient | None:
        return real_from_settings(cfg, transport=httpx.MockTransport(_idp_handler), **kwargs)

    monkeypatch.setattr(OIDCClient, "from_settings", staticmethod(_from_settings_with_mock))

    async with build_gateway_test_env(settings_override=settings_override) as env:
        async with env.http_client() as client:
            cfg_resp = await client.get("/v1/auth/config")
            assert cfg_resp.status_code == 200
            assert cfg_resp.json() == {
                "oidc_enabled": True,
                "login_url": "/v1/auth/oidc/login",
                "max_token_ttl_seconds": 900,
            }

            login_resp = await client.get("/v1/auth/oidc/login", follow_redirects=False)
            assert login_resp.status_code == 302
            loc = urlsplit(login_resp.headers["location"])
            qs = parse_qs(loc.query)
            captured_nonce.append(qs["nonce"][0])
            state = qs["state"][0]

            # Callback sets session cookie & clears state cookie
            cb_resp = await client.get(
                f"/v1/auth/oidc/callback?code=code-123&state={state}",
                follow_redirects=False,
            )
            assert cb_resp.status_code == 302
            assert cb_resp.headers["location"] == "/ui"
            assert env.settings.OIDC_SESSION_COOKIE_NAME in client.cookies

            # /v1/auth/me works via cookie
            me_resp = await client.get("/v1/auth/me")
            assert me_resp.status_code == 200
            me_data = me_resp.json()
            assert me_data["sub"] == "sso-operator"
            assert me_data["auth_mode"] == "cookie"
            assert set(me_data["roles"]) == {"approver", "intake"}

            # /mcp strictly rejects browser session cookies (Bearer-only)
            mcp_resp = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert mcp_resp.status_code == 401

            # Cookie-authenticated POST blocked without X-Requested-With or invalid Origin -> 403
            no_hdr_post = await client.post(
                "/v1/incidents",
                json={
                    "service": "payments-api",
                    "severity": "sev2",
                    "title": "CSRF test",
                    "description": "Missing X-Requested-With",
                },
            )
            assert no_hdr_post.status_code == 403

            bad_origin_post = await client.post(
                "/v1/incidents",
                headers={
                    "X-Requested-With": "mcp-guardrail-ui",
                    "Origin": "https://attacker.example",
                },
                json={
                    "service": "payments-api",
                    "severity": "sev2",
                    "title": "CSRF test",
                    "description": "Bad Origin",
                },
            )
            assert bad_origin_post.status_code == 403

            # Cookie-authenticated POST succeeds with X-Requested-With and matching Origin
            ok_post = await client.post(
                "/v1/incidents",
                headers={
                    "X-Requested-With": "mcp-guardrail-ui",
                    "Origin": "http://testserver",
                },
                json={
                    "service": "payments-api",
                    "severity": "sev2",
                    "title": "Cookie auth incident",
                    "description": "Created via OIDC session cookie",
                },
            )
            assert ok_post.status_code == 201

            # Logout revokes jti and clears cookie
            saved_cookie = client.cookies[env.settings.OIDC_SESSION_COOKIE_NAME]
            logout_resp = await client.post(
                "/v1/auth/logout",
                headers={
                    "X-Requested-With": "mcp-guardrail-ui",
                    "Origin": "http://testserver",
                },
            )
            assert logout_resp.status_code == 200
            assert logout_resp.json() == {"logged_out": True}
            set_cookie_hdr = logout_resp.headers.get("set-cookie", "").lower()
            assert "max-age=0" in set_cookie_hdr

            # Replaying saved cookie after logout fails closed with 401
            client.cookies.set(env.settings.OIDC_SESSION_COOKIE_NAME, saved_cookie)
            replay_me = await client.get("/v1/auth/me")
            assert replay_me.status_code == 401

        async with env.session_factory() as session:
            revoked = await TokenRevocationRepo(session).list_revoked("default")
            assert len(revoked) == 1
            events = await AuditRepo(session).list_events("default", limit=20)
            event_types = {ev.event_type for ev in events}
            assert "oidc_login" in event_types
            assert "token_revoked" in event_types


async def test_workload_client_credentials_exchange_and_agent_token_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Reject admin/approver roles at config parsing
    for forbidden_role in ("admin", "approver"):
        bad_cfg = GatewaySettings(
            ENVIRONMENT="test",
            JWT_SECRET=TEST_JWT_SECRET,
            AGENT_WORKLOAD_CLIENTS_JSON=json.dumps(
                [
                    {
                        "client_id": "bad-worker",
                        "client_secret": "workload-client-secret-at-least-32-bytes",
                        "roles": [forbidden_role],
                    }
                ]
            ),
        )
        with pytest.raises(ValueError, match="forbidden role"):
            load_workload_clients(bad_cfg)

    # Reject short client secrets in production
    short_prod_cfg = GatewaySettings(
        ENVIRONMENT="production",
        JWT_SECRET="prod-jwt-secret-key-at-least-32-bytes!!",
        AGENT_CLIENT_ID="wrk-1",
        AGENT_CLIENT_SECRET="too-short",
    )
    with pytest.raises(ValueError, match="at least 32 characters"):
        load_workload_clients(short_prod_cfg)

    workload_secret = "workload-triage-secret-at-least-32-bytes"
    settings_override = GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        AGENT_CLIENT_ID="triage-svc-1",
        AGENT_CLIENT_SECRET=workload_secret,
        AGENT_TOKEN_TTL_SECONDS=120,
        MAX_TOKEN_TTL_SECONDS=900,
    )

    async with build_gateway_test_env(settings_override=settings_override) as env:
        async with env.http_client() as client:
            # Unsupported grant_type -> 400
            bad_grant = await client.post(
                "/v1/auth/token",
                data={
                    "grant_type": "password",
                    "client_id": "triage-svc-1",
                    "client_secret": workload_secret,
                },
            )
            assert bad_grant.status_code == 400

            # Wrong secret / unknown client -> 401
            bad_secret = await client.post(
                "/v1/auth/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": "triage-svc-1",
                    "client_secret": "wrong-secret",
                },
            )
            assert bad_secret.status_code == 401

            unknown_client = await client.post(
                "/v1/auth/token",
                json={
                    "grant_type": "client_credentials",
                    "client_id": "does-not-exist",
                    "client_secret": workload_secret,
                },
            )
            assert unknown_client.status_code == 401

            # Valid form exchange
            ok_form = await client.post(
                "/v1/auth/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": "triage-svc-1",
                    "client_secret": workload_secret,
                },
            )
            assert ok_form.status_code == 200
            assert ok_form.headers.get("cache-control") == "no-store"
            assert ok_form.headers.get("pragma") == "no-cache"
            tok_data = ok_form.json()
            assert tok_data["token_type"] == "Bearer"
            assert tok_data["expires_in"] == 120
            issued_principal = await env.app.state.authenticator.averify_token(
                tok_data["access_token"]
            )
            assert issued_principal.sub == "agent-triage-svc-1"
            assert issued_principal.roles == ["triage_agent"]

        # AgentTokenProvider caching, proactive refresh, and 401 retry in McpGatewayClient
        mono_now = [1000.0]
        provider = AgentTokenProvider(
            client_id="triage-svc-1",
            client_secret=workload_secret,
            gateway_url="http://testserver",
            environment="test",
            asgi_app=env.app,
            monotonic_clock=lambda: mono_now[0],
        )
        t1 = await provider.get_token()
        t2 = await provider.get_token()
        assert t1 == t2  # cached

        # Within refresh lead (min(60, 120/2) = 60s before expiry) -> refreshes automatically
        mono_now[0] += 65.0
        t3 = await provider.get_token()
        assert t3 != t1

        # Revoke current token -> McpGatewayClient retries once on 401 after force_refresh()
        revoked_jti = (await env.app.state.authenticator.averify_token(t3)).jti
        assert revoked_jti is not None
        async with env.session_factory() as session:
            await TokenRevocationRepo(session).revoke(
                revoked_jti,
                "default",
                "admin-test",
                datetime.now(UTC) + timedelta(minutes=10),
            )
            await session.commit()

        mcp_client = McpGatewayClient(
            gateway_url="http://testserver/mcp",
            asgi_app=env.app,
            token_provider=provider,
        )
        claimed = await mcp_client.claim_job(worker_id="wrk-refresh-test")
        assert claimed is None  # succeeded with HTTP 204 after 401 + force_refresh!

        # Verify audit event emitted
        async with env.session_factory() as session:
            events = await AuditRepo(session).list_events("default", limit=20)
            assert any(ev.event_type == "workload_token_issued" for ev in events)

    # Production fail-closed check for AgentTokenProvider.from_settings
    monkeypatch.delenv("AGENT_JWT_TOKEN", raising=False)
    monkeypatch.delenv("AGENT_CLIENT_ID", raising=False)
    monkeypatch.delenv("AGENT_CLIENT_SECRET", raising=False)
    prod_missing = GatewaySettings(
        ENVIRONMENT="production",
        JWT_SECRET="prod-jwt-secret-that-worker-must-not-use-32",
    )
    with pytest.raises(ValueError, match="AGENT_JWT_TOKEN must be set in production"):
        AgentTokenProvider.from_settings(prod_missing, gateway_url="https://gw.example.com")


async def test_control_plane_ui_sso_elements() -> None:
    async with build_gateway_test_env() as env:
        async with env.http_client() as client:
            html_resp = await client.get("/ui")
            js_resp = await client.get("/ui/control_plane.js")

        assert html_resp.status_code == 200
        assert js_resp.status_code == 200
        html = html_resp.text
        js = js_resp.text

        assert 'id="oidc-login-link"' in html
        assert 'href="/v1/auth/oidc/login"' in html
        assert 'id="logout-btn"' in html
        assert 'id="session-identity"' in html
        assert 'id="manual-token-details"' in html

        assert "/v1/auth/config" in js
        assert "/v1/auth/me" in js
        assert "/v1/auth/logout" in js
        assert '"X-Requested-With": "mcp-guardrail-ui"' in js
