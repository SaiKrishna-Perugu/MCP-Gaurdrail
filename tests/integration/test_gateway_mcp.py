"""End-to-end integration tests for the Gateway MCP proxy and Control Plane REST API."""

import base64
import json
from typing import Any

import httpx
import pytest
from starlette.types import Receive, Scope, Send

from apps.gateway.downstream.client import DownstreamClientManager, GcpIdTokenCache
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.mcp_servers.auth_middleware import SERVICE_TOKEN_HEADER
from apps.mcp_servers.logs_server import create_app as create_logs_app
from apps.shared.config import get_settings
from tests.conftest import GatewayTestEnv


def _parse_tool_result(result: Any) -> dict[str, Any]:
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    assert result.content, "Expected non-empty MCP tool content"
    first = result.content[0]
    text = getattr(first, "text", "")
    parsed = json.loads(text)
    assert isinstance(parsed, dict)
    return parsed


async def test_mcp_ping_and_role_filtered_tools_list(gateway_env: GatewayTestEnv) -> None:
    viewer_tok = gateway_env.mint_jwt(role="viewer", sub="viewer-1")
    triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-1")
    responder_tok = gateway_env.mint_jwt(role="responder", sub="responder-1")
    approver_tok = gateway_env.mint_jwt(role="approver", sub="approver-1")

    read_tools = {
        "logs__query_logs",
        "logs__get_trace",
        "logs__list_services",
        "github__get_pr",
        "github__get_pr_diff",
        "github__list_recent_commits",
        "github__list_pr_comments",
        "runbooks__search_runbooks",
        "runbooks__get_runbook",
    }

    async with gateway_env.open_mcp(viewer_tok) as session:
        await session.send_ping()
        tools = {t.name for t in (await session.list_tools()).tools}
        assert tools == read_tools

    async with gateway_env.open_mcp(triage_tok) as session:
        tools = {t.name for t in (await session.list_tools()).tools}
        assert tools == read_tools | {"github__post_pr_comment", "github__create_issue"}
        assert "github__merge_pr" not in tools
        assert "github__update_branch_protection" not in tools

    async with gateway_env.open_mcp(responder_tok) as session:
        tools = {t.name for t in (await session.list_tools()).tools}
        assert tools == read_tools | {
            "github__post_pr_comment",
            "github__create_issue",
            "github__merge_pr",
        }
        assert "github__update_branch_protection" not in tools

    async with gateway_env.open_mcp(approver_tok) as session:
        tools = {t.name for t in (await session.list_tools()).tools}
        assert tools == set()


async def test_mcp_end_to_end_read_routing_across_all_three_servers(
    gateway_env: GatewayTestEnv,
) -> None:
    intake_tok = gateway_env.mint_jwt(role="intake", sub="intake-1")
    triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-1")
    async with gateway_env.http_client() as client:
        inc_resp = await client.post(
            "/v1/incidents",
            headers={"Authorization": f"Bearer {intake_tok}"},
            json={
                "service": "payments-api",
                "severity": "sev1",
                "title": "Read routing test",
                "description": "End-to-end read routing",
            },
        )
        assert inc_resp.status_code == 201
        incident_id = str(inc_resp.json()["id"])

    async with gateway_env.open_mcp(triage_tok, headers={"X-Incident-Id": incident_id}) as session:
        logs_res = await session.call_tool(
            "logs__query_logs",
            {"service": "payments-api", "level": "ERROR", "limit": 5},
        )
        assert not logs_res.isError
        logs_data = _parse_tool_result(logs_res)
        assert logs_data["count"] >= 2
        assert logs_data["_provenance"]["untrusted"] is True
        assert logs_data["_provenance"]["source"] == "logs__query_logs"
        assert logs_data["_provenance"]["injection_detected"] is False

        pr_res = await session.call_tool(
            "github__get_pr",
            {"repo": "acme/payments-api", "pr_number": 42},
        )
        assert not pr_res.isError
        pr_data = _parse_tool_result(pr_res)
        assert pr_data["pr_number"] == 42
        assert pr_data["_provenance"]["source"] == "github__get_pr"

        rb_res = await session.call_tool(
            "runbooks__search_runbooks",
            {"query": "SQLAlchemy QueuePool", "service": "payments-api", "top_k": 2},
        )
        assert not rb_res.isError
        rb_data = _parse_tool_result(rb_res)
        assert rb_data["count"] >= 1
        assert rb_data["results"][0]["doc_id"] == "rb-payments-db-pool"
        assert rb_data["_provenance"]["source"] == "runbooks__search_runbooks"


async def test_control_plane_incidents_hitl_approval_audit_health_and_metrics(
    gateway_env: GatewayTestEnv,
) -> None:
    intake_tok = gateway_env.mint_jwt(role="intake", sub="intake-operator")
    triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-agent-1")
    approver_tok = gateway_env.mint_jwt(role="approver", sub="oncall-human")
    admin_tok = gateway_env.mint_jwt(role="admin", sub="sec-admin")

    async with gateway_env.http_client() as client:
        # /healthz is unauthenticated
        health = await client.get("/healthz")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        # Create, list, and fetch incident
        create_inc = await client.post(
            "/v1/incidents",
            headers={"Authorization": f"Bearer {intake_tok}"},
            json={
                "service": "payments-api",
                "severity": "sev1",
                "title": "QueuePool saturation on capture",
                "description": "500 spikes starting after PR #42",
            },
        )
        assert create_inc.status_code == 201
        incident = create_inc.json()
        incident_id = incident["id"]

        listed_inc = await client.get(
            "/v1/incidents",
            headers={"Authorization": f"Bearer {triage_tok}"},
        )
        assert listed_inc.status_code == 200
        assert any(item["id"] == incident_id for item in listed_inc.json())

        fetched_inc = await client.get(
            f"/v1/incidents/{incident_id}",
            headers={"Authorization": f"Bearer {triage_tok}"},
        )
        assert fetched_inc.status_code == 200
        assert fetched_inc.json()["service"] == "payments-api"

    comment_args = {
        "repo": "acme/payments-api",
        "pr_number": 42,
        "body": "Root cause: pool_size=5 exhausted connections.",
    }

    # Request write tool via MCP -> returns APPROVAL_REQUIRED with approval_id
    async with gateway_env.open_mcp(
        triage_tok,
        headers={"Idempotency-Key": "idem-int-1", "X-Incident-Id": incident_id},
    ) as session:
        pending_res = await session.call_tool("github__post_pr_comment", comment_args)
        assert pending_res.isError
        err_payload = _parse_tool_result(pending_res)
        assert err_payload["code"] == "APPROVAL_REQUIRED"
        approval_id = err_payload["details"]["approval_id"]

    assert len(gateway_env.github_store.mutations) == 0

    # List, get, and approve via Control Plane
    async with gateway_env.http_client() as client:
        approvals_list = await client.get(
            "/v1/approvals?status=pending",
            headers={"Authorization": f"Bearer {approver_tok}"},
        )
        assert approvals_list.status_code == 200
        assert any(a["id"] == approval_id for a in approvals_list.json())

        approval_detail = await client.get(
            f"/v1/approvals/{approval_id}",
            headers={"Authorization": f"Bearer {approver_tok}"},
        )
        assert approval_detail.status_code == 200
        assert approval_detail.json()["status"] == "pending"

        approve_resp = await client.post(
            f"/v1/approvals/{approval_id}/approve",
            headers={"Authorization": f"Bearer {approver_tok}"},
            json={"reason": "Evidence verified"},
        )
        assert approve_resp.status_code == 200
        assert approve_resp.json()["status"] == "approved"

    # Execute approved write using _meta fallback (no X-Approval-Id / Idempotency-Key headers)
    async with gateway_env.open_mcp(triage_tok) as session:
        exec_res = await session.call_tool(
            "github__post_pr_comment",
            comment_args,
            meta={
                "approval_id": approval_id,
                "idempotency_key": "idem-int-1",
                "incident_id": incident_id,
            },
        )
        assert not exec_res.isError
        exec_data = _parse_tool_result(exec_res)
        assert exec_data["comment"]["body"].startswith(comment_args["body"])
        assert "<!-- mcp-guardrail-idempotency:idem_" in exec_data["comment"]["body"]

    assert len(gateway_env.github_store.mutations) == 1

    # Rejection path test
    async with gateway_env.open_mcp(
        triage_tok,
        headers={"Idempotency-Key": "idem-int-2", "X-Incident-Id": incident_id},
    ) as session:
        rej_req = await session.call_tool("github__post_pr_comment", comment_args)
        assert rej_req.isError
        rej_approval_id = _parse_tool_result(rej_req)["details"]["approval_id"]

    async with gateway_env.http_client() as client:
        reject_resp = await client.post(
            f"/v1/approvals/{rej_approval_id}/reject",
            headers={"Authorization": f"Bearer {approver_tok}"},
            json={"reason": "Duplicate comment"},
        )
        assert reject_resp.status_code == 200
        assert reject_resp.json()["status"] == "rejected"

        # Audit events & cryptographic chain verification
        events_resp = await client.get(
            "/v1/audit/events",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert events_resp.status_code == 200
        assert len(events_resp.json()) >= 4

        verify_resp = await client.post(
            "/v1/audit/verify",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert verify_resp.status_code == 200
        verify_data = verify_resp.json()
        assert verify_data["valid"] is True
        assert verify_data["checked_count"] == len(events_resp.json())
        assert verify_data["broken_seq"] is None

        # Non-admin cannot verify audit
        forbidden_verify = await client.post(
            "/v1/audit/verify",
            headers={"Authorization": f"Bearer {triage_tok}"},
        )
        assert forbidden_verify.status_code == 403

        # Prometheus metrics exposition (protected by admin JWT / METRICS_AUTH_TOKEN)
        metrics_resp = await client.get(
            "/metrics",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert metrics_resp.status_code == 200
        body_text = metrics_resp.text
        assert "mcp_gateway_tool_calls_total" in body_text
        assert "mcp_gateway_hitl_approvals_total" in body_text
        assert "mcp_gateway_circuit_breaker_state" in body_text


def _build_unsigned_jwt_with_exp(exp: float | None, marker: str) -> str:
    header_b64 = (
        base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode("ascii").rstrip("=")
    )
    claims: dict[str, Any] = {"sub": "gateway-sa", "marker": marker}
    if exp is not None:
        claims["exp"] = exp
    payload_b64 = (
        base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).decode("ascii").rstrip("=")
    )
    return f"{header_b64}.{payload_b64}.sig"


async def test_gcp_id_token_cache_fetches_caches_and_refreshes() -> None:
    now = 1_700_000_000.0
    calls: list[httpx.Request] = []
    tokens = [
        _build_unsigned_jwt_with_exp(now + 3600.0, "first"),
        _build_unsigned_jwt_with_exp(now + 7200.0, "second"),
        "opaque-token-without-exp",
    ]

    def _handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        token_value = tokens[len(calls) - 1]
        return httpx.Response(200, text=token_value)

    cache = GcpIdTokenCache(
        transport=httpx.MockTransport(_handler),
        clock=lambda: now,
    )

    audience = "https://logs-server-123.us-central1.run.app"
    tok1 = await cache.get_token(audience)
    assert tok1 == tokens[0]
    assert len(calls) == 1
    assert calls[0].headers["Metadata-Flavor"] == "Google"
    assert calls[0].url.params["audience"] == audience
    assert calls[0].url.params["format"] == "full"

    # Within TTL minus 60s skew -> cached
    now += 3500.0
    tok1_cached = await cache.get_token(audience)
    assert tok1_cached == tokens[0]
    assert len(calls) == 1

    # Within 60s skew -> refreshes
    now += 50.0  # now = initial + 3550 (>= exp - 60)
    tok2 = await cache.get_token(audience)
    assert tok2 == tokens[1]
    assert len(calls) == 2

    # Separate audience without exp claim uses 50m fallback TTL
    other_audience = "https://github-server-123.us-central1.run.app"
    tok3 = await cache.get_token(other_audience)
    assert tok3 == tokens[2]
    assert len(calls) == 3

    now += 2900.0  # < 3000 - 60
    assert await cache.get_token(other_audience) == tokens[2]
    assert len(calls) == 3


async def test_downstream_client_manager_attaches_gcp_id_token_for_origin_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "test")
    get_settings.cache_clear()
    cloud_run_host = "logs-server-123456.us-central1.run.app"
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", f"{cloud_run_host},{cloud_run_host}:*")
    try:
        inner_app = create_logs_app(service_token="svc-secret-logs")
        seen_headers: list[dict[str, str]] = []

        async def _recording_asgi(scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] == "http":
                raw_headers = {
                    k.decode("latin1").lower(): v.decode("latin1")
                    for k, v in scope.get("headers", [])
                }
                seen_headers.append(raw_headers)
            await inner_app(scope, receive, send)

        provider_audiences: list[str] = []

        async def _fake_provider(audience: str) -> str:
            provider_audiences.append(audience)
            return f"oidc-for-{audience}"

        manager_enabled = DownstreamClientManager(
            [
                DownstreamServerConfig(
                    name="logs",
                    url=f"https://{cloud_run_host}/mcp",
                    service_token="svc-secret-logs",
                    use_gcp_id_token=True,
                    asgi_app=_recording_asgi,
                )
            ],
            id_token_provider=_fake_provider,
        )

        async with inner_app.router.lifespan_context(inner_app):
            tools = await manager_enabled.discover_tools()
            assert "logs__list_services" in tools
            result = await manager_enabled.call_tool("logs__list_services", {})
            assert "services" in result

            assert provider_audiences == [
                f"https://{cloud_run_host}",
                f"https://{cloud_run_host}",
            ]
            assert seen_headers
            for hdrs in seen_headers:
                assert hdrs[SERVICE_TOKEN_HEADER.lower()] == "svc-secret-logs"
                assert (
                    hdrs["x-serverless-authorization"]
                    == f"Bearer oidc-for-https://{cloud_run_host}"
                )

            # Verify use_gcp_id_token=False skips metadata/provider completely
            provider_audiences.clear()
            seen_headers.clear()
            manager_disabled = DownstreamClientManager(
                [
                    DownstreamServerConfig(
                        name="logs",
                        url=f"https://{cloud_run_host}/mcp",
                        service_token="svc-secret-logs",
                        use_gcp_id_token=False,
                        asgi_app=_recording_asgi,
                    )
                ],
                id_token_provider=_fake_provider,
            )
            await manager_disabled.discover_tools()

        assert provider_audiences == []
        assert seen_headers
        for hdrs in seen_headers:
            assert hdrs[SERVICE_TOKEN_HEADER.lower()] == "svc-secret-logs"
            assert "x-serverless-authorization" not in hdrs
    finally:
        get_settings.cache_clear()
