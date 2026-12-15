"""End-to-end integration tests for the Gateway MCP proxy and Control Plane REST API."""

import json
from typing import Any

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
    triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-1")

    async with gateway_env.open_mcp(triage_tok) as session:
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
            headers={"Authorization": f"Bearer {triage_tok}"},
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
        assert exec_data["comment"]["body"] == comment_args["body"]

    assert len(gateway_env.github_store.mutations) == 1

    # Rejection path test
    async with gateway_env.open_mcp(
        triage_tok,
        headers={"Idempotency-Key": "idem-int-2"},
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

        # Prometheus metrics exposition
        metrics_resp = await client.get("/metrics")
        assert metrics_resp.status_code == 200
        body_text = metrics_resp.text
        assert "mcp_gateway_tool_calls_total" in body_text
        assert "mcp_gateway_hitl_approvals_total" in body_text
        assert "mcp_gateway_circuit_breaker_state" in body_text
