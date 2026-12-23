"""Comprehensive security and unit tests for all 9 Section-1 security blockers."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import sqlalchemy as sa
from starlette.responses import JSONResponse

from apps.gateway.auth import JWTAuthenticator
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.gateway.metrics import normalize_tool_name
from apps.gateway.policy import PolicyConfig, PolicyEngine
from apps.mcp_servers.auth_middleware import SERVICE_TOKEN_HEADER
from apps.mcp_servers.github_server import GitHubStore
from apps.mcp_servers.github_server import create_app as create_github_app
from apps.mcp_servers.logs_server import LogsStore
from apps.shared.canonical import compute_args_fingerprint
from apps.shared.config import GatewaySettings, validate_jwt_secret, validate_metrics_token
from apps.shared.contracts import ApprovalStatus, ErrorCode
from apps.shared.db.models import Approval, IdempotencyLedger
from apps.shared.db.repositories import ApprovalError, ApprovalRepo, AuditRepo
from tests.conftest import (
    TEST_GITHUB_TOKEN,
    TEST_JWT_SECRET,
    GatewayTestEnv,
    build_gateway_test_env,
)


def _parse_tool_result(result: Any) -> dict[str, Any]:
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    assert result.content
    first = result.content[0]
    parsed = json.loads(getattr(first, "text", "{}"))
    assert isinstance(parsed, dict)
    return parsed


async def _create_incident(
    env: GatewayTestEnv,
    *,
    tenant_id: str = "default",
    service: str = "payments-api",
) -> str:
    intake_tok = env.mint_jwt(role="intake", sub="intake-blocker-test", tenant_id=tenant_id)
    async with env.http_client() as client:
        resp = await client.post(
            "/v1/incidents",
            headers={"Authorization": f"Bearer {intake_tok}"},
            json={
                "service": service,
                "severity": "sev1",
                "title": "Security blocker test incident",
                "description": "Verification of Section-1 security blockers",
            },
        )
        assert resp.status_code == 201, resp.text
        return str(resp.json()["id"])


# ---------------------------------------------------------------------------
# Blocker 1: Duplicate Write Elimination, unknown Status, & Reconciliation
# ---------------------------------------------------------------------------


async def test_blocker1_reconcile_endpoint_auth_and_actions() -> None:
    store = GitHubStore()
    app = create_github_app(store=store, service_token="gh-reconcile-secret")
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        # Missing / invalid service token -> 401
        unauth = await client.post(
            "/internal/reconcile",
            json={"action": "post_pr_comment", "repo": "acme/payments-api"},
        )
        assert unauth.status_code == 401

        bad_auth = await client.post(
            "/internal/reconcile",
            headers={SERVICE_TOKEN_HEADER: "wrong-token"},
            json={"action": "post_pr_comment", "repo": "acme/payments-api"},
        )
        assert bad_auth.status_code == 401

        # post_pr_comment reconcile
        marker_cmt = "idem_111122223333444455556666"
        store.post_pr_comment(
            "acme/payments-api",
            42,
            f"Root cause comment\n\n<!-- mcp-guardrail-idempotency:{marker_cmt} -->",
        )
        res_cmt = await client.post(
            "/internal/reconcile",
            headers={SERVICE_TOKEN_HEADER: "gh-reconcile-secret"},
            json={
                "action": "post_pr_comment",
                "repo": "acme/payments-api",
                "pr_number": 42,
                "dedupe_marker": marker_cmt,
            },
        )
        assert res_cmt.status_code == 200
        assert res_cmt.json()["status"] == "found"
        assert res_cmt.json()["payload"]["reconciled"] is True

        # create_issue reconcile
        marker_issue = "idem_aaaabbbbccccddddeeeeffff"
        store.create_issue(
            "acme/payments-api",
            "Pool exhaustion",
            f"Issue body\n\n<!-- mcp-guardrail-idempotency:{marker_issue} -->",
        )
        res_issue = await client.post(
            "/internal/reconcile",
            headers={SERVICE_TOKEN_HEADER: "gh-reconcile-secret"},
            json={
                "action": "create_issue",
                "repo": "acme/payments-api",
                "dedupe_marker": marker_issue,
            },
        )
        assert res_issue.status_code == 200
        assert res_issue.json()["status"] == "found"

        # merge_pr reconcile (matching head_sha -> found, mismatched -> conflict)
        pr43 = store.get_pr("acme/payments-api", 43)
        store.merge_pr("acme/payments-api", 43, head_sha=pr43["head_sha"])
        res_merge_ok = await client.post(
            "/internal/reconcile",
            headers={SERVICE_TOKEN_HEADER: "gh-reconcile-secret"},
            json={
                "action": "merge_pr",
                "repo": "acme/payments-api",
                "pr_number": 43,
                "head_sha": pr43["head_sha"],
            },
        )
        assert res_merge_ok.status_code == 200
        assert res_merge_ok.json()["status"] == "found"

        res_merge_conflict = await client.post(
            "/internal/reconcile",
            headers={SERVICE_TOKEN_HEADER: "gh-reconcile-secret"},
            json={
                "action": "merge_pr",
                "repo": "acme/payments-api",
                "pr_number": 43,
                "head_sha": "f" * 40,
            },
        )
        assert res_merge_conflict.status_code == 200
        assert res_merge_conflict.json()["status"] == "conflict"


async def test_blocker1_post_call_timeout_marks_unknown_reconciles_with_zero_dup_writes() -> None:
    github_store = GitHubStore()
    real_github_app = create_github_app(store=github_store, service_token=TEST_GITHUB_TOKEN)
    drop_response = {"enabled": False}

    class _DropAfterWriteApp:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            if (
                scope["type"] == "http"
                and scope.get("path", "").startswith("/mcp")
                and drop_response["enabled"]
            ):
                chunks: list[bytes] = []
                while True:
                    msg = await receive()
                    chunk = msg.get("body", b"")
                    if isinstance(chunk, bytes) and chunk:
                        chunks.append(chunk)
                    if not msg.get("more_body", False):
                        break
                body_bytes = b"".join(chunks)
                sent_body = False

                async def _replay_receive() -> dict[str, Any]:
                    nonlocal sent_body
                    if not sent_body:
                        sent_body = True
                        return {"type": "http.request", "body": body_bytes, "more_body": False}
                    return {"type": "http.disconnect"}

                if b'"tools/call"' in body_bytes:
                    # Execute downstream write, then fail HTTP response as if timed out
                    async def _noop_send(_msg: Any) -> None:
                        return None

                    await real_github_app(scope, _replay_receive, _noop_send)
                    resp = JSONResponse({"error": "upstream gateway timeout"}, status_code=504)
                    await resp(scope, _replay_receive, send)
                    return

                await real_github_app(scope, _replay_receive, send)
                return
            await real_github_app(scope, receive, send)

    wrapper_app = _DropAfterWriteApp()

    def _configs(
        logs_store: LogsStore,
        _gh: GitHubStore,
        sf: Any,
    ) -> list[DownstreamServerConfig]:
        _ = (logs_store, sf)
        return [
            DownstreamServerConfig(
                name="github",
                url="http://testserver/mcp",
                service_token=TEST_GITHUB_TOKEN,
                asgi_app=wrapper_app,
            ),
        ]

    async with (
        real_github_app.router.lifespan_context(real_github_app),
        build_gateway_test_env(extra_downstream_configs=_configs) as env,
    ):
        # Need lifespans of logs/runbooks too? No, only github is called here.
        triage_tok = env.mint_jwt(role="triage_agent", sub="triage-dup-1")
        other_triage_tok = env.mint_jwt(role="triage_agent", sub="triage-dup-2")
        approver_tok = env.mint_jwt(role="approver", sub="approver-dup-1")
        inc_id = await _create_incident(env)

        comment_args = {
            "repo": "acme/payments-api",
            "pr_number": 42,
            "body": "Ambiguous write test",
        }
        async with env.open_mcp(
            triage_tok, headers={"Idempotency-Key": "idem-ambig-1", "X-Incident-Id": inc_id}
        ) as session:
            req = await session.call_tool("github__post_pr_comment", comment_args)
            approval_id = _parse_tool_result(req)["details"]["approval_id"]

        async with env.http_client() as client:
            assert (
                await client.post(
                    f"/v1/approvals/{approval_id}/approve",
                    headers={"Authorization": f"Bearer {approver_tok}"},
                )
            ).status_code == 200

        # Trigger HTTP 504 AFTER downstream write executed
        drop_response["enabled"] = True
        async with env.open_mcp(
            triage_tok,
            headers={
                "Idempotency-Key": "idem-ambig-1",
                "X-Approval-Id": approval_id,
                "X-Incident-Id": inc_id,
            },
        ) as session:
            err_res = await session.call_tool("github__post_pr_comment", comment_args)
            assert err_res.isError
            assert _parse_tool_result(err_res)["code"] == "DOWNSTREAM_ERROR"

        assert len(github_store.mutations) == 1
        async with env.session_factory() as db_session:
            row = (
                await db_session.execute(
                    sa.select(IdempotencyLedger).where(
                        IdempotencyLedger.idempotency_key == "idem-ambig-1"
                    )
                )
            ).scalar_one()
            assert row.status == "unknown"
            assert row.actor_sub == "triage-dup-1"
            assert row.dedupe_marker is not None

        # Cross-agent reuse of same idempotency key in same tenant -> IDEMPOTENCY_CONFLICT
        async with env.open_mcp(
            other_triage_tok,
            headers={
                "Idempotency-Key": "idem-ambig-1",
                "X-Approval-Id": approval_id,
                "X-Incident-Id": inc_id,
            },
        ) as session:
            cross_res = await session.call_tool("github__post_pr_comment", comment_args)
            assert cross_res.isError
            assert _parse_tool_result(cross_res)["code"] == "IDEMPOTENCY_CONFLICT"

        # Same agent retries -> reconciler finds the posted comment by dedupe_marker and replays
        # WITHOUT creating a second mutation!
        drop_response["enabled"] = False
        async with env.open_mcp(
            triage_tok,
            headers={
                "Idempotency-Key": "idem-ambig-1",
                "X-Approval-Id": approval_id,
                "X-Incident-Id": inc_id,
            },
        ) as session:
            reconciled = await session.call_tool("github__post_pr_comment", comment_args)
            assert not reconciled.isError
            rec_data = _parse_tool_result(reconciled)
            assert rec_data["reconciled"] is True
            assert len(github_store.mutations) == 1


# ---------------------------------------------------------------------------
# Blocker 2: Atomic Approval / Rejection State Transitions
# ---------------------------------------------------------------------------


async def test_blocker2_atomic_approve_reject_race_and_non_mutating_expiry(
    gateway_env: GatewayTestEnv,
) -> None:
    now = datetime(2026, 12, 22, 18, 0, 0, tzinfo=UTC)
    schema_hash = "a" * 64
    args_hash = compute_args_fingerprint(
        "default", "github__post_pr_comment", schema_hash, {"repo": "acme/payments-api"}
    )

    async with gateway_env.session_factory() as s1:
        apr = await ApprovalRepo(s1).create_approval(
            tenant_id="default",
            requested_by="agent-race",
            tool_name="github__post_pr_comment",
            tool_schema_hash=schema_hash,
            args_hash=args_hash,
            args_redacted={"repo": "acme/payments-api"},
            risk_level="medium",
            ttl_seconds=60,
            now=now,
        )
        apr_exp = await ApprovalRepo(s1).create_approval(
            tenant_id="default",
            requested_by="agent-race",
            tool_name="github__post_pr_comment",
            tool_schema_hash=schema_hash,
            args_hash=args_hash,
            args_redacted={"repo": "acme/payments-api"},
            risk_level="medium",
            ttl_seconds=60,
            now=now,
        )
        await s1.commit()

    # Concurrent approve vs reject: at most one wins
    async with gateway_env.session_factory() as sa1, gateway_env.session_factory() as sa2:
        res_a, res_r = await asyncio.gather(
            ApprovalRepo(sa1).approve(apr.id, "default", "approver-1", now=now),
            ApprovalRepo(sa2).reject(apr.id, "default", "approver-2", now=now),
            return_exceptions=True,
        )
        for sess in (sa1, sa2):
            if sess.in_transaction():
                await sess.commit()

    successes = [r for r in (res_a, res_r) if isinstance(r, Approval)]
    failures = [r for r in (res_a, res_r) if isinstance(r, ApprovalError)]
    assert len(successes) == 1
    assert len(failures) == 1
    assert failures[0].code == ErrorCode.APPROVAL_NOT_APPROVED

    # Expired approve does NOT mutate DB status to EXPIRED before raising
    async with gateway_env.session_factory() as s_exp:
        with pytest.raises(ApprovalError) as exc_exp:
            await ApprovalRepo(s_exp).approve(
                apr_exp.id,
                "default",
                "approver-1",
                now=now + timedelta(seconds=120),
            )
        assert exc_exp.value.code == ErrorCode.APPROVAL_EXPIRED
        refetched = await ApprovalRepo(s_exp).get_approval(
            apr_exp.id, "default", populate_existing=True
        )
        assert refetched is not None
        assert refetched.status == ApprovalStatus.PENDING


# ---------------------------------------------------------------------------
# Blocker 3 & 6: Agent incidents:create Forbidden, Server-Generated IDs, Daily Budgets
# ---------------------------------------------------------------------------


async def test_blocker3_and_6_incident_rbac_server_ids_and_daily_caps() -> None:
    daily_policy = PolicyEngine(
        PolicyConfig.model_validate(
            {
                "version": 1,
                "default_effect": "deny",
                "defaults": {
                    "approval_ttl_seconds": 900,
                    "idempotency_ttl_seconds": 86400,
                    "rate_limit_rpm": 100,
                    "max_tool_calls_per_incident": 20,
                    "max_cost_microusd_per_incident": 500000,
                    "max_daily_tool_calls_per_agent": 2,
                    "max_daily_cost_microusd_per_agent": 2_000_000,
                    "max_daily_tool_calls_per_tenant": 3,
                    "max_daily_cost_microusd_per_tenant": 10_000_000,
                },
                "roles": {
                    "triage_agent": {
                        "require_incident_id": True,
                        "control_plane_permissions": [
                            "incidents:read",
                            "incidents:report_usage",
                            "approvals:request",
                            "approvals:read",
                        ],
                        "rules": [
                            {
                                "rule_id": "allow-logs",
                                "effect": "allow",
                                "tools": ["logs__list_services"],
                                "risk_level": "low",
                            }
                        ],
                    },
                    "intake": {
                        "control_plane_permissions": ["incidents:read", "incidents:create"],
                        "rules": [],
                    },
                },
            }
        )
    )

    async with build_gateway_test_env(policy_engine=daily_policy) as env:
        agent_1 = env.mint_jwt(role="triage_agent", sub="agent-cap-1")
        agent_2 = env.mint_jwt(role="triage_agent", sub="agent-cap-2")
        intake_tok = env.mint_jwt(role="intake", sub="intake-cap")

        # Blocker 3: triage_agent and responder cannot create incidents -> 403
        async with env.http_client() as client:
            agent_create = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {agent_1}"},
                json={
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "Bypass attempt",
                    "description": "Trying to reset budget",
                },
            )
            assert agent_create.status_code == 403

            # Blocker 6: client-supplied incident_id -> 422 (extra="forbid")
            client_id_resp = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "incident_id": "inc-custom-attack",
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "Custom ID",
                    "description": "Should reject extra field",
                },
            )
            assert client_id_resp.status_code == 422

            # Blocker 6: invalid severity / service -> 422
            bad_sev = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "service": "payments-api",
                    "severity": "critical",
                    "title": "Bad sev",
                    "description": "Invalid severity",
                },
            )
            assert bad_sev.status_code == 422

            bad_svc = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "service": "../evil",
                    "severity": "sev1",
                    "title": "Bad svc",
                    "description": "Invalid service",
                },
            )
            assert bad_svc.status_code == 422

            # Valid intake creation yields server-generated inc_<24hex>
            ok1 = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "Inc 1",
                    "description": "First incident",
                },
            )
            ok2 = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "service": "payments-api",
                    "severity": "sev2",
                    "title": "Inc 2",
                    "description": "Second incident",
                },
            )
            assert ok1.status_code == 201 and ok2.status_code == 201
            inc1 = ok1.json()["id"]
            inc2 = ok2.json()["id"]
            assert inc1.startswith("inc_") and len(inc1) == 28

        # Agent 1 makes 1 call on inc1 and 1 call on inc2 -> hits max_daily_tool_calls_per_agent=2
        async with env.open_mcp(agent_1, headers={"X-Incident-Id": inc1}) as s1:
            assert not (await s1.call_tool("logs__list_services", {})).isError
        async with env.open_mcp(agent_1, headers={"X-Incident-Id": inc2}) as s2:
            assert not (await s2.call_tool("logs__list_services", {})).isError
            blocked_agent = await s2.call_tool("logs__list_services", {})
            assert blocked_agent.isError
            assert _parse_tool_result(blocked_agent)["code"] == "BUDGET_EXCEEDED"

        # Agent 2 makes 1 call (tenant total = 3 = max_daily_tool_calls_per_tenant), 2nd blocked!
        async with env.open_mcp(agent_2, headers={"X-Incident-Id": inc2}) as s3:
            assert not (await s3.call_tool("logs__list_services", {})).isError
            blocked_tenant = await s3.call_tool("logs__list_services", {})
            assert blocked_tenant.isError
            assert _parse_tool_result(blocked_tenant)["code"] == "BUDGET_EXCEEDED"

        # Daily LLM cost cap flags propagated on /v1/incidents/{id}/usage
        async with env.http_client() as client:
            usage_resp = await client.post(
                f"/v1/incidents/{inc2}/usage",
                headers={"Authorization": f"Bearer {agent_2}"},
                json={
                    "prompt_tokens": 1000,
                    "completion_tokens": 500,
                    "cost_microusd": 2_000_000,
                },
            )
            assert usage_resp.status_code == 200
            u_data = usage_resp.json()
            assert u_data["cost_cap_exceeded"] is True
            assert u_data["daily_agent_cost_cap_exceeded"] is True
            assert u_data["daily_tenant_cost_cap_exceeded"] is False


# ---------------------------------------------------------------------------
# Blocker 4: Approval Preserved When Budget Fails
# ---------------------------------------------------------------------------


async def test_blocker4_approval_not_consumed_when_budget_exceeded() -> None:
    tight_policy = PolicyEngine(
        PolicyConfig.model_validate(
            {
                "version": 1,
                "default_effect": "deny",
                "defaults": {
                    "approval_ttl_seconds": 900,
                    "idempotency_ttl_seconds": 86400,
                    "rate_limit_rpm": 100,
                    "max_tool_calls_per_incident": 1,
                    "max_cost_microusd_per_incident": 500000,
                },
                "roles": {
                    "triage_agent": {
                        "require_incident_id": True,
                        "control_plane_permissions": [
                            "incidents:read",
                            "approvals:request",
                            "approvals:read",
                        ],
                        "rules": [
                            {
                                "rule_id": "allow-logs",
                                "effect": "allow",
                                "tools": ["logs__list_services"],
                                "risk_level": "low",
                            },
                            {
                                "rule_id": "allow-comment-hitl",
                                "effect": "allow",
                                "tools": ["github__post_pr_comment"],
                                "risk_level": "medium",
                                "requires_hitl": True,
                                "require_idempotency_key": True,
                            },
                        ],
                    },
                    "approver": {
                        "control_plane_permissions": ["approvals:approve", "approvals:read"],
                        "rules": [],
                    },
                    "intake": {
                        "control_plane_permissions": ["incidents:create", "incidents:read"],
                        "rules": [],
                    },
                },
            }
        )
    )

    async with build_gateway_test_env(policy_engine=tight_policy) as env:
        triage_tok = env.mint_jwt(role="triage_agent", sub="triage-pres")
        approver_tok = env.mint_jwt(role="approver", sub="approver-pres")
        inc_id = await _create_incident(env)
        args = {"repo": "acme/payments-api", "pr_number": 42, "body": "Keep approval intact"}

        # Request & approve HITL while budget still has 1 slot
        async with env.open_mcp(
            triage_tok, headers={"Idempotency-Key": "idem-pres-1", "X-Incident-Id": inc_id}
        ) as session:
            req = await session.call_tool("github__post_pr_comment", args)
            approval_id = _parse_tool_result(req)["details"]["approval_id"]

        async with env.http_client() as client:
            assert (
                await client.post(
                    f"/v1/approvals/{approval_id}/approve",
                    headers={"Authorization": f"Bearer {approver_tok}"},
                )
            ).status_code == 200

        # Exhaust incident budget (1 call) with a read tool
        async with env.open_mcp(triage_tok, headers={"X-Incident-Id": inc_id}) as session:
            assert not (await session.call_tool("logs__list_services", {})).isError

        # Attempt to execute approved HITL write -> fails BUDGET_EXCEEDED, approval stays APPROVED!
        async with env.open_mcp(
            triage_tok,
            headers={
                "Idempotency-Key": "idem-pres-1",
                "X-Approval-Id": approval_id,
                "X-Incident-Id": inc_id,
            },
        ) as session:
            blocked = await session.call_tool("github__post_pr_comment", args)
            assert blocked.isError
            assert _parse_tool_result(blocked)["code"] == "BUDGET_EXCEEDED"

        async with env.http_client() as client:
            apr_resp = await client.get(
                f"/v1/approvals/{approval_id}",
                headers={"Authorization": f"Bearer {approver_tok}"},
            )
            assert apr_resp.status_code == 200
            assert apr_resp.json()["status"] == "approved"
            assert apr_resp.json()["consumed_at"] is None


# ---------------------------------------------------------------------------
# Blocker 5 & 8: Metrics Cardinality/Auth, Bounded Audit Truncation, & Ingress Limits
# ---------------------------------------------------------------------------


async def test_blocker5_and_8_metrics_auth_cardinality_and_audit_truncation(
    gateway_env: GatewayTestEnv,
) -> None:
    assert (
        normalize_tool_name("logs__list_services", {"logs__list_services"}) == "logs__list_services"
    )
    assert normalize_tool_name("evil_fabricated_tool_xyz", {"logs__list_services"}) == "unknown"

    viewer_tok = gateway_env.mint_jwt(role="viewer", sub="viewer-m")
    admin_tok = gateway_env.mint_jwt(role="admin", sub="admin-m")

    # Unknown tool call -> denied + metric uses tool_name="unknown", no tenant_id label
    async with gateway_env.open_mcp(viewer_tok) as session:
        bad_tool = await session.call_tool("attacker__arbitrary_tool_12345", {})
        assert bad_tool.isError
        assert _parse_tool_result(bad_tool)["code"] == "POLICY_DENIED"

    async with gateway_env.http_client() as client:
        # Unauthenticated /metrics -> 401
        assert (await client.get("/metrics")).status_code == 401
        # Non-admin JWT -> 403
        assert (
            await client.get("/metrics", headers={"Authorization": f"Bearer {viewer_tok}"})
        ).status_code == 403
        # Admin JWT -> 200
        m_resp = await client.get("/metrics", headers={"Authorization": f"Bearer {admin_tok}"})
        assert m_resp.status_code == 200
        assert "attacker__arbitrary_tool_12345" not in m_resp.text
        assert 'tool_name="unknown"' in m_resp.text
        assert "tenant_id=" not in m_resp.text

    # Dedicated METRICS_AUTH_TOKEN allows Prometheus scraping without JWT
    metrics_token = "prom-scrape-secret-token-at-least-32-chars!"
    settings_with_metrics = GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        METRICS_AUTH_TOKEN=metrics_token,
    )
    async with (
        build_gateway_test_env(settings_override=settings_with_metrics) as m_env,
        m_env.http_client() as client,
    ):
        ok_scrape = await client.get(
            "/metrics",
            headers={"Authorization": f"Bearer {metrics_token}"},
        )
        assert ok_scrape.status_code == 200
        bad_scrape = await client.get(
            "/metrics",
            headers={"Authorization": "Bearer wrong-metrics-token"},
        )
        assert bad_scrape.status_code == 401

    # AuditRepo deterministic truncation + null-byte sanitization preserves verify_chain()
    async with gateway_env.session_factory() as db_session:
        audit_repo = AuditRepo(db_session)
        oversized_tool = "x" * 250 + "\x00"
        oversized_corr = "c" * 220
        ev = await audit_repo.append_event(
            tenant_id="audit-trunc-tenant",
            event_type="tool_call",
            actor_sub="a" * 200,
            correlation_id=oversized_corr,
            tool_name=oversized_tool,
            decision="allowed",
            payload={"note": "has\x00null"},
        )
        await db_session.commit()
        assert len(ev.tool_name or "") <= 128
        assert len(ev.actor_sub) <= 128
        assert len(ev.correlation_id) <= 128
        assert "\x00" not in (ev.tool_name or "")
        assert "_truncated_fields" in ev.payload_redacted

        ok, checked, broken = await audit_repo.verify_chain("audit-trunc-tenant")
        assert ok is True
        assert checked == 1
        assert broken is None

    # Oversized MCP headers rejected with 400 VALIDATION_ERROR
    async with gateway_env.http_client() as client:
        oversized_hdr = await client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {viewer_tok}",
                "X-Correlation-Id": "x" * 200,
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert oversized_hdr.status_code == 400
        assert oversized_hdr.json()["error"]["code"] == "VALIDATION_ERROR"


# ---------------------------------------------------------------------------
# Blocker 7: Reject Weak / Dev / Short JWT Secrets & Safe ENVIRONMENT Default
# ---------------------------------------------------------------------------


def test_blocker7_environment_default_and_jwt_secret_validation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    default_settings = GatewaySettings()
    assert default_settings.ENVIRONMENT == "production"

    # Weak/short/dev secrets rejected
    for bad in (
        None,
        "",
        "short",
        "a" * 40,  # low entropy (<8 unique chars)
        " " + "x9k2m7p4q1w8z3r6t5y0u2i4o6p8a1s3",
        "local-dev-jwt-secret-change-me-at-least-32-bytes",
        "my-change-me-secret-key-with-entropy-12345678",
    ):
        with pytest.raises(ValueError):
            validate_jwt_secret(bad, algorithm="HS256", environment="production")
        if bad is not None and bad != "" and not bad.startswith(" "):
            with pytest.raises(ValueError):
                JWTAuthenticator(secret=bad, algorithm="HS256")

    # Test/eval prefixes forbidden in production/development, allowed in test
    for prefixed in (
        "test-gateway-jwt-secret-key-at-least-32-bytes",
        "ci-test-jwt-secret-at-least-32-bytes-long",
        "eval-harness-jwt-secret-key-at-least-32-bytes",
    ):
        with pytest.raises(ValueError, match="test/eval prefix"):
            validate_jwt_secret(prefixed, algorithm="HS256", environment="production")
        assert validate_jwt_secret(prefixed, algorithm="HS256", environment="test") == prefixed

    # HS384 requires >= 48 chars, HS512 requires >= 64 chars
    with pytest.raises(ValueError, match="48"):
        validate_jwt_secret(
            "K9mP2xQ7vL4nR8wZ1cB5tY3hJ6fD0sA2", algorithm="HS384", environment="test"
        )
    with pytest.raises(ValueError, match="64"):
        validate_jwt_secret(
            "K9mP2xQ7vL4nR8wZ1cB5tY3hJ6fD0sA2K9mP2xQ7vL4nR8wZ",
            algorithm="HS512",
            environment="test",
        )

    # Weak METRICS_AUTH_TOKEN rejected
    with pytest.raises(ValueError):
        validate_metrics_token("short-token")
    with pytest.raises(ValueError):
        validate_metrics_token("change-me-metrics-token-at-least-32-chars")


# ---------------------------------------------------------------------------
# Blocker 9: Bind PR head_sha into HITL Approval and github__merge_pr
# ---------------------------------------------------------------------------


async def test_blocker9_merge_pr_head_sha_binding_and_toctou_protection(
    gateway_env: GatewayTestEnv,
) -> None:
    responder_tok = gateway_env.mint_jwt(role="responder", sub="responder-sha-1")
    approver_tok = gateway_env.mint_jwt(role="approver", sub="approver-sha-1")
    inc_id = await _create_incident(env=gateway_env)

    pr43 = gateway_env.github_store.get_pr("acme/payments-api", 43)
    approved_sha = str(pr43["head_sha"])
    assert len(approved_sha) == 40

    # 1. Missing head_sha denied by ABAC required=true
    async with gateway_env.open_mcp(
        responder_tok, headers={"Idempotency-Key": "idem-sha-missing", "X-Incident-Id": inc_id}
    ) as session:
        missing_sha = await session.call_tool(
            "github__merge_pr",
            {"repo": "acme/payments-api", "pr_number": 43, "merge_method": "squash"},
        )
        assert missing_sha.isError
        assert _parse_tool_result(missing_sha)["code"] == "POLICY_DENIED"

    # 2. Request & approve HITL for PR #43 at approved_sha
    merge_args = {
        "repo": "acme/payments-api",
        "pr_number": 43,
        "head_sha": approved_sha,
        "merge_method": "squash",
    }
    async with gateway_env.open_mcp(
        responder_tok, headers={"Idempotency-Key": "idem-sha-ok", "X-Incident-Id": inc_id}
    ) as session:
        req = await session.call_tool("github__merge_pr", merge_args)
        assert req.isError
        req_data = _parse_tool_result(req)
        assert req_data["code"] == "APPROVAL_REQUIRED"
        approval_id = req_data["details"]["approval_id"]

    async with gateway_env.http_client() as client:
        assert (
            await client.post(
                f"/v1/approvals/{approval_id}/approve",
                headers={"Authorization": f"Bearer {approver_tok}"},
            )
        ).status_code == 200

    # 3. Attempting merge with a DIFFERENT head_sha triggers APPROVAL_TAMPERED
    new_sha = "deadbeef" * 5
    async with gateway_env.open_mcp(
        responder_tok,
        headers={
            "Idempotency-Key": "idem-sha-tamper",
            "X-Approval-Id": approval_id,
            "X-Incident-Id": inc_id,
        },
    ) as session:
        tampered = await session.call_tool(
            "github__merge_pr",
            {**merge_args, "head_sha": new_sha},
        )
        assert tampered.isError
        assert _parse_tool_result(tampered)["code"] == "APPROVAL_TAMPERED"

    # 4. If a new commit is pushed to PR #43 after approval, backend rejects approved_sha!
    gateway_env.github_store.update_pr_head("acme/payments-api", 43, new_sha)
    async with gateway_env.open_mcp(
        responder_tok,
        headers={
            "Idempotency-Key": "idem-sha-stale-head",
            "X-Approval-Id": approval_id,
            "X-Incident-Id": inc_id,
        },
    ) as session:
        stale_merge = await session.call_tool("github__merge_pr", merge_args)
        assert stale_merge.isError
        assert _parse_tool_result(stale_merge)["code"] == "DOWNSTREAM_ERROR"
        assert gateway_env.github_store.get_pr("acme/payments-api", 43)["merged"] is False

    # 5. Request fresh approval for new_sha and execute -> succeeds
    async with gateway_env.open_mcp(
        responder_tok, headers={"Idempotency-Key": "idem-sha-fresh", "X-Incident-Id": inc_id}
    ) as session:
        req2 = await session.call_tool("github__merge_pr", {**merge_args, "head_sha": new_sha})
        approval_id_2 = _parse_tool_result(req2)["details"]["approval_id"]

    async with gateway_env.http_client() as client:
        assert (
            await client.post(
                f"/v1/approvals/{approval_id_2}/approve",
                headers={"Authorization": f"Bearer {approver_tok}"},
            )
        ).status_code == 200

    async with gateway_env.open_mcp(
        responder_tok,
        headers={
            "Idempotency-Key": "idem-sha-fresh",
            "X-Approval-Id": approval_id_2,
            "X-Incident-Id": inc_id,
        },
    ) as session:
        ok_merge = await session.call_tool("github__merge_pr", {**merge_args, "head_sha": new_sha})
        assert not ok_merge.isError
        assert _parse_tool_result(ok_merge)["merged"] is True
        assert _parse_tool_result(ok_merge)["head_sha"] == new_sha
