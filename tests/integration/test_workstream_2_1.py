"""Integration tests for Workstream 2.1: alert intake, job queue, and worker daemon."""

import hashlib
import hmac
import json

import pytest
import sqlalchemy as sa

from apps.agent_worker import (
    AgentWorkerDaemon,
    McpGatewayClient,
    ResilientLLMRouter,
    ScriptedAdversarialSimulatorAdapter,
    TriageAgentWorker,
)
from apps.agent_worker.worker import _build_serve_parser
from apps.shared.config import GatewaySettings
from apps.shared.contracts import AgentJobStatus, AgentJobType, ErrorCode
from apps.shared.db.models import Incident
from apps.shared.db.repositories import AgentJobRepo, ApprovalRepo
from tests.conftest import TEST_JWT_SECRET, GatewayTestEnv, build_gateway_test_env


def _sign_alert(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


async def test_alert_intake_hmac_dedupe_and_rbac() -> None:
    webhook_secret = "alert-webhook-secret-at-least-32-bytes"
    settings_override = GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        ALERT_WEBHOOK_SECRET=webhook_secret,
        MAX_REQUEST_BYTES=4096,
    )
    async with build_gateway_test_env(settings_override=settings_override) as env:
        intake_tok = env.mint_jwt(role="intake", sub="pagerduty-webhook")
        agent_tok = env.mint_jwt(role="triage_agent", sub="agent-1")

        payload = {
            "alert_id": "pd-inc-9001",
            "service": "payments-api",
            "severity": "sev1",
            "title": "QueuePool saturation on capture",
            "description": "HTTP 500 spikes following PR #42",
            "repo": "acme/payments-api",
            "pr_number": 42,
            "trace_id": "tr-pay-9001",
            "require_remediation_write": True,
            "max_steps": 8,
        }
        raw = json.dumps(payload).encode("utf-8")

        async with env.http_client() as client:
            # triage_agent cannot create alerts/incidents
            r_forbid = await client.post(
                "/v1/alerts",
                headers={
                    "Authorization": f"Bearer {agent_tok}",
                    "X-Alert-Signature": _sign_alert(raw, webhook_secret),
                    "Content-Type": "application/json",
                },
                content=raw,
            )
            assert r_forbid.status_code == 403

            # Missing or bad HMAC fails closed with 401
            r_nosig = await client.post(
                "/v1/alerts",
                headers={
                    "Authorization": f"Bearer {intake_tok}",
                    "Content-Type": "application/json",
                },
                content=raw,
            )
            assert r_nosig.status_code == 401

            r_badsig = await client.post(
                "/v1/alerts",
                headers={
                    "Authorization": f"Bearer {intake_tok}",
                    "X-Alert-Signature": "sha256=" + ("0" * 64),
                    "Content-Type": "application/json",
                },
                content=raw,
            )
            assert r_badsig.status_code == 401

            # Oversized payload rejected with 413
            big_raw = json.dumps({**payload, "description": "x" * 5000}).encode("utf-8")
            r_big = await client.post(
                "/v1/alerts",
                headers={
                    "Authorization": f"Bearer {intake_tok}",
                    "X-Alert-Signature": _sign_alert(big_raw, webhook_secret),
                    "Content-Type": "application/json",
                },
                content=big_raw,
            )
            assert r_big.status_code == 413

            # First valid intake -> 201 Created, deduplicated=False
            r1 = await client.post(
                "/v1/alerts",
                headers={
                    "Authorization": f"Bearer {intake_tok}",
                    "X-Alert-Signature": _sign_alert(raw, webhook_secret),
                    "Content-Type": "application/json",
                },
                content=raw,
            )
            assert r1.status_code == 201, r1.text
            d1 = r1.json()
            assert d1["deduplicated"] is False
            assert d1["incident"]["service"] == "payments-api"
            assert d1["job"]["job_type"] == AgentJobType.TRIAGE.value
            assert d1["job"]["status"] == AgentJobStatus.PENDING.value

            # Duplicate alert_id -> 200 OK, deduplicated=True, same incident and job
            r2 = await client.post(
                "/v1/alerts",
                headers={
                    "Authorization": f"Bearer {intake_tok}",
                    "X-Alert-Signature": _sign_alert(raw, webhook_secret),
                    "Content-Type": "application/json",
                },
                content=raw,
            )
            assert r2.status_code == 200, r2.text
            d2 = r2.json()
            assert d2["deduplicated"] is True
            assert d2["incident"]["id"] == d1["incident"]["id"]
            assert d2["job"]["id"] == d1["job"]["id"]

        # Only 1 Incident row exists in DB
        async with env.session_factory() as session:
            count = (await session.execute(sa.select(sa.func.count(Incident.id)))).scalar_one()
            assert count == 1


async def test_agent_worker_daemon_end_to_end_triage_and_auto_resume(
    gateway_env: GatewayTestEnv,
) -> None:
    intake_tok = gateway_env.mint_jwt(role="intake", sub="alert-intake")
    agent_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-daemon-1")
    approver_tok = gateway_env.mint_jwt(role="approver", sub="oncall-human")
    admin_tok = gateway_env.mint_jwt(role="admin", sub="sec-admin")

    async with gateway_env.http_client() as client:
        alert_resp = await client.post(
            "/v1/alerts",
            headers={"Authorization": f"Bearer {intake_tok}"},
            json={
                "alert_id": "alt-e2e-1",
                "service": "payments-api",
                "severity": "sev1",
                "title": "QueuePool saturation on capture",
                "description": "HTTP 500 spikes following PR #42",
                "repo": "acme/payments-api",
                "pr_number": 42,
                "trace_id": "tr-pay-9001",
                "require_remediation_write": True,
                "max_steps": 8,
            },
        )
        assert alert_resp.status_code == 201, alert_resp.text
        alert_data = alert_resp.json()
        incident_id = alert_data["incident"]["id"]
        triage_job_id = alert_data["job"]["id"]

    async def _token_provider() -> str:
        return agent_tok

    mcp_client = McpGatewayClient(
        gateway_url="http://testserver",
        asgi_app=gateway_env.app,
        token_provider=_token_provider,
    )
    router = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())
    worker = TriageAgentWorker(mcp_client=mcp_client, llm_router=router)
    daemon = AgentWorkerDaemon(
        worker=worker,
        mcp_client=mcp_client,
        worker_id="wrk-test-1",
        poll_interval_seconds=0.1,
        lease_seconds=30,
        environment="test",
        checkpoint_backend="memory",
    )

    # 1. Daemon claims and runs triage until HITL pause
    assert await daemon.run_once() is True
    # Queue is empty until human approves
    assert await daemon.run_once() is False

    async with gateway_env.http_client() as client:
        job_resp = await client.get(
            f"/v1/jobs/{triage_job_id}",
            headers={"Authorization": f"Bearer {agent_tok}"},
        )
        assert job_resp.status_code == 200
        job_data = job_resp.json()
        assert job_data["status"] == AgentJobStatus.AWAITING_APPROVAL.value
        approval_id = job_data["approval_id"]
        assert approval_id is not None

        # 2. Human approves -> automatically enqueues resume job
        apr_resp = await client.post(
            f"/v1/approvals/{approval_id}/approve",
            headers={"Authorization": f"Bearer {approver_tok}"},
            json={"reason": "Confirmed root cause"},
        )
        assert apr_resp.status_code == 200, apr_resp.text

    # 3. Daemon claims resume job, completes execution, updates incident
    assert await daemon.run_once() is True

    async with gateway_env.http_client() as client:
        inc_resp = await client.get(
            f"/v1/incidents/{incident_id}",
            headers={"Authorization": f"Bearer {approver_tok}"},
        )
        assert inc_resp.status_code == 200
        inc_data = inc_resp.json()
        assert inc_data["status"] == "triaged"
        assert inc_data["triage_report"] is not None

        jobs_resp = await client.get(
            "/v1/jobs",
            params={"incident_id": incident_id},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert jobs_resp.status_code == 200
        jobs = jobs_resp.json()
        assert len(jobs) == 2
        assert all(j["status"] == AgentJobStatus.COMPLETED.value for j in jobs)

        audit_resp = await client.post(
            "/v1/audit/verify",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert audit_resp.status_code == 200
        assert audit_resp.json()["valid"] is True


async def test_complete_awaiting_approval_race_enqueues_resume_job(
    gateway_env: GatewayTestEnv,
) -> None:
    intake_tok = gateway_env.mint_jwt(role="intake", sub="alert-intake")
    agent_tok = gateway_env.mint_jwt(role="triage_agent", sub="agent-race")
    approver_tok = gateway_env.mint_jwt(role="approver", sub="approver-race")

    async with gateway_env.http_client() as client:
        r_alert = await client.post(
            "/v1/alerts",
            headers={"Authorization": f"Bearer {intake_tok}"},
            json={
                "alert_id": "alt-race-1",
                "service": "payments-api",
                "severity": "sev2",
                "title": "Race test",
                "description": "Approval happens before /complete",
            },
        )
        assert r_alert.status_code == 201
        inc_id = r_alert.json()["incident"]["id"]
        job_id = r_alert.json()["job"]["id"]
        thread_id = r_alert.json()["job"]["thread_id"]

        r_claim = await client.post(
            "/v1/jobs/claim",
            headers={"Authorization": f"Bearer {agent_tok}"},
            json={"worker_id": "wrk-race"},
        )
        assert r_claim.status_code == 200

    # Create and approve an approval in DB before worker reports awaiting_approval
    async with gateway_env.session_factory() as session:
        apr = await ApprovalRepo(session).create_approval(
            tenant_id="default",
            requested_by="agent-race",
            tool_name="github__post_pr_comment",
            tool_schema_hash="sh1",
            args_hash="ah1",
            args_redacted={"pr_number": 42},
            risk_level="medium",
            incident_id=inc_id,
        )
        await session.commit()
        apr_id = apr.id

    async with gateway_env.http_client() as client:
        r_app = await client.post(
            f"/v1/approvals/{apr_id}/approve",
            headers={"Authorization": f"Bearer {approver_tok}"},
            json={"reason": "Fast approval"},
        )
        assert r_app.status_code == 200

        r_complete = await client.post(
            f"/v1/jobs/{job_id}/complete",
            headers={"Authorization": f"Bearer {agent_tok}"},
            json={
                "worker_id": "wrk-race",
                "outcome": "awaiting_approval",
                "thread_id": thread_id,
                "pending_approval_id": apr_id,
            },
        )
        assert r_complete.status_code == 200, r_complete.text
        assert r_complete.json()["status"] == AgentJobStatus.COMPLETED.value

    async with gateway_env.session_factory() as session:
        jobs = await AgentJobRepo(session).list_jobs("default", incident_id=inc_id)
        resume_jobs = [j for j in jobs if j.job_type == AgentJobType.RESUME.value]
        assert len(resume_jobs) == 1
        assert resume_jobs[0].approval_id == apr_id
        assert resume_jobs[0].approval_decision == "approved"
        assert resume_jobs[0].status == AgentJobStatus.PENDING.value


async def test_daemon_fail_closed_memory_in_production_and_cli_parser(
    gateway_env: GatewayTestEnv,
) -> None:
    agent_tok = gateway_env.mint_jwt(role="triage_agent", sub="agent-fc")
    mcp_client = McpGatewayClient(
        gateway_url="http://testserver",
        jwt_token=agent_tok,
        asgi_app=gateway_env.app,
    )
    worker = TriageAgentWorker(
        mcp_client=mcp_client,
        llm_router=ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter()),
    )
    with pytest.raises(ValueError, match="production"):
        AgentWorkerDaemon(
            worker=worker,
            mcp_client=mcp_client,
            environment="production",
            checkpoint_backend="memory",
        )

    parser = _build_serve_parser()
    parsed = parser.parse_args(
        [
            "--gateway-url",
            "http://localhost:9000",
            "--poll-interval",
            "1.5",
            "--lease-seconds",
            "90",
            "--drain-timeout",
            "10",
            "--max-idle-seconds",
            "5",
            "--worker-id",
            "wrk-cli-1",
            "--checkpoint-backend",
            "sqlite",
        ]
    )
    assert parsed.gateway_url == "http://localhost:9000"
    assert parsed.poll_interval == 1.5
    assert parsed.lease_seconds == 90
    assert parsed.drain_timeout == 10.0
    assert parsed.max_idle_seconds == 5.0
    assert parsed.worker_id == "wrk-cli-1"
    assert parsed.checkpoint_backend == "sqlite"
    assert ErrorCode.CONFLICT.value == "CONFLICT"
