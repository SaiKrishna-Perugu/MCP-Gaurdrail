"""Tests for persistent LangGraph checkpointers (Memory, SQLite, PostgreSQL) and CLI resume."""

import argparse
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

from apps.agent_worker import (
    McpGatewayClient,
    ResilientLLMRouter,
    ScriptedAdversarialSimulatorAdapter,
    TriageAgentWorker,
    TriageInput,
    normalize_postgres_checkpoint_url,
    open_checkpointer,
)
from apps.agent_worker.checkpointer import _sanitize_checkpoint_target
from apps.agent_worker.worker import _validate_cli_args, main
from apps.shared.config import GatewaySettings
from tests.conftest import GatewayTestEnv

_PG_TEST_URL = os.getenv("TEST_CHECKPOINT_POSTGRES_URL")


async def _create_incident(gateway_env: GatewayTestEnv, _token: str) -> str:
    intake_tok = gateway_env.mint_jwt(role="intake", sub="intake-ckpt-test")
    async with gateway_env.http_client() as client:
        resp = await client.post(
            "/v1/incidents",
            headers={"Authorization": f"Bearer {intake_tok}"},
            json={
                "service": "payments-api",
                "severity": "sev1",
                "title": "QueuePool saturation on capture",
                "description": "500 spikes starting after PR #42",
            },
        )
        assert resp.status_code == 201, resp.text
        return str(resp.json()["id"])


async def _verify_audit_chain(gateway_env: GatewayTestEnv, admin_token: str) -> dict[str, Any]:
    async with gateway_env.http_client() as client:
        resp = await client.post(
            "/v1/audit/verify",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert resp.status_code == 200, resp.text
        data: dict[str, Any] = resp.json()
        return data


def test_normalize_postgres_checkpoint_url_variants() -> None:
    assert (
        normalize_postgres_checkpoint_url(
            "  postgresql+asyncpg://user:pass@db.internal:5432/ckpt?sslmode=require  "
        )
        == "postgresql://user:pass@db.internal:5432/ckpt?sslmode=require"
    )
    assert (
        normalize_postgres_checkpoint_url("postgresql+psycopg://user:pass@localhost/ckpt")
        == "postgresql://user:pass@localhost/ckpt"
    )
    assert (
        normalize_postgres_checkpoint_url(
            "postgres://user:pass@localhost:5433/ckpt?sslmode=disable"
        )
        == "postgresql://user:pass@localhost:5433/ckpt?sslmode=disable"
    )
    assert (
        normalize_postgres_checkpoint_url("postgresql://localhost:5432/ckpt")
        == "postgresql://localhost:5432/ckpt"
    )

    for bad_url in ("", "   ", "sqlite:///tmp/ckpt.db", "http://localhost:5432/ckpt"):
        with pytest.raises(ValueError):
            normalize_postgres_checkpoint_url(bad_url)

    with pytest.raises(ValueError, match="hostname"):
        normalize_postgres_checkpoint_url("postgresql:///ckpt")


def test_sanitize_checkpoint_target_redacts_credentials() -> None:
    sanitized = _sanitize_checkpoint_target(
        "postgres",
        "postgresql://ckpt_user:super-secret-pass@db.internal:5432/mcp_checkpoint?sslmode=require",
    )
    assert "ckpt_user" not in sanitized
    assert "super-secret-pass" not in sanitized
    assert sanitized == "postgresql://db.internal:5432/mcp_checkpoint?sslmode=require"

    assert _sanitize_checkpoint_target("sqlite", "./data/checkpoints.db") == "./data/checkpoints.db"


async def test_open_checkpointer_memory_and_validation() -> None:
    settings = GatewaySettings(JWT_SECRET="test-secret-at-least-32-bytes-long!!")
    async with open_checkpointer(settings, backend="memory") as saver:
        assert isinstance(saver, MemorySaver)

    with pytest.raises(ValueError, match="CHECKPOINT_DATABASE_URL"):
        async with open_checkpointer(settings, backend="postgres", postgres_url="   "):
            pass

    with pytest.raises(ValueError, match="Unsupported CHECKPOINT_BACKEND"):
        async with open_checkpointer(settings, backend="redis"):
            pass

    with pytest.raises(ValueError, match="CHECKPOINT_POOL_MIN_SIZE"):
        async with open_checkpointer(
            settings,
            backend="postgres",
            postgres_url="postgresql://user:pass@127.0.0.1:5433/mcp_checkpoint",
            pool_min_size=0,
        ):
            pass

    with pytest.raises(ValueError, match="CHECKPOINT_POOL_MAX_SIZE"):
        async with open_checkpointer(
            settings,
            backend="postgres",
            postgres_url="postgresql://user:pass@127.0.0.1:5433/mcp_checkpoint",
            pool_min_size=4,
            pool_max_size=2,
        ):
            pass


async def test_resume_hitl_missing_thread_raises_value_error(gateway_env: GatewayTestEnv) -> None:
    triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-missing-1")
    client = McpGatewayClient(
        gateway_url="http://testserver/mcp",
        jwt_token=triage_tok,
        asgi_app=gateway_env.app,
    )
    router = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())
    worker = TriageAgentWorker(mcp_client=client, llm_router=router)

    with pytest.raises(ValueError, match="No persisted checkpoint found"):
        await worker.resume_hitl(
            thread_id="nonexistent-thread-id",
            decision="approved",
            approval_id="apr_missing",
        )


def test_cli_resume_validation_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = GatewaySettings(
        JWT_SECRET="test-secret-at-least-32-bytes-long!!",
        CHECKPOINT_BACKEND="memory",
    )

    with pytest.raises(ValueError, match="persistent checkpoint backend"):
        _validate_cli_args(
            argparse.Namespace(
                resume=True,
                checkpoint_backend=None,
                thread_id="t1",
                decision="approved",
                approval_id="apr_1",
            ),
            settings,
        )

    with pytest.raises(ValueError, match="--thread-id"):
        _validate_cli_args(
            argparse.Namespace(
                resume=True,
                checkpoint_backend="sqlite",
                thread_id="",
                decision="approved",
                approval_id="apr_1",
            ),
            settings,
        )

    with pytest.raises(ValueError, match="--decision"):
        _validate_cli_args(
            argparse.Namespace(
                resume=True,
                checkpoint_backend="sqlite",
                thread_id="t1",
                decision=None,
                approval_id=None,
            ),
            settings,
        )

    with pytest.raises(ValueError, match="--approval-id"):
        _validate_cli_args(
            argparse.Namespace(
                resume=True,
                checkpoint_backend="sqlite",
                thread_id="t1",
                decision="approved",
                approval_id=None,
            ),
            settings,
        )

    _validate_cli_args(
        argparse.Namespace(
            resume=True,
            checkpoint_backend="sqlite",
            thread_id="t1",
            decision="approved",
            approval_id="apr_123",
        ),
        settings,
    )
    _validate_cli_args(
        argparse.Namespace(
            resume=True,
            checkpoint_backend="postgres",
            thread_id="t1",
            decision="rejected",
            approval_id=None,
        ),
        settings,
    )

    monkeypatch.setattr(
        "sys.argv",
        ["worker", "--checkpoint-backend", "memory", "--resume", "--thread-id", "t1"],
    )
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code != 0


async def test_sqlite_cross_restart_hitl_approval(
    gateway_env: GatewayTestEnv,
    tmp_path: Path,
) -> None:
    triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-sqlite-approve")
    approver_tok = gateway_env.mint_jwt(role="approver", sub="oncall-sqlite-1")
    admin_tok = gateway_env.mint_jwt(role="admin", sub="admin-sqlite-1")
    incident_id = await _create_incident(gateway_env, triage_tok)

    sqlite_file = str(tmp_path / "nested" / "checkpoints_approve.db")
    thread_id = f"sqlite-approve-{uuid.uuid4().hex[:8]}"
    settings = GatewaySettings(JWT_SECRET="test-secret-at-least-32-bytes-long!!")

    client_1 = McpGatewayClient(
        gateway_url="http://testserver/mcp",
        jwt_token=triage_tok,
        asgi_app=gateway_env.app,
    )
    router_1 = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())

    async with open_checkpointer(settings, backend="sqlite", sqlite_path=sqlite_file) as ckpt_1:
        assert isinstance(ckpt_1, AsyncSqliteSaver)
        worker_1 = TriageAgentWorker(
            mcp_client=client_1,
            llm_router=router_1,
            checkpointer=ckpt_1,
        )
        paused = await worker_1.start_triage(
            TriageInput(
                incident_id=incident_id,
                title="QueuePool saturation on capture",
                description="HTTP 500 spikes following PR #42",
                service="payments-api",
                repo="acme/payments-api",
                pr_number=42,
                require_remediation_write=True,
            ),
            thread_id=thread_id,
        )

    assert Path(sqlite_file).exists()
    assert paused.status == "awaiting_approval"
    assert paused.pending_approval is not None
    approval_id = paused.pending_approval.approval_id
    assert len(gateway_env.github_store.mutations) == 0

    async with gateway_env.http_client() as http:
        approve_resp = await http.post(
            f"/v1/approvals/{approval_id}/approve",
            headers={"Authorization": f"Bearer {approver_tok}"},
            json={"reason": "Approved across worker restart"},
        )
        assert approve_resp.status_code == 200, approve_resp.text

    client_2 = McpGatewayClient(
        gateway_url="http://testserver/mcp",
        jwt_token=triage_tok,
        asgi_app=gateway_env.app,
    )
    router_2 = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())

    async with open_checkpointer(settings, backend="sqlite", sqlite_path=sqlite_file) as ckpt_2:
        worker_2 = TriageAgentWorker(
            mcp_client=client_2,
            llm_router=router_2,
            checkpointer=ckpt_2,
        )
        completed = await worker_2.resume_hitl(
            thread_id=thread_id,
            decision="approved",
            approval_id=approval_id,
            reason="Approved across worker restart",
        )

    assert completed.status == "completed"
    assert completed.report is not None
    assert len(gateway_env.github_store.mutations) == 1
    assert gateway_env.github_store.mutations[0]["action"] == "post_pr_comment"

    audit_check = await _verify_audit_chain(gateway_env, admin_tok)
    assert audit_check["valid"] is True


async def test_sqlite_cross_restart_hitl_rejection(
    gateway_env: GatewayTestEnv,
    tmp_path: Path,
) -> None:
    triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-sqlite-reject")
    approver_tok = gateway_env.mint_jwt(role="approver", sub="oncall-sqlite-2")
    incident_id = await _create_incident(gateway_env, triage_tok)

    sqlite_file = str(tmp_path / "checkpoints_reject.db")
    thread_id = f"sqlite-reject-{uuid.uuid4().hex[:8]}"
    settings = GatewaySettings(JWT_SECRET="test-secret-at-least-32-bytes-long!!")

    client_1 = McpGatewayClient(
        gateway_url="http://testserver/mcp",
        jwt_token=triage_tok,
        asgi_app=gateway_env.app,
    )
    router_1 = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())

    async with open_checkpointer(settings, backend="sqlite", sqlite_path=sqlite_file) as ckpt_1:
        worker_1 = TriageAgentWorker(
            mcp_client=client_1,
            llm_router=router_1,
            checkpointer=ckpt_1,
        )
        paused = await worker_1.start_triage(
            TriageInput(
                incident_id=incident_id,
                title="QueuePool saturation on capture",
                description="HTTP 500 spikes following PR #42",
                service="payments-api",
                repo="acme/payments-api",
                pr_number=42,
                require_remediation_write=True,
            ),
            thread_id=thread_id,
        )

    assert paused.status == "awaiting_approval"
    assert paused.pending_approval is not None
    approval_id = paused.pending_approval.approval_id

    async with gateway_env.http_client() as http:
        reject_resp = await http.post(
            f"/v1/approvals/{approval_id}/reject",
            headers={"Authorization": f"Bearer {approver_tok}"},
            json={"reason": "Rejected across worker restart"},
        )
        assert reject_resp.status_code == 200, reject_resp.text

    client_2 = McpGatewayClient(
        gateway_url="http://testserver/mcp",
        jwt_token=triage_tok,
        asgi_app=gateway_env.app,
    )
    router_2 = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())

    async with open_checkpointer(settings, backend="sqlite", sqlite_path=sqlite_file) as ckpt_2:
        worker_2 = TriageAgentWorker(
            mcp_client=client_2,
            llm_router=router_2,
            checkpointer=ckpt_2,
        )
        completed = await worker_2.resume_hitl(
            thread_id=thread_id,
            decision="rejected",
            approval_id=approval_id,
            reason="Rejected across worker restart",
        )

    assert completed.status == "completed"
    assert completed.report is not None
    assert len(gateway_env.github_store.mutations) == 0
    assert any(obs.error_code == "HITL_REJECTED" for obs in completed.tool_history)


@pytest.mark.skipif(not _PG_TEST_URL, reason="TEST_CHECKPOINT_POSTGRES_URL not set")
async def test_postgres_cross_restart_hitl_approval(gateway_env: GatewayTestEnv) -> None:
    assert _PG_TEST_URL is not None
    triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-pg-approve")
    approver_tok = gateway_env.mint_jwt(role="approver", sub="oncall-pg-1")
    admin_tok = gateway_env.mint_jwt(role="admin", sub="admin-pg-1")
    incident_id = await _create_incident(gateway_env, triage_tok)

    thread_id = f"pg-hitl-approve-{uuid.uuid4().hex[:8]}"
    settings = GatewaySettings(JWT_SECRET="test-secret-at-least-32-bytes-long!!")

    client_1 = McpGatewayClient(
        gateway_url="http://testserver/mcp",
        jwt_token=triage_tok,
        asgi_app=gateway_env.app,
    )
    router_1 = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())

    async with open_checkpointer(settings, backend="postgres", postgres_url=_PG_TEST_URL) as ckpt_1:
        assert isinstance(ckpt_1, AsyncPostgresSaver)
        worker_1 = TriageAgentWorker(
            mcp_client=client_1,
            llm_router=router_1,
            checkpointer=ckpt_1,
        )
        paused = await worker_1.start_triage(
            TriageInput(
                incident_id=incident_id,
                title="QueuePool saturation on capture",
                description="HTTP 500 spikes following PR #42",
                service="payments-api",
                repo="acme/payments-api",
                pr_number=42,
                require_remediation_write=True,
            ),
            thread_id=thread_id,
        )

    assert paused.status == "awaiting_approval"
    assert paused.pending_approval is not None
    approval_id = paused.pending_approval.approval_id
    assert len(gateway_env.github_store.mutations) == 0

    async with gateway_env.http_client() as http:
        approve_resp = await http.post(
            f"/v1/approvals/{approval_id}/approve",
            headers={"Authorization": f"Bearer {approver_tok}"},
            json={"reason": "Approved in Postgres persistence test"},
        )
        assert approve_resp.status_code == 200, approve_resp.text

    client_2 = McpGatewayClient(
        gateway_url="http://testserver/mcp",
        jwt_token=triage_tok,
        asgi_app=gateway_env.app,
    )
    router_2 = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())

    async with open_checkpointer(settings, backend="postgres", postgres_url=_PG_TEST_URL) as ckpt_2:
        assert isinstance(ckpt_2, AsyncPostgresSaver)
        worker_2 = TriageAgentWorker(
            mcp_client=client_2,
            llm_router=router_2,
            checkpointer=ckpt_2,
        )
        completed = await worker_2.resume_hitl(
            thread_id=thread_id,
            decision="approved",
            approval_id=approval_id,
            reason="Approved in Postgres persistence test",
        )

    assert completed.status == "completed"
    assert completed.report is not None
    assert len(gateway_env.github_store.mutations) == 1
    assert gateway_env.github_store.mutations[0]["action"] == "post_pr_comment"

    audit_check = await _verify_audit_chain(gateway_env, admin_tok)
    assert audit_check["valid"] is True


@pytest.mark.skipif(not _PG_TEST_URL, reason="TEST_CHECKPOINT_POSTGRES_URL not set")
async def test_postgres_cross_restart_hitl_rejection(gateway_env: GatewayTestEnv) -> None:
    assert _PG_TEST_URL is not None
    triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-pg-reject")
    approver_tok = gateway_env.mint_jwt(role="approver", sub="oncall-pg-2")
    admin_tok = gateway_env.mint_jwt(role="admin", sub="admin-pg-2")
    incident_id = await _create_incident(gateway_env, triage_tok)

    thread_id = f"pg-hitl-reject-{uuid.uuid4().hex[:8]}"
    settings = GatewaySettings(JWT_SECRET="test-secret-at-least-32-bytes-long!!")

    client_1 = McpGatewayClient(
        gateway_url="http://testserver/mcp",
        jwt_token=triage_tok,
        asgi_app=gateway_env.app,
    )
    router_1 = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())

    async with open_checkpointer(settings, backend="postgres", postgres_url=_PG_TEST_URL) as ckpt_1:
        worker_1 = TriageAgentWorker(
            mcp_client=client_1,
            llm_router=router_1,
            checkpointer=ckpt_1,
        )
        paused = await worker_1.start_triage(
            TriageInput(
                incident_id=incident_id,
                title="QueuePool saturation on capture",
                description="HTTP 500 spikes following PR #42",
                service="payments-api",
                repo="acme/payments-api",
                pr_number=42,
                require_remediation_write=True,
            ),
            thread_id=thread_id,
        )

    assert paused.status == "awaiting_approval"
    assert paused.pending_approval is not None
    approval_id = paused.pending_approval.approval_id

    async with gateway_env.http_client() as http:
        reject_resp = await http.post(
            f"/v1/approvals/{approval_id}/reject",
            headers={"Authorization": f"Bearer {approver_tok}"},
            json={"reason": "Rejected in Postgres persistence test"},
        )
        assert reject_resp.status_code == 200, reject_resp.text

    client_2 = McpGatewayClient(
        gateway_url="http://testserver/mcp",
        jwt_token=triage_tok,
        asgi_app=gateway_env.app,
    )
    router_2 = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())

    async with open_checkpointer(settings, backend="postgres", postgres_url=_PG_TEST_URL) as ckpt_2:
        worker_2 = TriageAgentWorker(
            mcp_client=client_2,
            llm_router=router_2,
            checkpointer=ckpt_2,
        )
        completed = await worker_2.resume_hitl(
            thread_id=thread_id,
            decision="rejected",
            approval_id=approval_id,
            reason="Rejected in Postgres persistence test",
        )

    assert completed.status == "completed"
    assert completed.report is not None
    assert len(gateway_env.github_store.mutations) == 0
    assert any(obs.error_code == "HITL_REJECTED" for obs in completed.tool_history)

    audit_check = await _verify_audit_chain(gateway_env, admin_tok)
    assert audit_check["valid"] is True
