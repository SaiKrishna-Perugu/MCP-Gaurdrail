"""Real PostgreSQL + pgvector end-to-end gateway, Alembic, and concurrency test suite."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import httpx
import pytest
import sqlalchemy as sa
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi import FastAPI
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from psycopg import sql as psycopg_sql
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from apps.agent_worker import (
    AgentWorkerDaemon,
    McpGatewayClient,
    ResilientLLMRouter,
    ScriptedAdversarialSimulatorAdapter,
    TriageAgentWorker,
)
from apps.agent_worker.checkpointer import open_checkpointer
from apps.agent_worker.state import TriageInput
from apps.gateway.app import create_gateway_app
from apps.gateway.audit_anchor import AuditAnchorService, LocalWormFileAnchorSink
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.gateway.injection_signals import load_injection_warnings, record_injection_signal
from apps.gateway.metrics import GatewayMetrics
from apps.gateway.notifications import claim_notifications, queue_abandoned_jobs
from apps.gateway.policy import PolicyConfig, PolicyEngine
from apps.gateway.reaper import BackgroundReaper
from apps.mcp_servers.github_server import GitHubStore
from apps.mcp_servers.github_server import create_app as create_github_app
from apps.mcp_servers.github_server.backends import MockGitHubBackend
from apps.mcp_servers.logs_server import LogsStore
from apps.mcp_servers.logs_server import create_app as create_logs_app
from apps.mcp_servers.runbooks_server import create_app as create_runbooks_app
from apps.shared.canonical import compute_args_fingerprint
from apps.shared.config import GatewaySettings, get_settings
from apps.shared.contracts import (
    AgentJobStatus,
    AgentJobType,
    ApprovalStatus,
    ErrorCode,
    GuardrailError,
)
from apps.shared.db.engine import create_async_db_engine, create_session_factory
from apps.shared.db.models import (
    AgentJob,
    Approval,
    AuditEvent,
    BudgetUsage,
    DailyBudgetUsage,
    IdempotencyLedger,
    Incident,
    RevokedToken,
)
from apps.shared.db.repositories import (
    AgentJobRepo,
    ApprovalRepo,
    AuditRepo,
    IncidentRepo,
    RunbookRepo,
    TokenRevocationRepo,
)
from apps.shared.db.roles import apply_checkpoint_grants, apply_post_migration_grants
from apps.shared.injection import InjectionScanResult
from scripts.dr_drill import export_backup, restore_backup, verify_all_audit_chains
from tests.conftest import (
    TEST_GITHUB_TOKEN,
    TEST_JWT_SECRET,
    TEST_LOGS_TOKEN,
    TEST_RUNBOOKS_TOKEN,
    MutableClock,
    make_asgi_client_factory,
    mint_jwt,
)

PG_URL = os.getenv("TEST_DATABASE_URL") or os.getenv("POSTGRES_TEST_URL")

pytestmark = pytest.mark.skipif(
    not PG_URL,
    reason="TEST_DATABASE_URL / POSTGRES_TEST_URL not set",
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_ALEMBIC_INI = _REPO_ROOT / "alembic.ini"
_MIGRATIONS_DIR = _REPO_ROOT / "apps" / "shared" / "db" / "migrations"
_POLICY_PATH = _REPO_ROOT / "policies" / "rbac.yaml"
_DB_NAME_RE = re.compile(r"^test_gw_[0-9a-f]{12}$")


def _parse_pg_urls(raw_url: str) -> tuple[URL, URL]:
    """Normalize TEST_DATABASE_URL into (asyncpg_base_url, admin_url)."""
    parsed = make_url(raw_url.strip())
    if parsed.drivername not in {
        "postgresql",
        "postgres",
        "postgresql+asyncpg",
        "postgresql+psycopg",
    }:
        raise ValueError(f"Unsupported PostgreSQL driver in URL: {parsed.drivername!r}")
    async_url = parsed.set(drivername="postgresql+asyncpg")
    admin_db = async_url.database or "postgres"
    admin_url = async_url.set(database=admin_db)
    return async_url, admin_url


async def _run_alembic(db_url: str, action: Literal["upgrade", "downgrade"], revision: str) -> None:
    """Run Alembic migrations programmatically against an isolated Postgres database URL."""
    cfg = AlembicConfig(str(_ALEMBIC_INI))
    cfg.set_main_option("script_location", str(_MIGRATIONS_DIR))
    cfg.set_main_option("sqlalchemy.url", db_url)
    prev_db_url = os.environ.get("DATABASE_URL")
    prev_migrate_url = os.environ.pop("MIGRATE_DATABASE_URL", None)
    os.environ["DATABASE_URL"] = db_url
    get_settings.cache_clear()
    try:
        if action == "upgrade":
            await asyncio.to_thread(alembic_command.upgrade, cfg, revision)
        else:
            await asyncio.to_thread(alembic_command.downgrade, cfg, revision)
    finally:
        if prev_db_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = prev_db_url
        if prev_migrate_url is not None:
            os.environ["MIGRATE_DATABASE_URL"] = prev_migrate_url
        get_settings.cache_clear()


def _parse_tool_result(result: Any) -> dict[str, Any]:
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    assert result.content
    first = result.content[0]
    parsed = json.loads(getattr(first, "text", "{}"))
    assert isinstance(parsed, dict)
    return parsed


class FaultInjectingGitHubBackend(MockGitHubBackend):
    """MockGitHubBackend with configurable pre-write / post-write fault injection."""

    def __init__(self, store: GitHubStore | None = None) -> None:
        super().__init__(store=store)
        self.fault_mode: Literal["none", "after_write", "before_write"] = "none"
        self.fault_actions: set[str] | None = None
        self.write_delay_seconds: float = 0.0

    def _should_fault(self, action: str) -> bool:
        if self.fault_mode == "none":
            return False
        return self.fault_actions is None or action in self.fault_actions

    async def _run_write(
        self,
        action: str,
        fn: Callable[[], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        if self.write_delay_seconds > 0:
            await asyncio.sleep(self.write_delay_seconds)
        if self.fault_mode == "before_write" and self._should_fault(action):
            raise TimeoutError(f"Simulated downstream timeout before {action}")
        result = await fn()
        if self.fault_mode == "after_write" and self._should_fault(action):
            raise TimeoutError(f"Simulated downstream timeout after {action}")
        return result

    async def post_pr_comment(self, repo: str, pr_number: int, body: str) -> dict[str, Any]:
        return await self._run_write(
            "post_pr_comment",
            lambda: super(FaultInjectingGitHubBackend, self).post_pr_comment(repo, pr_number, body),
        )

    async def create_issue(
        self,
        repo: str,
        title: str,
        body: str,
        labels: list[str] | None = None,
    ) -> dict[str, Any]:
        return await self._run_write(
            "create_issue",
            lambda: super(FaultInjectingGitHubBackend, self).create_issue(
                repo, title, body, labels
            ),
        )

    async def merge_pr(
        self,
        repo: str,
        pr_number: int,
        head_sha: str,
        merge_method: str = "squash",
    ) -> dict[str, Any]:
        return await self._run_write(
            "merge_pr",
            lambda: super(FaultInjectingGitHubBackend, self).merge_pr(
                repo, pr_number, head_sha, merge_method
            ),
        )

    async def update_branch_protection(
        self,
        repo: str,
        branch: str,
        enforce_admins: bool = False,
    ) -> dict[str, Any]:
        return await self._run_write(
            "update_branch_protection",
            lambda: super(FaultInjectingGitHubBackend, self).update_branch_protection(
                repo, branch, enforce_admins
            ),
        )


@dataclass
class PgDatabase:
    """Isolated migrated PostgreSQL database handle."""

    url: str
    db_name: str
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]


@dataclass
class PgGatewayEnv:
    """Full-stack in-process Gateway + 3 FastMCP servers wired to isolated Postgres."""

    app: FastAPI
    logs_store: LogsStore
    github_store: GitHubStore
    github_backend: FaultInjectingGitHubBackend
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    settings: GatewaySettings
    clock: MutableClock
    db_url: str

    def mint_jwt(self, **kwargs: Any) -> str:
        return mint_jwt(**kwargs)

    @asynccontextmanager
    async def open_mcp(
        self,
        token: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> AsyncIterator[ClientSession]:
        req_headers = {"Authorization": f"Bearer {token}"}
        if headers:
            req_headers.update(headers)
        async with (
            streamablehttp_client(
                "http://testserver/mcp",
                headers=req_headers,
                httpx_client_factory=make_asgi_client_factory(self.app),
            ) as (read_stream, write_stream, _get_session_id),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            yield session

    @asynccontextmanager
    async def http_client(self) -> AsyncIterator[httpx.AsyncClient]:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="http://testserver",
        ) as client:
            yield client


@asynccontextmanager
async def isolated_postgres_db() -> AsyncIterator[PgDatabase]:
    """Create a fresh isolated Postgres DB, run Alembic upgrade head, and drop on teardown."""
    assert PG_URL is not None
    async_url, admin_url = _parse_pg_urls(PG_URL)
    db_name = f"test_gw_{uuid.uuid4().hex[:12]}"
    if not _DB_NAME_RE.fullmatch(db_name):
        raise ValueError(f"Unsafe isolated database name generated: {db_name!r}")

    create_ddl = (
        psycopg_sql.SQL("CREATE DATABASE {}")
        .format(psycopg_sql.Identifier(db_name))
        .as_string(None)
    )
    drop_ddl = (
        psycopg_sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)")
        .format(psycopg_sql.Identifier(db_name))
        .as_string(None)
    )

    admin_engine = create_async_engine(
        admin_url.render_as_string(hide_password=False),
        isolation_level="AUTOCOMMIT",
        poolclass=NullPool,
    )
    try:
        async with admin_engine.connect() as conn:
            await conn.exec_driver_sql(create_ddl)
    finally:
        await admin_engine.dispose()

    isolated_url = async_url.set(database=db_name).render_as_string(hide_password=False)
    await _run_alembic(isolated_url, "upgrade", "head")

    engine = create_async_db_engine(isolated_url)
    session_factory = create_session_factory(engine)
    try:
        yield PgDatabase(
            url=isolated_url,
            db_name=db_name,
            engine=engine,
            session_factory=session_factory,
        )
    finally:
        await engine.dispose()
        drop_engine = create_async_engine(
            admin_url.render_as_string(hide_password=False),
            isolation_level="AUTOCOMMIT",
            poolclass=NullPool,
        )
        try:
            async with drop_engine.connect() as conn:
                await conn.exec_driver_sql(drop_ddl)
        finally:
            await drop_engine.dispose()


@asynccontextmanager
async def build_pg_gateway_env(
    *,
    policy_engine: PolicyEngine | None = None,
    settings_override: GatewaySettings | None = None,
    metrics_auth_token: str | None = None,
    alert_webhook_secret: str | None = None,
) -> AsyncIterator[PgGatewayEnv]:
    """Spin up an isolated Postgres DB + Gateway + Logs/GitHub/Runbooks FastMCP servers."""
    async with isolated_postgres_db() as pg_db:
        clock = MutableClock()
        logs_store = LogsStore()
        github_store = GitHubStore()
        github_backend = FaultInjectingGitHubBackend(store=github_store)

        settings = (
            settings_override
            if settings_override is not None
            else GatewaySettings(
                ENVIRONMENT="test",
                DATABASE_URL=pg_db.url,
                JWT_SECRET=TEST_JWT_SECRET,
                METRICS_AUTH_TOKEN=metrics_auth_token,
                ALERT_WEBHOOK_SECRET=alert_webhook_secret,
                POLICY_PATH=str(_POLICY_PATH),
                REAPER_ENABLED=False,
                DOWNSTREAM_REDISCOVERY_INTERVAL_SECONDS=0.0,
            )
        )

        async with AsyncExitStack() as stack:
            logs_app = create_logs_app(store=logs_store, service_token=TEST_LOGS_TOKEN)
            github_app = create_github_app(
                backend=github_backend,
                service_token=TEST_GITHUB_TOKEN,
            )
            runbooks_app = create_runbooks_app(
                session_factory=pg_db.session_factory,
                service_token=TEST_RUNBOOKS_TOKEN,
                auto_seed=True,
            )
            await stack.enter_async_context(logs_app.router.lifespan_context(logs_app))
            await stack.enter_async_context(github_app.router.lifespan_context(github_app))
            await stack.enter_async_context(runbooks_app.router.lifespan_context(runbooks_app))

            configs = [
                DownstreamServerConfig(
                    name="logs",
                    url="http://testserver/mcp",
                    service_token=TEST_LOGS_TOKEN,
                    asgi_app=logs_app,
                ),
                DownstreamServerConfig(
                    name="github",
                    url="http://testserver/mcp",
                    service_token=TEST_GITHUB_TOKEN,
                    asgi_app=github_app,
                ),
                DownstreamServerConfig(
                    name="runbooks",
                    url="http://testserver/mcp",
                    service_token=TEST_RUNBOOKS_TOKEN,
                    asgi_app=runbooks_app,
                ),
            ]

            gateway_app = create_gateway_app(
                settings=settings,
                session_factory=pg_db.session_factory,
                downstream_configs=configs,
                policy=policy_engine,
                utc_clock=clock.utc_now,
                monotonic_clock=clock.monotonic_now,
            )
            await stack.enter_async_context(gateway_app.router.lifespan_context(gateway_app))

            yield PgGatewayEnv(
                app=gateway_app,
                logs_store=logs_store,
                github_store=github_store,
                github_backend=github_backend,
                engine=pg_db.engine,
                session_factory=pg_db.session_factory,
                settings=settings,
                clock=clock,
                db_url=pg_db.url,
            )


async def _create_incident(
    env: PgGatewayEnv,
    *,
    tenant_id: str = "default",
    service: str = "payments-api",
    severity: str = "sev1",
    title: str = "Postgres gateway integration test",
) -> str:
    intake_tok = env.mint_jwt(role="intake", sub="intake-pg-test", tenant_id=tenant_id)
    async with env.http_client() as client:
        resp = await client.post(
            "/v1/incidents",
            headers={"Authorization": f"Bearer {intake_tok}"},
            json={
                "service": service,
                "severity": severity,
                "title": title,
                "description": "Real PostgreSQL integration verification",
            },
        )
        assert resp.status_code == 201, resp.text
        return str(resp.json()["id"])


async def _request_and_approve(
    env: PgGatewayEnv,
    *,
    agent_token: str,
    approver_token: str,
    incident_id: str,
    idempotency_key: str,
    tool_name: str,
    arguments: dict[str, Any],
) -> str:
    async with env.open_mcp(
        agent_token,
        headers={"Idempotency-Key": idempotency_key, "X-Incident-Id": incident_id},
    ) as session:
        req = await session.call_tool(tool_name, arguments)
        assert req.isError
        req_data = _parse_tool_result(req)
        assert req_data["code"] == ErrorCode.APPROVAL_REQUIRED.value, req_data
        approval_id = str(req_data["details"]["approval_id"])

    async with env.http_client() as client:
        approve_resp = await client.post(
            f"/v1/approvals/{approval_id}/approve",
            headers={"Authorization": f"Bearer {approver_token}"},
            json={"reason": "Approved in Postgres integration test"},
        )
        assert approve_resp.status_code == 200, approve_resp.text
    return approval_id


# ---------------------------------------------------------------------------
# 1. Alembic Schema, Constraints, Triggers, & Downgrade/Upgrade Round-Trip
# ---------------------------------------------------------------------------


async def test_pg_alembic_schema_constraints_triggers_and_downgrade() -> None:
    async with isolated_postgres_db() as pg_db:
        now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
        future = now + timedelta(minutes=15)

        async with pg_db.session_factory() as session:
            # ck_approvals_no_self_approve
            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        Approval(
                            id="apr_self_pg",
                            tenant_id="t1",
                            requested_by="alice",
                            approved_by="alice",
                            tool_name="github__post_pr_comment",
                            tool_schema_hash="a" * 64,
                            args_hash="b" * 64,
                            args_redacted={},
                            risk_level="medium",
                            status="approved",
                            expires_at=future,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                    await session.flush()

            # ck_approvals_status
            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        Approval(
                            id="apr_bad_status_pg",
                            tenant_id="t1",
                            requested_by="alice",
                            approved_by="bob",
                            tool_name="github__post_pr_comment",
                            tool_schema_hash="a" * 64,
                            args_hash="b" * 64,
                            args_redacted={},
                            risk_level="medium",
                            status="invalid_status",
                            expires_at=future,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                    await session.flush()

            # ck_idempotency_ledger_status
            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        IdempotencyLedger(
                            id="idem_bad_status_pg",
                            tenant_id="t1",
                            idempotency_key="k-bad-status",
                            tool_name="github__post_pr_comment",
                            args_hash="c" * 64,
                            status="bogus",
                            expires_at=future,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                    await session.flush()

            # uq_daily_budget_scope_date
            session.add(
                DailyBudgetUsage(
                    id="dbu_1",
                    tenant_id="t1",
                    scope_type="agent",
                    scope_id="agent-1",
                    usage_date="2026-12-23",
                    tool_calls_count=1,
                    llm_input_tokens=0,
                    llm_output_tokens=0,
                    cost_microusd=0,
                    updated_at=now,
                )
            )
            await session.flush()

            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        DailyBudgetUsage(
                            id="dbu_dup",
                            tenant_id="t1",
                            scope_type="agent",
                            scope_id="agent-1",
                            usage_date="2026-12-23",
                            tool_calls_count=2,
                            llm_input_tokens=0,
                            llm_output_tokens=0,
                            cost_microusd=0,
                            updated_at=now,
                        )
                    )
                    await session.flush()

            # ck_daily_budget_scope_type
            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        DailyBudgetUsage(
                            id="dbu_bad_scope",
                            tenant_id="t1",
                            scope_type="invalid_scope",
                            scope_id="x",
                            usage_date="2026-12-23",
                            tool_calls_count=0,
                            llm_input_tokens=0,
                            llm_output_tokens=0,
                            cost_microusd=0,
                            updated_at=now,
                        )
                    )
                    await session.flush()

            # trg_audit_events_immutable blocks UPDATE and DELETE
            ev = await AuditRepo(session).append_event(
                tenant_id="t1",
                event_type="tool_call",
                actor_sub="agent-1",
                correlation_id="cid-trg-1",
                decision="allowed",
                payload={"ok": True},
                now=now,
            )
            await session.commit()
            ev_id = ev.id

            with pytest.raises(DBAPIError, match="append-only"):
                await session.execute(
                    sa.update(AuditEvent).where(AuditEvent.id == ev_id).values(decision="tampered")
                )
            await session.rollback()

            with pytest.raises(DBAPIError, match="append-only"):
                await session.execute(sa.delete(AuditEvent).where(AuditEvent.id == ev_id))
            await session.rollback()

        # Verify Alembic downgrade 0002_idempotency_lease -> upgrade head
        await pg_db.engine.dispose()
        await _run_alembic(pg_db.url, "downgrade", "0002_idempotency_lease")

        check_engine = create_async_db_engine(pg_db.url)
        try:
            async with check_engine.connect() as conn:
                reg = await conn.scalar(sa.text("SELECT to_regclass('public.daily_budget_usage')"))
                assert reg is None
        finally:
            await check_engine.dispose()

        await _run_alembic(pg_db.url, "upgrade", "head")

        verify_engine = create_async_db_engine(pg_db.url)
        try:
            async with verify_engine.connect() as conn:
                reg_after = await conn.scalar(
                    sa.text("SELECT to_regclass('public.daily_budget_usage')")
                )
                assert reg_after == "daily_budget_usage"
        finally:
            await verify_engine.dispose()


# ---------------------------------------------------------------------------
# 2. Concurrent Approve vs Reject & Rejection Immutability
# ---------------------------------------------------------------------------


async def test_pg_concurrent_approve_vs_reject_and_rejection_immutability() -> None:
    async with isolated_postgres_db() as pg_db:
        now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
        schema_hash = "a" * 64
        args_hash = compute_args_fingerprint(
            "default",
            "github__post_pr_comment",
            schema_hash,
            {"repo": "acme/payments-api", "pr_number": 42, "body": "race"},
        )

        async with pg_db.session_factory() as setup_sess:
            apr_race = await ApprovalRepo(setup_sess).create_approval(
                tenant_id="default",
                requested_by="triage-race-1",
                tool_name="github__post_pr_comment",
                tool_schema_hash=schema_hash,
                args_hash=args_hash,
                args_redacted={"repo": "acme/payments-api", "pr_number": 42, "body": "race"},
                risk_level="medium",
                ttl_seconds=300,
                now=now,
            )
            apr_rej = await ApprovalRepo(setup_sess).create_approval(
                tenant_id="default",
                requested_by="triage-race-1",
                tool_name="github__post_pr_comment",
                tool_schema_hash=schema_hash,
                args_hash=args_hash,
                args_redacted={"repo": "acme/payments-api", "pr_number": 42, "body": "race"},
                risk_level="medium",
                ttl_seconds=300,
                now=now,
            )
            await setup_sess.commit()

        barrier = asyncio.Barrier(2)

        async def _approve() -> Approval:
            async with pg_db.session_factory() as s:
                await barrier.wait()
                try:
                    res = await ApprovalRepo(s).approve(
                        apr_race.id, "default", "approver-1", now=now
                    )
                    await s.commit()
                    return res
                except Exception:
                    await s.rollback()
                    raise

        async def _reject() -> Approval:
            async with pg_db.session_factory() as s:
                await barrier.wait()
                try:
                    res = await ApprovalRepo(s).reject(
                        apr_race.id, "default", "approver-2", now=now
                    )
                    await s.commit()
                    return res
                except Exception:
                    await s.rollback()
                    raise

        outcomes = await asyncio.gather(_approve(), _reject(), return_exceptions=True)
        successes = [item for item in outcomes if isinstance(item, Approval)]
        failures = [item for item in outcomes if isinstance(item, GuardrailError)]
        assert len(successes) == 1
        assert len(failures) == 1
        assert failures[0].status_code == 409
        assert failures[0].code == ErrorCode.APPROVAL_NOT_APPROVED

        # Rejected approval cannot be approved afterwards
        async with pg_db.session_factory() as s_rej:
            rejected = await ApprovalRepo(s_rej).reject(
                apr_rej.id, "default", "approver-2", reason="Unsafe action", now=now
            )
            assert rejected.status == ApprovalStatus.REJECTED
            await s_rej.commit()

        async with pg_db.session_factory() as s_app:
            with pytest.raises(GuardrailError) as exc_info:
                await ApprovalRepo(s_app).approve(apr_rej.id, "default", "approver-1", now=now)
            assert exc_info.value.code == ErrorCode.APPROVAL_NOT_APPROVED
            assert exc_info.value.status_code == 409

            persisted = await ApprovalRepo(s_app).get_approval(
                apr_rej.id, "default", populate_existing=True
            )
            assert persisted is not None
            assert persisted.status == ApprovalStatus.REJECTED


# ---------------------------------------------------------------------------
# 3. Concurrent Single-Use Atomic Consume (5-way Barrier)
# ---------------------------------------------------------------------------


async def test_pg_concurrent_consume_approved_atomic() -> None:
    async with isolated_postgres_db() as pg_db:
        now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
        schema_hash = "b" * 64
        args_hash = compute_args_fingerprint(
            "default",
            "github__post_pr_comment",
            schema_hash,
            {"repo": "acme/payments-api", "pr_number": 42, "body": "consume-once"},
        )

        async with pg_db.session_factory() as s_init:
            repo = ApprovalRepo(s_init)
            apr = await repo.create_approval(
                tenant_id="default",
                requested_by="triage-consume-1",
                tool_name="github__post_pr_comment",
                tool_schema_hash=schema_hash,
                args_hash=args_hash,
                args_redacted={
                    "repo": "acme/payments-api",
                    "pr_number": 42,
                    "body": "consume-once",
                },
                risk_level="medium",
                ttl_seconds=300,
                now=now,
            )
            await repo.approve(apr.id, "default", "approver-consume", now=now)
            await s_init.commit()

        barrier = asyncio.Barrier(5)

        async def _consume_worker() -> Approval:
            async with pg_db.session_factory() as s:
                await barrier.wait()
                try:
                    consumed = await ApprovalRepo(s).consume_approved_atomic(
                        approval_id=apr.id,
                        tenant_id="default",
                        requested_by="triage-consume-1",
                        tool_name="github__post_pr_comment",
                        args_hash=args_hash,
                        now=now,
                    )
                    await s.commit()
                    return consumed
                except Exception:
                    await s.rollback()
                    raise

        results = await asyncio.gather(
            *[_consume_worker() for _ in range(5)],
            return_exceptions=True,
        )
        winners = [r for r in results if isinstance(r, Approval)]
        losers = [r for r in results if isinstance(r, GuardrailError)]
        assert len(winners) == 1
        assert winners[0].status == ApprovalStatus.CONSUMED
        assert winners[0].consumed_at is not None
        assert len(losers) == 4
        assert all(err.code == ErrorCode.APPROVAL_ALREADY_CONSUMED for err in losers)


# ---------------------------------------------------------------------------
# 4. VARCHAR Limits, Null Bytes, Audit Chain Verification, & Metrics Cardinality
# ---------------------------------------------------------------------------


async def test_pg_varchar_limits_null_bytes_audit_chain_and_metrics_cardinality() -> None:
    async with build_pg_gateway_env() as env:
        viewer_tok = env.mint_jwt(role="viewer", sub="viewer-pg-card")
        admin_tok = env.mint_jwt(role="admin", sub="admin-pg-card")
        oversized_sub_tok = env.mint_jwt(role="viewer", sub="s" * 135)
        made_up_tool = "attacker__" + ("x" * 155)
        short_made_up_tool = "attacker__nonexistent_tool"

        async with env.open_mcp(viewer_tok) as session:
            bad_call = await session.call_tool(made_up_tool, {})
            assert bad_call.isError
            assert _parse_tool_result(bad_call)["code"] == ErrorCode.VALIDATION_ERROR.value

            denied_call = await session.call_tool(short_made_up_tool, {})
            assert denied_call.isError
            assert _parse_tool_result(denied_call)["code"] == ErrorCode.POLICY_DENIED.value

        async with env.http_client() as client:
            # Oversized X-Incident-ID (>128 chars) -> 400
            hdr_resp = await client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {viewer_tok}",
                    "X-Incident-ID": "i" * 135,
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert hdr_resp.status_code == 400
            assert hdr_resp.json()["error"]["code"] == ErrorCode.VALIDATION_ERROR.value

            # Oversized JWT sub (>128 chars) -> 401
            sub_resp = await client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {oversized_sub_tok}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert sub_resp.status_code == 401
            assert sub_resp.json()["error"]["code"] == ErrorCode.UNAUTHORIZED.value

        # Direct AuditRepo.append_event with oversized strings and null bytes
        async with env.session_factory() as db_session:
            audit_repo = AuditRepo(db_session)
            ev = await audit_repo.append_event(
                tenant_id=("t_" + "a" * 98),
                event_type="tool_call",
                actor_sub=("u_" + "b" * 218 + "\x00"),
                tool_name=("tool_" + "c" * 255 + "\x00"),
                decision=("dec_" + "d" * 60),
                policy_rule_id=("rule_" + "e" * 215),
                correlation_id=("cid_" + "f" * 216 + "\x00"),
                payload={"note": "contains\x00null-byte"},
            )
            await db_session.commit()

            assert len(ev.tenant_id) == 64
            assert len(ev.actor_sub) == 128
            assert len(ev.tool_name or "") == 128
            assert len(ev.decision or "") == 32
            assert len(ev.policy_rule_id or "") == 128
            assert len(ev.correlation_id) == 128
            assert "\x00" not in ev.actor_sub
            assert "\x00" not in (ev.tool_name or "")
            assert "\x00" not in ev.correlation_id
            assert "\x00" not in str(ev.payload_redacted.get("note", ""))
            assert "_truncated_fields" in ev.payload_redacted

            ok, checked, broken = await audit_repo.verify_chain(ev.tenant_id)
            assert ok is True
            assert checked == 1
            assert broken is None

        # Verify /metrics collapses unknown tool to "unknown" and omits tenant_id
        async with env.http_client() as client:
            metrics_resp = await client.get(
                "/metrics",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert metrics_resp.status_code == 200
            assert made_up_tool not in metrics_resp.text
            assert short_made_up_tool not in metrics_resp.text
            assert 'tool_name="unknown"' in metrics_resp.text
            assert "tenant_id=" not in metrics_resp.text


# ---------------------------------------------------------------------------
# 5. Duplicate Write -> unknown Status & GitHub Reconciliation (+ not_found race)
# ---------------------------------------------------------------------------


async def test_pg_duplicate_write_unknown_and_github_reconciliation() -> None:
    cfg = PolicyEngine.from_yaml_file(_POLICY_PATH).config.model_copy(deep=True)
    cfg.defaults.idempotency_reconcile_grace_seconds = 0
    policy = PolicyEngine(cfg)

    async with build_pg_gateway_env(policy_engine=policy) as env:
        triage_tok = env.mint_jwt(role="triage_agent", sub="triage-rec-1")
        responder_tok = env.mint_jwt(role="responder", sub="responder-rec-1")
        approver_tok = env.mint_jwt(role="approver", sub="approver-rec-1")
        inc_id = await _create_incident(env)

        pr43 = env.github_store.get_pr("acme/payments-api", 43)
        pr43_sha = str(pr43["head_sha"])

        cases: list[tuple[str, str, dict[str, Any], str]] = [
            (
                "idem-rec-comment",
                "github__post_pr_comment",
                {"repo": "acme/payments-api", "pr_number": 42, "body": "PG reconcile comment"},
                triage_tok,
            ),
            (
                "idem-rec-issue",
                "github__create_issue",
                {
                    "repo": "acme/payments-api",
                    "title": "PG reconcile issue",
                    "body": "Tracking issue body",
                },
                triage_tok,
            ),
            (
                "idem-rec-merge",
                "github__merge_pr",
                {
                    "repo": "acme/payments-api",
                    "pr_number": 43,
                    "head_sha": pr43_sha,
                    "merge_method": "squash",
                },
                responder_tok,
            ),
        ]

        for idx, (idem_key, tool_name, args, caller_tok) in enumerate(cases, start=1):
            apr_1 = await _request_and_approve(
                env,
                agent_token=caller_tok,
                approver_token=approver_tok,
                incident_id=inc_id,
                idempotency_key=idem_key,
                tool_name=tool_name,
                arguments=args,
            )

            # Second approval for the later retry with the SAME Idempotency-Key. Request it now:
            # once the write is unresolved, the same request reports the original outcome.
            apr_2 = await _request_and_approve(
                env,
                agent_token=caller_tok,
                approver_token=approver_tok,
                incident_id=inc_id,
                idempotency_key=f"{idem_key}-fresh-apr",
                tool_name=tool_name,
                arguments=args,
            )

            env.github_backend.fault_mode = "after_write"
            async with env.open_mcp(
                caller_tok,
                headers={
                    "Idempotency-Key": idem_key,
                    "X-Approval-Id": apr_1,
                    "X-Incident-Id": inc_id,
                },
            ) as session:
                err_res = await session.call_tool(tool_name, args)
                assert err_res.isError
                assert _parse_tool_result(err_res)["code"] == ErrorCode.DOWNSTREAM_ERROR.value

            assert len(env.github_store.mutations) == idx
            async with env.session_factory() as db_session:
                ledger = (
                    await db_session.execute(
                        sa.select(IdempotencyLedger).where(
                            IdempotencyLedger.idempotency_key == idem_key
                        )
                    )
                ).scalar_one()
                assert ledger.status == "unknown"

                budget_before = (
                    await db_session.execute(
                        sa.select(BudgetUsage).where(BudgetUsage.incident_id == inc_id)
                    )
                ).scalar_one()
                calls_before = budget_before.tool_calls_count

            env.github_backend.fault_mode = "none"
            async with env.open_mcp(
                caller_tok,
                headers={
                    "Idempotency-Key": idem_key,
                    "X-Approval-Id": apr_2,
                    "X-Incident-Id": inc_id,
                },
            ) as session:
                rec_res = await session.call_tool(tool_name, args)
                assert not rec_res.isError
                rec_data = _parse_tool_result(rec_res)
                assert rec_data["reconciled"] is True

            # Zero duplicate mutations, ledger completed, apr_2 untouched, budget not double-charged
            assert len(env.github_store.mutations) == idx
            async with env.session_factory() as db_session:
                ledger_after = (
                    await db_session.execute(
                        sa.select(IdempotencyLedger).where(
                            IdempotencyLedger.idempotency_key == idem_key
                        )
                    )
                ).scalar_one()
                assert ledger_after.status == "completed"

                apr_2_row = await ApprovalRepo(db_session).get_approval(
                    apr_2, "default", populate_existing=True
                )
                assert apr_2_row is not None
                assert apr_2_row.status == ApprovalStatus.APPROVED
                assert apr_2_row.consumed_at is None

                budget_after = (
                    await db_session.execute(
                        sa.select(BudgetUsage).where(BudgetUsage.incident_id == inc_id)
                    )
                ).scalar_one()
                assert budget_after.tool_calls_count == calls_before

        # "not_found" path: fault BEFORE mutating GitHubStore, then race 2 concurrent retries
        nf_key = "idem-rec-not-found"
        nf_args = {
            "repo": "acme/payments-api",
            "pr_number": 42,
            "body": "Retry after pre-write failure",
        }
        apr_nf_1 = await _request_and_approve(
            env,
            agent_token=triage_tok,
            approver_token=approver_tok,
            incident_id=inc_id,
            idempotency_key=nf_key,
            tool_name="github__post_pr_comment",
            arguments=nf_args,
        )

        mutations_before_nf = len(env.github_store.mutations)
        env.github_backend.fault_mode = "before_write"
        async with env.open_mcp(
            triage_tok,
            headers={
                "Idempotency-Key": nf_key,
                "X-Approval-Id": apr_nf_1,
                "X-Incident-Id": inc_id,
            },
        ) as session:
            nf_err = await session.call_tool("github__post_pr_comment", nf_args)
            assert nf_err.isError
            assert _parse_tool_result(nf_err)["code"] == ErrorCode.DOWNSTREAM_ERROR.value

        assert len(env.github_store.mutations) == mutations_before_nf
        async with env.session_factory() as db_session:
            nf_ledger = (
                await db_session.execute(
                    sa.select(IdempotencyLedger).where(IdempotencyLedger.idempotency_key == nf_key)
                )
            ).scalar_one()
            assert nf_ledger.status == "unknown"

        apr_nf_2 = await _request_and_approve(
            env,
            agent_token=triage_tok,
            approver_token=approver_tok,
            incident_id=inc_id,
            idempotency_key=f"{nf_key}-retry-apr",
            tool_name="github__post_pr_comment",
            arguments=nf_args,
        )

        env.github_backend.fault_mode = "none"
        env.github_backend.write_delay_seconds = 0.05
        env.clock.advance(1.0)
        retry_headers = {
            "Idempotency-Key": nf_key,
            "X-Approval-Id": apr_nf_2,
            "X-Incident-Id": inc_id,
        }
        race_barrier = asyncio.Barrier(2)

        async with (
            env.open_mcp(triage_tok, headers=retry_headers) as s1,
            env.open_mcp(triage_tok, headers=retry_headers) as s2,
        ):

            async def _race_call(session: ClientSession) -> Any:
                await race_barrier.wait()
                return await session.call_tool("github__post_pr_comment", nf_args)

            r1, r2 = await asyncio.gather(_race_call(s1), _race_call(s2))

        assert len(env.github_store.mutations) == mutations_before_nf + 1
        success_calls = [r for r in (r1, r2) if not r.isError]
        error_calls = [r for r in (r1, r2) if r.isError]
        assert len(success_calls) >= 1
        if error_calls:
            assert _parse_tool_result(error_calls[0])["code"] in {
                ErrorCode.IDEMPOTENCY_IN_PROGRESS.value,
                ErrorCode.IDEMPOTENCY_OUTCOME_UNKNOWN.value,
            }


# ---------------------------------------------------------------------------
# 6. Server-Generated Incident IDs & Agent Creation Denied
# ---------------------------------------------------------------------------


async def test_pg_server_generated_incident_ids_and_agent_creation_denied() -> None:
    async with build_pg_gateway_env() as env:
        intake_a = env.mint_jwt(role="intake", sub="intake-a", tenant_id="tenant-a")
        intake_b = env.mint_jwt(role="intake", sub="intake-b", tenant_id="tenant-b")
        triage_tok = env.mint_jwt(role="triage_agent", sub="triage-no-create", tenant_id="tenant-a")
        responder_tok = env.mint_jwt(
            role="responder", sub="responder-no-create", tenant_id="tenant-a"
        )

        async with env.http_client() as client:
            ok_resp = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_a}"},
                json={
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "Tenant A incident",
                    "description": "Server-generated incident ID check",
                },
            )
            assert ok_resp.status_code == 201, ok_resp.text
            inc_a_id = ok_resp.json()["id"]
            assert re.fullmatch(r"inc_[0-9a-f]{24}", inc_a_id)

            # Tenant B attempting to pass Tenant A's incident_id -> 422 (no 500 existence oracle)
            oracle_resp = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_b}"},
                json={
                    "incident_id": inc_a_id,
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "Cross-tenant ID injection",
                    "description": "Must reject extra incident_id field",
                },
            )
            assert oracle_resp.status_code == 422

            # Invalid severity="sev99" and oversized title (>256 chars) -> 422
            bad_sev = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_a}"},
                json={
                    "service": "payments-api",
                    "severity": "sev99",
                    "title": "Invalid severity",
                    "description": "Should fail validation",
                },
            )
            assert bad_sev.status_code == 422

            bad_title = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_a}"},
                json={
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "T" * 260,
                    "description": "Should fail title length validation",
                },
            )
            assert bad_title.status_code == 422

            # triage_agent and responder forbidden from creating incidents -> 403
            for agent_tok in (triage_tok, responder_tok):
                denied = await client.post(
                    "/v1/incidents",
                    headers={"Authorization": f"Bearer {agent_tok}"},
                    json={
                        "service": "payments-api",
                        "severity": "sev1",
                        "title": "Unauthorized agent incident",
                        "description": "Agents cannot mint incidents",
                    },
                )
                assert denied.status_code == 403


# ---------------------------------------------------------------------------
# 7. Daily Budget Caps & Approval Preserved on Budget Failure
# ---------------------------------------------------------------------------


async def test_pg_daily_budget_caps_and_approval_preserved_on_budget_failure() -> None:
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
                    "max_cost_microusd_per_incident": 500_000,
                    "max_daily_tool_calls_per_agent": 2,
                    "max_daily_cost_microusd_per_agent": 1_000_000,
                    "max_daily_tool_calls_per_tenant": 3,
                    "max_daily_cost_microusd_per_tenant": 1_500_000,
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
                        "control_plane_permissions": ["incidents:read", "incidents:create"],
                        "rules": [],
                    },
                },
            }
        )
    )

    async with build_pg_gateway_env(policy_engine=daily_policy) as env:
        agent_1 = env.mint_jwt(role="triage_agent", sub="pg-budget-agent-1")
        agent_2 = env.mint_jwt(role="triage_agent", sub="pg-budget-agent-2")
        approver_tok = env.mint_jwt(role="approver", sub="pg-budget-approver")

        inc_1 = await _create_incident(env, title="Incident 1")
        inc_2 = await _create_incident(env, title="Incident 2")

        # Request & approve HITL write for agent_1 before daily cap is exhausted
        comment_args = {
            "repo": "acme/payments-api",
            "pr_number": 42,
            "body": "Preserved on daily cap failure",
        }
        apr_daily = await _request_and_approve(
            env,
            agent_token=agent_1,
            approver_token=approver_tok,
            incident_id=inc_1,
            idempotency_key="idem-daily-pres-1",
            tool_name="github__post_pr_comment",
            arguments=comment_args,
        )

        # Agent 1 makes 1 call on inc_1 and 1 call on inc_2 -> 3rd call blocked by daily cap
        async with env.open_mcp(agent_1, headers={"X-Incident-Id": inc_1}) as s1:
            assert not (await s1.call_tool("logs__list_services", {})).isError
        async with env.open_mcp(agent_1, headers={"X-Incident-Id": inc_2}) as s2:
            assert not (await s2.call_tool("logs__list_services", {})).isError
            blocked_agent = await s2.call_tool("logs__list_services", {})
            assert blocked_agent.isError
            assert _parse_tool_result(blocked_agent)["code"] == ErrorCode.BUDGET_EXCEEDED.value

        # Executing approved HITL write when daily budget exceeded preserves approval!
        async with env.open_mcp(
            agent_1,
            headers={
                "Idempotency-Key": "idem-daily-pres-1",
                "X-Approval-Id": apr_daily,
                "X-Incident-Id": inc_1,
            },
        ) as s_hitl:
            blocked_hitl = await s_hitl.call_tool("github__post_pr_comment", comment_args)
            assert blocked_hitl.isError
            assert _parse_tool_result(blocked_hitl)["code"] == ErrorCode.BUDGET_EXCEEDED.value

        async with env.session_factory() as db_session:
            apr_row = await ApprovalRepo(db_session).get_approval(
                apr_daily, "default", populate_existing=True
            )
            assert apr_row is not None
            assert apr_row.status == ApprovalStatus.APPROVED
            assert apr_row.consumed_at is None

        # Agent 2 in same tenant hits tenant daily cap (3 total calls)
        async with env.open_mcp(agent_2, headers={"X-Incident-Id": inc_2}) as s3:
            assert not (await s3.call_tool("logs__list_services", {})).isError
            blocked_tenant = await s3.call_tool("logs__list_services", {})
            assert blocked_tenant.isError
            assert _parse_tool_result(blocked_tenant)["code"] == ErrorCode.BUDGET_EXCEEDED.value

        # /v1/incidents/{id}/usage feeds daily agent & tenant cost caps
        async with env.http_client() as client:
            u1 = await client.post(
                f"/v1/incidents/{inc_1}/usage",
                headers={"Authorization": f"Bearer {agent_1}"},
                json={
                    "prompt_tokens": 1000,
                    "completion_tokens": 500,
                    "cost_microusd": 1_000_000,
                },
            )
            assert u1.status_code == 200, u1.text
            d1 = u1.json()
            assert d1["cost_cap_exceeded"] is True
            assert d1["daily_agent_cost_cap_exceeded"] is True
            assert d1["daily_tenant_cost_cap_exceeded"] is False

            u2 = await client.post(
                f"/v1/incidents/{inc_2}/usage",
                headers={"Authorization": f"Bearer {agent_2}"},
                json={
                    "prompt_tokens": 500,
                    "completion_tokens": 250,
                    "cost_microusd": 500_000,
                },
            )
            assert u2.status_code == 200, u2.text
            d2 = u2.json()
            assert d2["cost_cap_exceeded"] is True
            assert d2["daily_agent_cost_cap_exceeded"] is False
            assert d2["daily_tenant_cost_cap_exceeded"] is True

    # Also verify incident budget cap preserves approved HITL approval
    inc_policy = PolicyEngine(
        PolicyConfig.model_validate(
            {
                **daily_policy.config.model_dump(),
                "defaults": {
                    **daily_policy.defaults.model_dump(),
                    "max_tool_calls_per_incident": 1,
                    "max_daily_tool_calls_per_agent": 10,
                    "max_daily_tool_calls_per_tenant": 10,
                },
            }
        )
    )
    async with build_pg_gateway_env(policy_engine=inc_policy) as env2:
        triage_tok = env2.mint_jwt(role="triage_agent", sub="pg-inc-pres-agent")
        approver_tok = env2.mint_jwt(role="approver", sub="pg-inc-pres-approver")
        inc_id = await _create_incident(env2, title="Incident cap preservation")
        args = {"repo": "acme/payments-api", "pr_number": 42, "body": "Incident cap check"}

        apr_inc = await _request_and_approve(
            env2,
            agent_token=triage_tok,
            approver_token=approver_tok,
            incident_id=inc_id,
            idempotency_key="idem-inc-pres-1",
            tool_name="github__post_pr_comment",
            arguments=args,
        )
        async with env2.open_mcp(triage_tok, headers={"X-Incident-Id": inc_id}) as s:
            assert not (await s.call_tool("logs__list_services", {})).isError

        async with env2.open_mcp(
            triage_tok,
            headers={
                "Idempotency-Key": "idem-inc-pres-1",
                "X-Approval-Id": apr_inc,
                "X-Incident-Id": inc_id,
            },
        ) as s_hitl:
            blocked_inc = await s_hitl.call_tool("github__post_pr_comment", args)
            assert blocked_inc.isError
            assert _parse_tool_result(blocked_inc)["code"] == ErrorCode.BUDGET_EXCEEDED.value

        async with env2.session_factory() as db_session:
            apr_inc_row = await ApprovalRepo(db_session).get_approval(
                apr_inc, "default", populate_existing=True
            )
            assert apr_inc_row is not None
            assert apr_inc_row.status == ApprovalStatus.APPROVED
            assert apr_inc_row.consumed_at is None


# ---------------------------------------------------------------------------
# 8. Merge PR head_sha Binding & /metrics Auth Enforcement
# ---------------------------------------------------------------------------


async def test_pg_merge_pr_head_sha_binding_and_metrics_auth() -> None:
    metrics_token = "test-pg-metrics-scrape-token-32-chars!"
    async with build_pg_gateway_env(metrics_auth_token=metrics_token) as env:
        responder_tok = env.mint_jwt(role="responder", sub="responder-pg-sha")
        triage_tok = env.mint_jwt(role="triage_agent", sub="triage-pg-metrics")
        approver_tok = env.mint_jwt(role="approver", sub="approver-pg-sha")
        admin_tok = env.mint_jwt(role="admin", sub="admin-pg-metrics")
        inc_id = await _create_incident(env, title="Merge head_sha binding")

        pr43 = env.github_store.get_pr("acme/payments-api", 43)
        old_sha = str(pr43["head_sha"])
        new_sha = "cafebabe" * 5
        base_args = {
            "repo": "acme/payments-api",
            "pr_number": 43,
            "merge_method": "squash",
        }

        # Approve merge with PR #43's current head_sha
        apr_old = await _request_and_approve(
            env,
            agent_token=responder_tok,
            approver_token=approver_tok,
            incident_id=inc_id,
            idempotency_key="idem-pg-sha-old",
            tool_name="github__merge_pr",
            arguments={**base_args, "head_sha": old_sha},
        )

        # Advance PR #43's HEAD
        env.github_store.update_pr_head("acme/payments-api", 43, new_sha)

        # Calling with new_sha and old approval -> APPROVAL_TAMPERED (0 merges)
        async with env.open_mcp(
            responder_tok,
            headers={
                "Idempotency-Key": "idem-pg-sha-tamper",
                "X-Approval-Id": apr_old,
                "X-Incident-Id": inc_id,
            },
        ) as session:
            tamper_res = await session.call_tool(
                "github__merge_pr", {**base_args, "head_sha": new_sha}
            )
            assert tamper_res.isError
            assert _parse_tool_result(tamper_res)["code"] == ErrorCode.APPROVAL_TAMPERED.value

        # Calling with old_sha fails due to HEAD mismatch (0 merges)
        async with env.open_mcp(
            responder_tok,
            headers={
                "Idempotency-Key": "idem-pg-sha-old",
                "X-Approval-Id": apr_old,
                "X-Incident-Id": inc_id,
            },
        ) as session:
            stale_res = await session.call_tool(
                "github__merge_pr", {**base_args, "head_sha": old_sha}
            )
            assert stale_res.isError
            assert _parse_tool_result(stale_res)["code"] == ErrorCode.DOWNSTREAM_ERROR.value

        assert env.github_store.get_pr("acme/payments-api", 43)["merged"] is False
        assert sum(1 for m in env.github_store.mutations if m["action"] == "merge_pr") == 0

        # Approve & execute with new_sha -> succeeds (1 merge)
        apr_new = await _request_and_approve(
            env,
            agent_token=responder_tok,
            approver_token=approver_tok,
            incident_id=inc_id,
            idempotency_key="idem-pg-sha-new",
            tool_name="github__merge_pr",
            arguments={**base_args, "head_sha": new_sha},
        )
        async with env.open_mcp(
            responder_tok,
            headers={
                "Idempotency-Key": "idem-pg-sha-new",
                "X-Approval-Id": apr_new,
                "X-Incident-Id": inc_id,
            },
        ) as session:
            ok_merge = await session.call_tool(
                "github__merge_pr", {**base_args, "head_sha": new_sha}
            )
            assert not ok_merge.isError
            merged_payload = _parse_tool_result(ok_merge)
            assert merged_payload["merged"] is True
            assert merged_payload["head_sha"] == new_sha

        assert sum(1 for m in env.github_store.mutations if m["action"] == "merge_pr") == 1

        # /metrics auth enforcement: 401 unauth, 403 triage_agent, 200 admin, 200 METRICS_AUTH_TOKEN
        async with env.http_client() as client:
            assert (await client.get("/metrics")).status_code == 401
            assert (
                await client.get("/metrics", headers={"Authorization": f"Bearer {triage_tok}"})
            ).status_code == 403
            assert (
                await client.get("/metrics", headers={"Authorization": f"Bearer {admin_tok}"})
            ).status_code == 200
            assert (
                await client.get(
                    "/metrics",
                    headers={"Authorization": f"Bearer {metrics_token}"},
                )
            ).status_code == 200


# ---------------------------------------------------------------------------
# 9. Alembic 0004_product_features Constraints, Partial Unique Index, & Downgrade
# ---------------------------------------------------------------------------


async def test_pg_alembic_0004_constraints_and_downgrade() -> None:
    async with isolated_postgres_db() as pg_db:
        now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
        future = now + timedelta(minutes=15)

        async with pg_db.session_factory() as session:
            inc = Incident(
                id="inc_pg_0004_1",
                tenant_id="t_0004",
                service="payments-api",
                severity="sev1",
                title="0004 constraint test",
                description="Verify 0004 constraints",
                status="open",
                created_by="intake-1",
                created_at=now,
                updated_at=now,
            )
            session.add(inc)
            await session.flush()
            inc_id = inc.id

            # ck_agent_jobs_type
            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        AgentJob(
                            id="job_bad_type",
                            tenant_id="t_0004",
                            incident_id=inc_id,
                            job_type="invalid_type",
                            status="pending",
                            thread_id="th-1",
                            payload_json={},
                            attempts=0,
                            max_attempts=3,
                            available_at=now,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                    await session.flush()

            # ck_agent_jobs_status
            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        AgentJob(
                            id="job_bad_status",
                            tenant_id="t_0004",
                            incident_id=inc_id,
                            job_type="triage",
                            status="bogus_status",
                            thread_id="th-1",
                            payload_json={},
                            attempts=0,
                            max_attempts=3,
                            available_at=now,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                    await session.flush()

            # ck_agent_jobs_approval_decision
            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        AgentJob(
                            id="job_bad_decision",
                            tenant_id="t_0004",
                            incident_id=inc_id,
                            job_type="resume",
                            status="pending",
                            thread_id="th-1",
                            approval_decision="maybe",
                            payload_json={},
                            attempts=0,
                            max_attempts=3,
                            available_at=now,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                    await session.flush()

            # Partial unique index uq_agent_jobs_tenant_dedupe allows multiple NULL dedupe_keys
            session.add(
                AgentJob(
                    id="job_null_dedupe_1",
                    tenant_id="t_0004",
                    incident_id=inc_id,
                    job_type="triage",
                    status="pending",
                    thread_id="th-null-1",
                    dedupe_key=None,
                    payload_json={},
                    attempts=0,
                    max_attempts=3,
                    available_at=now,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                AgentJob(
                    id="job_null_dedupe_2",
                    tenant_id="t_0004",
                    incident_id=inc_id,
                    job_type="triage",
                    status="pending",
                    thread_id="th-null-2",
                    dedupe_key=None,
                    payload_json={},
                    attempts=0,
                    max_attempts=3,
                    available_at=now,
                    created_at=now,
                    updated_at=now,
                )
            )
            # While rejecting duplicate non-NULL (tenant_id, dedupe_key)
            session.add(
                AgentJob(
                    id="job_nonnull_dedupe_1",
                    tenant_id="t_0004",
                    incident_id=inc_id,
                    job_type="triage",
                    status="pending",
                    thread_id="th-dup-1",
                    dedupe_key="alert:dup-key-1",
                    payload_json={},
                    attempts=0,
                    max_attempts=3,
                    available_at=now,
                    created_at=now,
                    updated_at=now,
                )
            )
            await session.flush()

            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        AgentJob(
                            id="job_nonnull_dedupe_2",
                            tenant_id="t_0004",
                            incident_id=inc_id,
                            job_type="triage",
                            status="pending",
                            thread_id="th-dup-2",
                            dedupe_key="alert:dup-key-1",
                            payload_json={},
                            attempts=0,
                            max_attempts=3,
                            available_at=now,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                    await session.flush()

            # revoked_tokens PK rejects duplicate jti
            session.add(
                RevokedToken(
                    jti="jti_pk_dup_pg",
                    tenant_id="t_0004",
                    revoked_by="admin-1",
                    reason="test",
                    expires_at=future,
                    revoked_at=now,
                )
            )
            await session.flush()

            with pytest.raises(IntegrityError):
                async with session.begin_nested():
                    session.add(
                        RevokedToken(
                            jti="jti_pk_dup_pg",
                            tenant_id="t_0004",
                            revoked_by="admin-1",
                            reason="duplicate",
                            expires_at=future,
                            revoked_at=now,
                        )
                    )
                    await session.flush()

            await session.commit()

        # Downgrade to 0003_security_blockers drops agent_jobs and revoked_tokens
        await pg_db.engine.dispose()
        await _run_alembic(pg_db.url, "downgrade", "0003_security_blockers")

        check_engine = create_async_db_engine(pg_db.url)
        try:
            async with check_engine.connect() as conn:
                assert await conn.scalar(sa.text("SELECT to_regclass('public.agent_jobs')")) is None
                assert (
                    await conn.scalar(sa.text("SELECT to_regclass('public.revoked_tokens')"))
                    is None
                )
        finally:
            await check_engine.dispose()

        await _run_alembic(pg_db.url, "upgrade", "head")

        verify_engine = create_async_db_engine(pg_db.url)
        try:
            async with verify_engine.connect() as conn:
                assert (
                    await conn.scalar(sa.text("SELECT to_regclass('public.agent_jobs')"))
                    == "agent_jobs"
                )
                assert (
                    await conn.scalar(sa.text("SELECT to_regclass('public.revoked_tokens')"))
                    == "revoked_tokens"
                )
        finally:
            await verify_engine.dispose()


# ---------------------------------------------------------------------------
# 10. Alert Webhook HMAC & Concurrent Dedupe (Zero Orphan Incidents)
# ---------------------------------------------------------------------------


def _sign_pg_alert(raw_body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


async def test_pg_alerts_hmac_and_concurrent_dedupe() -> None:
    webhook_secret = "pg-alert-webhook-secret-32-bytes-long!"
    async with build_pg_gateway_env(alert_webhook_secret=webhook_secret) as env:
        intake_tok = env.mint_jwt(role="intake", sub="pg-intake-alert")

        single_body = json.dumps(
            {
                "alert_id": "pg-alert-single",
                "service": "payments-api",
                "severity": "sev1",
                "title": "Single Alert",
                "description": "HMAC check alert",
            }
        ).encode("utf-8")

        async with env.http_client() as client:
            no_sig = await client.post(
                "/v1/alerts",
                headers={
                    "Authorization": f"Bearer {intake_tok}",
                    "Content-Type": "application/json",
                },
                content=single_body,
            )
            assert no_sig.status_code == 401

            bad_sig = await client.post(
                "/v1/alerts",
                headers={
                    "Authorization": f"Bearer {intake_tok}",
                    "X-Alert-Signature": "sha256=" + ("0" * 64),
                    "Content-Type": "application/json",
                },
                content=single_body,
            )
            assert bad_sig.status_code == 401

            ok_single = await client.post(
                "/v1/alerts",
                headers={
                    "Authorization": f"Bearer {intake_tok}",
                    "X-Alert-Signature": _sign_pg_alert(single_body, webhook_secret),
                    "Content-Type": "application/json",
                },
                content=single_body,
            )
            assert ok_single.status_code == 201, ok_single.text
            assert ok_single.json()["deduplicated"] is False

        race_body = json.dumps(
            {
                "alert_id": "pg-alert-race",
                "service": "payments-api",
                "severity": "sev1",
                "title": "Concurrent Race Alert",
                "description": "Concurrent alert dedupe verification",
            }
        ).encode("utf-8")
        race_sig = _sign_pg_alert(race_body, webhook_secret)
        barrier = asyncio.Barrier(4)

        async def _send_race_alert() -> httpx.Response:
            async with env.http_client() as client:
                await barrier.wait()
                return await client.post(
                    "/v1/alerts",
                    headers={
                        "Authorization": f"Bearer {intake_tok}",
                        "X-Alert-Signature": race_sig,
                        "Content-Type": "application/json",
                    },
                    content=race_body,
                )

        responses = await asyncio.gather(*[_send_race_alert() for _ in range(4)])
        assert all(resp.status_code in (200, 201) for resp in responses)
        created_resps = [resp for resp in responses if resp.status_code == 201]
        dedup_resps = [resp for resp in responses if resp.status_code == 200]
        assert len(created_resps) == 1
        assert len(dedup_resps) == 3
        assert created_resps[0].json()["deduplicated"] is False
        assert all(resp.json()["deduplicated"] is True for resp in dedup_resps)

        inc_ids = {resp.json()["incident"]["id"] for resp in responses}
        job_ids = {resp.json()["job"]["id"] for resp in responses}
        assert len(inc_ids) == 1
        assert len(job_ids) == 1

        async with env.session_factory() as db_session:
            inc_count = await db_session.scalar(
                sa.select(sa.func.count())
                .select_from(Incident)
                .where(Incident.title == "Concurrent Race Alert")
            )
            job_count = await db_session.scalar(
                sa.select(sa.func.count())
                .select_from(AgentJob)
                .where(AgentJob.dedupe_key == "alert:pg-alert-race")
            )
            assert inc_count == 1
            assert job_count == 1


# ---------------------------------------------------------------------------
# 11. Concurrent Job Claim (SKIP LOCKED), Lease Reclaim & Dead-Letter
# ---------------------------------------------------------------------------


async def test_pg_concurrent_job_claim_skip_locked_and_dead_letter() -> None:
    async with build_pg_gateway_env() as env:
        intake_tok = env.mint_jwt(role="intake", sub="pg-intake-claim")
        worker_tok = env.mint_jwt(role="triage_agent", sub="pg-worker-claim")

        async with env.http_client() as client:
            for idx in (1, 2):
                resp = await client.post(
                    "/v1/alerts",
                    headers={"Authorization": f"Bearer {intake_tok}"},
                    json={
                        "alert_id": f"pg-claim-{idx}",
                        "service": "payments-api",
                        "severity": "sev1",
                        "title": f"Claim race job {idx}",
                        "description": "SKIP LOCKED verification",
                    },
                )
                assert resp.status_code == 201, resp.text

        barrier = asyncio.Barrier(5)

        async def _claim(idx: int) -> httpx.Response:
            async with env.http_client() as client:
                await barrier.wait()
                return await client.post(
                    "/v1/jobs/claim",
                    headers={"Authorization": f"Bearer {worker_tok}"},
                    json={"worker_id": f"wrk-race-{idx}", "lease_seconds": 60},
                )

        claim_resps = await asyncio.gather(*[_claim(i) for i in range(5)])
        claimed = [r for r in claim_resps if r.status_code == 200]
        empty = [r for r in claim_resps if r.status_code == 204]
        assert len(claimed) == 2
        assert len(empty) == 3

        claimed_jobs = [r.json() for r in claimed]
        assert len({j["id"] for j in claimed_jobs}) == 2
        assert all(j["attempts"] == 1 for j in claimed_jobs)

        job_1 = claimed_jobs[0]
        job_2 = claimed_jobs[1]
        job_1_id = str(job_1["id"])
        job_2_id = str(job_2["id"])
        job_2_worker = str(job_2["claimed_by"]).split(":", 1)[1]

        # Complete job_2 so only job_1 goes through lease expiry -> reclaim -> dead_letter
        async with env.http_client() as client:
            done_2 = await client.post(
                f"/v1/jobs/{job_2_id}/complete",
                headers={"Authorization": f"Bearer {worker_tok}"},
                json={
                    "worker_id": job_2_worker,
                    "outcome": "completed",
                    "thread_id": str(job_2["thread_id"]),
                    "result_json": {"status": "completed"},
                },
            )
            assert done_2.status_code == 200, done_2.text

            # Before lease expiry -> nothing available (204)
            env.clock.advance(30)
            none_yet = await client.post(
                "/v1/jobs/claim",
                headers={"Authorization": f"Bearer {worker_tok}"},
                json={"worker_id": "wrk-reclaimer", "lease_seconds": 60},
            )
            assert none_yet.status_code == 204

            # Past lease expiry -> reclaimed once (attempts=2)
            env.clock.advance(35)
            reclaim_2 = await client.post(
                "/v1/jobs/claim",
                headers={"Authorization": f"Bearer {worker_tok}"},
                json={"worker_id": "wrk-reclaimer", "lease_seconds": 60},
            )
            assert reclaim_2.status_code == 200
            assert reclaim_2.json()["id"] == job_1_id
            assert reclaim_2.json()["attempts"] == 2

            # Past lease expiry -> reclaimed for final attempt (attempts=3 == max_attempts)
            env.clock.advance(65)
            reclaim_3 = await client.post(
                "/v1/jobs/claim",
                headers={"Authorization": f"Bearer {worker_tok}"},
                json={"worker_id": "wrk-reclaimer", "lease_seconds": 60},
            )
            assert reclaim_3.status_code == 200
            assert reclaim_3.json()["id"] == job_1_id
            assert reclaim_3.json()["attempts"] == 3

            # Past lease expiry with max_attempts exhausted -> dead_letter, claim returns 204
            env.clock.advance(65)
            after_exhaust = await client.post(
                "/v1/jobs/claim",
                headers={"Authorization": f"Bearer {worker_tok}"},
                json={"worker_id": "wrk-reclaimer", "lease_seconds": 60},
            )
            assert after_exhaust.status_code == 204

            fetched_1 = await client.get(
                f"/v1/jobs/{job_1_id}",
                headers={"Authorization": f"Bearer {worker_tok}"},
            )
            assert fetched_1.status_code == 200
            assert fetched_1.json()["status"] == "dead_letter"


# ---------------------------------------------------------------------------
# 12. E2E HITL Auto-Resume (Approve, Reject, & Approve-Before-Complete Race)
# ---------------------------------------------------------------------------


async def test_pg_e2e_hitl_auto_resume_and_approve_before_complete_race(
    tmp_path: Path,
) -> None:
    async with build_pg_gateway_env() as env:
        intake_tok = env.mint_jwt(role="intake", sub="pg-e2e-intake")
        triage_tok = env.mint_jwt(role="triage_agent", sub="pg-e2e-worker")
        approver_tok = env.mint_jwt(role="approver", sub="pg-e2e-approver")

        ckpt_settings = GatewaySettings(
            ENVIRONMENT="test",
            CHECKPOINT_BACKEND="sqlite",
            CHECKPOINT_SQLITE_PATH=str(tmp_path / "pg_e2e_ckpt.db"),
        )
        mcp_client = McpGatewayClient(
            gateway_url="http://testserver",
            jwt_token=triage_tok,
            asgi_app=env.app,
        )
        llm_router = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())

        async with open_checkpointer(ckpt_settings) as checkpointer:
            worker = TriageAgentWorker(
                mcp_client=mcp_client,
                llm_router=llm_router,
                checkpointer=checkpointer,
            )
            daemon = AgentWorkerDaemon(
                worker=worker,
                mcp_client=mcp_client,
                worker_id="pg-daemon-1",
                environment="test",
                checkpoint_backend="sqlite",
            )

            # (a) Approve path
            async with env.http_client() as client:
                a_resp = await client.post(
                    "/v1/alerts",
                    headers={"Authorization": f"Bearer {intake_tok}"},
                    json={
                        "alert_id": "pg-e2e-approve",
                        "service": "payments-api",
                        "severity": "sev1",
                        "title": "QueuePool saturation approve",
                        "description": "HTTP 500 spikes after PR #42",
                        "repo": "acme/payments-api",
                        "pr_number": 42,
                        "trace_id": "tr-pay-9001",
                        "require_remediation_write": True,
                    },
                )
                assert a_resp.status_code == 201, a_resp.text
                inc_a_id = str(a_resp.json()["incident"]["id"])

            assert await daemon.run_once() is True
            assert len(env.github_store.mutations) == 0

            async with env.http_client() as client:
                pending = await client.get(
                    "/v1/approvals?status=pending",
                    headers={"Authorization": f"Bearer {approver_tok}"},
                )
                assert pending.status_code == 200
                apr_a_id = next(
                    item["id"] for item in pending.json() if item["incident_id"] == inc_a_id
                )
                ok_apr = await client.post(
                    f"/v1/approvals/{apr_a_id}/approve",
                    headers={"Authorization": f"Bearer {approver_tok}"},
                    json={"reason": "Approved in Postgres E2E"},
                )
                assert ok_apr.status_code == 200

            assert await daemon.run_once() is True
            assert len(env.github_store.mutations) == 1

            async with env.http_client() as client:
                inc_a = await client.get(
                    f"/v1/incidents/{inc_a_id}",
                    headers={"Authorization": f"Bearer {intake_tok}"},
                )
                assert inc_a.status_code == 200
                assert inc_a.json()["status"] == "triaged"
                assert isinstance(inc_a.json()["triage_report"], dict)

            # (b) Reject path
            async with env.http_client() as client:
                r_resp = await client.post(
                    "/v1/alerts",
                    headers={"Authorization": f"Bearer {intake_tok}"},
                    json={
                        "alert_id": "pg-e2e-reject",
                        "service": "payments-api",
                        "severity": "sev1",
                        "title": "QueuePool saturation reject",
                        "description": "HTTP 500 spikes after PR #42",
                        "repo": "acme/payments-api",
                        "pr_number": 42,
                        "trace_id": "tr-pay-9001",
                        "require_remediation_write": True,
                    },
                )
                assert r_resp.status_code == 201
                inc_r_id = str(r_resp.json()["incident"]["id"])

            assert await daemon.run_once() is True
            async with env.http_client() as client:
                pending = await client.get(
                    "/v1/approvals?status=pending",
                    headers={"Authorization": f"Bearer {approver_tok}"},
                )
                apr_r_id = next(
                    item["id"] for item in pending.json() if item["incident_id"] == inc_r_id
                )
                rej_resp = await client.post(
                    f"/v1/approvals/{apr_r_id}/reject",
                    headers={"Authorization": f"Bearer {approver_tok}"},
                    json={"reason": "Rejected in Postgres E2E"},
                )
                assert rej_resp.status_code == 200

            assert await daemon.run_once() is True
            assert len(env.github_store.mutations) == 1

            # (c) Race: human approves BEFORE worker calls /complete(outcome="awaiting_approval")
            async with env.http_client() as client:
                c_resp = await client.post(
                    "/v1/alerts",
                    headers={"Authorization": f"Bearer {intake_tok}"},
                    json={
                        "alert_id": "pg-e2e-race",
                        "service": "payments-api",
                        "severity": "sev1",
                        "title": "QueuePool saturation race",
                        "description": "HTTP 500 spikes after PR #42",
                        "repo": "acme/payments-api",
                        "pr_number": 42,
                        "trace_id": "tr-pay-9001",
                        "require_remediation_write": True,
                    },
                )
                assert c_resp.status_code == 201
                inc_c_id = str(c_resp.json()["incident"]["id"])

            claimed = await mcp_client.claim_job(worker_id="pg-race-worker", lease_seconds=120)
            assert claimed is not None
            assert claimed.incident_id == inc_c_id
            payload = dict(claimed.payload_json or {})
            paused_res = await worker.start_triage(
                TriageInput(
                    incident_id=claimed.incident_id,
                    tenant_id=claimed.tenant_id,
                    title=str(payload["title"]),
                    description=str(payload["description"]),
                    service=str(payload["service"]),
                    repo=payload.get("repo"),
                    pr_number=payload.get("pr_number"),
                    trace_id=payload.get("trace_id"),
                    require_remediation_write=True,
                ),
                thread_id=claimed.thread_id,
            )
            assert paused_res.status == "awaiting_approval"
            assert paused_res.pending_approval is not None
            apr_c_id = paused_res.pending_approval.approval_id

            # Human approves BEFORE worker reports completion!
            async with env.http_client() as client:
                race_apr = await client.post(
                    f"/v1/approvals/{apr_c_id}/approve",
                    headers={"Authorization": f"Bearer {approver_tok}"},
                    json={"reason": "Approved before /complete"},
                )
                assert race_apr.status_code == 200

            await mcp_client.complete_job(
                claimed.id,
                worker_id="pg-race-worker",
                outcome="awaiting_approval",
                thread_id=paused_res.thread_id,
                pending_approval_id=apr_c_id,
                result_json=paused_res.model_dump(mode="json"),
            )

            # /complete detected already-approved state and enqueued resume immediately
            assert await daemon.run_once() is True
            assert len(env.github_store.mutations) == 2

            async with env.http_client() as client:
                inc_c = await client.get(
                    f"/v1/incidents/{inc_c_id}",
                    headers={"Authorization": f"Bearer {intake_tok}"},
                )
                assert inc_c.status_code == 200
                assert inc_c.json()["status"] == "triaged"


# ---------------------------------------------------------------------------
# 13. Token Revocation Fail-Closed & Purge Expired
# ---------------------------------------------------------------------------


async def test_pg_injection_warnings_stay_with_their_incident() -> None:
    now = datetime.now(UTC)
    async with isolated_postgres_db() as db, db.session_factory() as session:
        for tenant, incident, source, score in (
            ("t1", "inc_a", "alert", 0.4),
            ("t1", "inc_a", "alert", 0.9),
            ("t1", "inc_b", "logs__query_logs", 0.4),
            ("t2", "inc_a", "runbooks__get_runbook", 0.4),
        ):
            await record_injection_signal(
                session,
                GatewayMetrics(),
                InjectionScanResult(
                    suspicious=True,
                    risk_score=score,
                    matched_patterns=["instruction_override"],
                    source=source,
                ),
                tenant_id=tenant,
                actor_sub="agent",
                correlation_id="cid",
                incident_id=incident,
                now=now,
            )
        await session.commit()
        warnings = await load_injection_warnings(session, "t1", ["inc_a", None])
    assert list(warnings) == ["inc_a"]
    [warning] = warnings["inc_a"]
    assert (warning.source, warning.risk_score) == ("alert", 0.9)
    assert warning.patterns == ["instruction_override"]


async def test_pg_token_revocation_fail_closed_and_purge() -> None:
    async with build_pg_gateway_env() as env:
        user_tok = env.mint_jwt(role="viewer", sub="viewer-pg-rev", jti="jti-pg-rev-user")
        other_tok = env.mint_jwt(role="viewer", sub="viewer-pg-other", jti="jti-pg-rev-other")
        _ = other_tok

        async with env.open_mcp(user_tok) as session:
            tools = await session.list_tools()
            assert len(tools.tools) > 0

        async with env.http_client() as client:
            assert (
                await client.get("/v1/incidents", headers={"Authorization": f"Bearer {user_tok}"})
            ).status_code == 200

            # Non-admin cannot revoke another principal's JTI -> 403
            forbidden = await client.post(
                "/v1/auth/revoke",
                headers={"Authorization": f"Bearer {user_tok}"},
                json={"jti": "jti-pg-rev-other"},
            )
            assert forbidden.status_code == 403

            # Caller can revoke own JTI -> 200
            rev_ok = await client.post(
                "/v1/auth/revoke",
                headers={"Authorization": f"Bearer {user_tok}"},
                json={"reason": "Compromised session"},
            )
            assert rev_ok.status_code == 200, rev_ok.text
            assert rev_ok.json()["jti"] == "jti-pg-rev-user"

            # Immediately returns 401 on BOTH /v1/* and /mcp
            assert (
                await client.get("/v1/incidents", headers={"Authorization": f"Bearer {user_tok}"})
            ).status_code == 401
            mcp_denied = await client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {user_tok}",
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            assert mcp_denied.status_code == 401

        # TokenRevocationRepo.purge_expired deletes ONLY expired rows
        now = env.clock.utc_now()
        async with env.session_factory() as db_session:
            rev_repo = TokenRevocationRepo(db_session)
            await rev_repo.revoke(
                "jti-pg-expired",
                "default",
                "admin-1",
                now - timedelta(seconds=30),
                now=now,
            )
            await rev_repo.revoke(
                "jti-pg-active",
                "default",
                "admin-1",
                now + timedelta(hours=1),
                now=now,
            )
            await db_session.commit()

            deleted = await rev_repo.purge_expired(now=now)
            await db_session.commit()
            assert deleted == 1
            assert await rev_repo.is_revoked("jti-pg-expired") is False
            assert await rev_repo.is_revoked("jti-pg-active") is True
            assert await rev_repo.is_revoked("jti-pg-rev-user") is True


# ---------------------------------------------------------------------------
# 14. /readyz + BackgroundReaper against Real PostgreSQL 16
# ---------------------------------------------------------------------------


async def test_pg_readyz_and_background_reaper() -> None:
    async with build_pg_gateway_env() as env:
        async with env.http_client() as client:
            ready_resp = await client.get("/readyz")
            assert ready_resp.status_code == 200, ready_resp.text
            assert ready_resp.json() == {
                "status": "ready",
                "checks": {
                    "database": "ok",
                    "redis": "skipped",
                    "downstream_servers": {
                        "logs": "ok",
                        "github": "ok",
                        "runbooks": "ok",
                    },
                },
            }

        now = env.clock.utc_now()
        async with env.session_factory() as db_session:
            inc = await IncidentRepo(db_session).create(
                "default",
                "payments-api",
                "sev1",
                "Reaper Postgres test",
                "Seed expired leases and tokens",
                "intake-pg-reaper",
            )
            inc_id = inc.id

            db_session.add(
                IdempotencyLedger(
                    id="idem_pg_reap_exp",
                    tenant_id="default",
                    idempotency_key="idem-pg-reap-key",
                    actor_sub="agent-pg",
                    tool_name="github__create_issue",
                    args_hash="a" * 64,
                    status="in_progress",
                    lease_expires_at=now - timedelta(seconds=15),
                    expires_at=now + timedelta(hours=1),
                    created_at=now - timedelta(minutes=2),
                    updated_at=now - timedelta(minutes=2),
                )
            )
            db_session.add_all(
                [
                    Approval(
                        id="apr_pg_reap_pend",
                        tenant_id="default",
                        incident_id=inc_id,
                        requested_by="agent-pg",
                        tool_name="github__post_pr_comment",
                        tool_schema_hash="s" * 64,
                        args_hash="1" * 64,
                        args_redacted={},
                        risk_level="medium",
                        status=ApprovalStatus.PENDING.value,
                        expires_at=now - timedelta(seconds=5),
                        created_at=now - timedelta(minutes=20),
                        updated_at=now - timedelta(minutes=20),
                    ),
                    Approval(
                        id="apr_pg_reap_app",
                        tenant_id="default",
                        incident_id=inc_id,
                        requested_by="agent-pg",
                        approved_by="approver-pg",
                        tool_name="github__post_pr_comment",
                        tool_schema_hash="s" * 64,
                        args_hash="2" * 64,
                        args_redacted={},
                        risk_level="medium",
                        status=ApprovalStatus.APPROVED.value,
                        expires_at=now - timedelta(seconds=1),
                        created_at=now - timedelta(minutes=20),
                        updated_at=now - timedelta(minutes=10),
                    ),
                ]
            )
            db_session.add_all(
                [
                    AgentJob(
                        id="job_pg_reap_retry",
                        tenant_id="default",
                        incident_id=inc_id,
                        job_type=AgentJobType.TRIAGE.value,
                        status=AgentJobStatus.RUNNING.value,
                        thread_id="th-pg-reap-1",
                        payload_json={},
                        claimed_by="worker-1",
                        lease_expires_at=now - timedelta(seconds=10),
                        attempts=1,
                        max_attempts=3,
                        available_at=now - timedelta(minutes=1),
                        created_at=now - timedelta(minutes=2),
                        updated_at=now - timedelta(minutes=1),
                    ),
                    AgentJob(
                        id="job_pg_reap_dead",
                        tenant_id="default",
                        incident_id=inc_id,
                        job_type=AgentJobType.TRIAGE.value,
                        status=AgentJobStatus.RUNNING.value,
                        thread_id="th-pg-reap-2",
                        payload_json={},
                        claimed_by="worker-1",
                        lease_expires_at=now - timedelta(seconds=10),
                        attempts=3,
                        max_attempts=3,
                        available_at=now - timedelta(minutes=1),
                        created_at=now - timedelta(minutes=2),
                        updated_at=now - timedelta(minutes=1),
                    ),
                ]
            )
            db_session.add(
                RevokedToken(
                    jti="jti-pg-reap-expired",
                    tenant_id="default",
                    revoked_by="admin-pg",
                    reason="expired cleanup",
                    expires_at=now - timedelta(seconds=30),
                    revoked_at=now - timedelta(minutes=10),
                )
            )
            await db_session.commit()

        reaper = BackgroundReaper(
            env.session_factory,
            utc_clock=env.clock.utc_now,
        )
        counts = await reaper.run_once()
        assert counts == {
            "idempotency": 1,
            "approval": 2,
            "job_retry": 1,
            "job_dead_letter": 1,
            "revoked_token": 1,
        }

        async with env.session_factory() as verify_session:
            idem = await verify_session.get(IdempotencyLedger, "idem_pg_reap_exp")
            assert idem is not None
            assert idem.status == "unknown"
            assert idem.lease_expires_at is None

            apr_pend = await verify_session.get(Approval, "apr_pg_reap_pend")
            apr_app = await verify_session.get(Approval, "apr_pg_reap_app")
            assert apr_pend is not None and apr_pend.status == ApprovalStatus.EXPIRED.value
            assert apr_app is not None and apr_app.status == ApprovalStatus.EXPIRED.value

            job_retry = await verify_session.get(AgentJob, "job_pg_reap_retry")
            job_dead = await verify_session.get(AgentJob, "job_pg_reap_dead")
            assert job_retry is not None
            assert job_retry.status == AgentJobStatus.PENDING.value
            assert job_retry.claimed_by is None
            assert job_retry.lease_expires_at is None
            assert job_dead is not None
            assert job_dead.status == AgentJobStatus.DEAD_LETTER.value
            assert job_dead.claimed_by is None
            assert job_dead.lease_expires_at is None

            rev = await verify_session.get(RevokedToken, "jti-pg-reap-expired")
            assert rev is None


# ---------------------------------------------------------------------------
# 10. DR Drill: Export, Tamper Reject, Restore, Hybrid Search, & Rollback
# ---------------------------------------------------------------------------


async def test_pg_dr_drill_export_restore_and_rollback(tmp_path: Path) -> None:
    async with isolated_postgres_db() as db_a:
        now = datetime(2026, 12, 23, 15, 30, 45, 654321, tzinfo=UTC)
        async with db_a.session_factory() as session:
            inc = await IncidentRepo(session).create(
                tenant_id="tenant-dr",
                service="payments-api",
                severity="sev1",
                title="Postgres DR drill incident",
                description="Verify full export/restore and Alembic rollback",
                created_by="intake-dr",
            )
            session.add(
                Approval(
                    id="apr_pg_dr_1",
                    tenant_id="tenant-dr",
                    incident_id=inc.id,
                    requested_by="agent-dr",
                    tool_name="github__post_pr_comment",
                    tool_schema_hash="a" * 64,
                    args_hash="b" * 64,
                    args_redacted={"repo": "acme/payments-api", "pr_number": 99},
                    risk_level="medium",
                    status=ApprovalStatus.APPROVED.value,
                    approved_by="approver-dr",
                    expires_at=now + timedelta(minutes=15),
                    created_at=now,
                    updated_at=now,
                )
            )
            await session.flush()
            session.add(
                AgentJob(
                    id="job_pg_dr_1",
                    tenant_id="tenant-dr",
                    incident_id=inc.id,
                    job_type=AgentJobType.TRIAGE.value,
                    status=AgentJobStatus.PENDING.value,
                    thread_id="th-pg-dr-1",
                    approval_id="apr_pg_dr_1",
                    payload_json={"incident_id": inc.id},
                    attempts=0,
                    max_attempts=3,
                    available_at=now,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                IdempotencyLedger(
                    id="idem_pg_dr_1",
                    tenant_id="tenant-dr",
                    idempotency_key="idem-key-pg-dr-1",
                    actor_sub="agent-dr",
                    tool_name="github__post_pr_comment",
                    args_hash="b" * 64,
                    status="completed",
                    response_payload={"ok": True},
                    expires_at=now + timedelta(hours=1),
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                BudgetUsage(
                    id="bdg_pg_dr_1",
                    tenant_id="tenant-dr",
                    incident_id=inc.id,
                    tool_calls_count=1,
                    llm_input_tokens=200,
                    llm_output_tokens=100,
                    cost_microusd=900,
                    updated_at=now,
                )
            )
            session.add(
                DailyBudgetUsage(
                    id="dbdg_pg_dr_1",
                    tenant_id="tenant-dr",
                    scope_type="tenant",
                    scope_id="tenant-dr",
                    usage_date="2026-12-23",
                    tool_calls_count=1,
                    llm_input_tokens=200,
                    llm_output_tokens=100,
                    cost_microusd=900,
                    updated_at=now,
                )
            )
            session.add(
                RevokedToken(
                    jti="jti-pg-dr-1",
                    tenant_id="tenant-dr",
                    revoked_by="admin-dr",
                    reason="pg dr drill",
                    expires_at=now + timedelta(hours=2),
                    revoked_at=now,
                )
            )

            audit_repo = AuditRepo(session)
            for idx in range(3):
                await audit_repo.append_event(
                    tenant_id="tenant-dr",
                    event_type="tool_call",
                    actor_sub="agent-dr",
                    correlation_id=f"cid-pg-dr-{idx}",
                    decision="allowed",
                    payload={"seq_index": idx},
                    now=now + timedelta(microseconds=idx * 111111),
                )

            await RunbookRepo(session).upsert_chunks(
                "tenant-dr",
                [
                    {
                        "doc_id": "rb-pg-dr-1",
                        "chunk_index": 0,
                        "service": "payments-api",
                        "title": "PostgreSQL Connection Exhaustion",
                        "content": "Drain worker pool and verify pgbouncer transaction limits.",
                    }
                ],
                now=now,
            )
            await session.commit()

        backup_path = tmp_path / "pg_backup.json"
        export_summary = await export_backup(db_a.url, backup_path)
        assert export_summary["row_counts"]["incidents"] == 1
        assert export_summary["row_counts"]["approvals"] == 1
        assert export_summary["row_counts"]["audit_events"] == 3
        assert export_summary["row_counts"]["agent_jobs"] == 1
        assert export_summary["row_counts"]["idempotency_ledger"] == 1
        assert export_summary["row_counts"]["budget_usage"] == 1
        assert export_summary["row_counts"]["daily_budget_usage"] == 1
        assert export_summary["row_counts"]["revoked_tokens"] == 1
        assert export_summary["row_counts"]["runbook_chunks"] == 1

        async with isolated_postgres_db() as db_b:
            tampered_path = tmp_path / "pg_tampered.json"
            tampered_doc = json.loads(backup_path.read_text(encoding="utf-8"))
            tampered_doc["tables"]["audit_events"][0]["decision"] = "denied"
            tampered_path.write_text(json.dumps(tampered_doc), encoding="utf-8")

            with pytest.raises(ValueError, match="Backup checksum mismatch"):
                await restore_backup(db_b.url, tampered_path)

            restore_summary = await restore_backup(db_b.url, backup_path)
            assert restore_summary["restored"] is True
            assert restore_summary["row_counts"] == export_summary["row_counts"]

            async with db_b.session_factory() as session_b:
                for model_cls, expected_cnt in (
                    (Incident, 1),
                    (Approval, 1),
                    (AuditEvent, 3),
                    (AgentJob, 1),
                    (IdempotencyLedger, 1),
                    (BudgetUsage, 1),
                    (DailyBudgetUsage, 1),
                    (RevokedToken, 1),
                ):
                    actual_cnt = await session_b.scalar(
                        sa.select(sa.func.count()).select_from(model_cls)
                    )
                    assert actual_cnt == expected_cnt

                hits = await RunbookRepo(session_b).hybrid_search(
                    "tenant-dr",
                    "pgbouncer connection exhaustion",
                    service="payments-api",
                )
                assert len(hits) == 1
                assert hits[0].chunk.doc_id == "rb-pg-dr-1"

            verify_b = await verify_all_audit_chains(db_b.url)
            assert verify_b == {
                "verified": True,
                "tenants": {
                    "tenant-dr": {"ok": True, "count": 3, "error": None},
                },
            }

            # Alembic rollback drill on DB B: downgrade 0003_security_blockers -> upgrade head
            await db_b.engine.dispose()
            await _run_alembic(db_b.url, "downgrade", "0003_security_blockers")

            check_engine = create_async_db_engine(db_b.url)
            try:
                async with check_engine.connect() as conn:
                    assert (
                        await conn.scalar(sa.text("SELECT to_regclass('public.agent_jobs')"))
                        is None
                    )
                    assert (
                        await conn.scalar(sa.text("SELECT to_regclass('public.revoked_tokens')"))
                        is None
                    )
            finally:
                await check_engine.dispose()

            await _run_alembic(db_b.url, "upgrade", "head")

            recheck_engine = create_async_db_engine(db_b.url)
            try:
                async with recheck_engine.connect() as conn:
                    assert (
                        await conn.scalar(sa.text("SELECT to_regclass('public.agent_jobs')"))
                        == "agent_jobs"
                    )
                    assert (
                        await conn.scalar(sa.text("SELECT to_regclass('public.revoked_tokens')"))
                        == "revoked_tokens"
                    )
            finally:
                await recheck_engine.dispose()

            verify_after_rollback = await verify_all_audit_chains(db_b.url)
            assert verify_after_rollback == {
                "verified": True,
                "tenants": {
                    "tenant-dr": {"ok": True, "count": 3, "error": None},
                },
            }


# ---------------------------------------------------------------------------
# 15. Least-Privilege PostgreSQL 16 Role Enforcement
# ---------------------------------------------------------------------------


def _assert_pg_insufficient_privilege(exc: DBAPIError) -> None:
    orig = getattr(exc, "orig", exc)
    sqlstate = getattr(orig, "sqlstate", None)
    assert sqlstate == "42501" or "InsufficientPrivilege" in type(orig).__name__, (
        f"Expected PostgreSQL InsufficientPrivilegeError (42501), got {type(orig).__name__}: {orig}"
    )


async def test_pg_checkpoint_grants_are_enough_and_private() -> None:
    async with isolated_postgres_db() as pg_db:
        suffix = uuid.uuid4().hex[:8]
        cp_role, other_role = f"mcp_cp_{suffix}", f"mcp_other_{suffix}"
        role_password = f"PgRoleTest_{uuid.uuid4().hex}_1!"
        try:
            async with pg_db.engine.begin() as conn:
                await conn.exec_driver_sql("REVOKE ALL ON SCHEMA public FROM PUBLIC")
                for role in (cp_role, other_role):
                    await conn.exec_driver_sql(
                        psycopg_sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}")
                        .format(psycopg_sql.Identifier(role), psycopg_sql.Literal(role_password))
                        .as_string(None)
                    )

            absent = await apply_checkpoint_grants(
                pg_db.url, checkpoint_database="mcp_not_here", checkpoint_role=cp_role
            )
            assert absent == 0
            applied = await apply_checkpoint_grants(
                pg_db.url, checkpoint_database=pg_db.db_name, checkpoint_role=cp_role
            )
            assert applied == 3

            def url(role: str) -> str:
                return (
                    make_url(pg_db.url)
                    .set(username=role, password=role_password)
                    .render_as_string(hide_password=False)
                )

            cp_engine = create_async_db_engine(url(cp_role))
            try:
                async with cp_engine.begin() as conn:
                    await conn.exec_driver_sql("CREATE TABLE cp_probe (id int)")
                    await conn.exec_driver_sql("INSERT INTO cp_probe VALUES (1)")
            finally:
                await cp_engine.dispose()

            other_engine = create_async_db_engine(url(other_role))
            try:
                with pytest.raises(Exception, match="permission denied for database"):
                    async with other_engine.connect():
                        pass
            finally:
                await other_engine.dispose()
        finally:
            async with pg_db.engine.begin() as conn:
                for role in (cp_role, other_role):
                    ident = psycopg_sql.Identifier(role)
                    for stmt in ("DROP OWNED BY {}", "DROP ROLE IF EXISTS {}"):
                        await conn.exec_driver_sql(
                            psycopg_sql.SQL(stmt).format(ident).as_string(None)
                        )


async def test_pg_least_privilege_db_roles_enforced() -> None:
    async with isolated_postgres_db() as pg_db:
        suffix = uuid.uuid4().hex[:8]
        mig_role = f"mcp_mig_{suffix}"
        gw_role = f"mcp_gw_{suffix}"
        rb_role = f"mcp_rb_{suffix}"
        cp_role = f"mcp_cp_{suffix}"
        role_password = f"PgRoleTest_{uuid.uuid4().hex}_1!"

        base_url = make_url(pg_db.url)
        mig_url = base_url.set(username=mig_role, password=role_password).render_as_string(
            hide_password=False
        )
        gw_url = base_url.set(username=gw_role, password=role_password).render_as_string(
            hide_password=False
        )
        rb_url = base_url.set(username=rb_role, password=role_password).render_as_string(
            hide_password=False
        )
        cp_url = base_url.set(username=cp_role, password=role_password).render_as_string(
            hide_password=False
        )

        try:
            async with pg_db.engine.begin() as conn:
                for role in (mig_role, gw_role, rb_role, cp_role):
                    create_role_sql = (
                        psycopg_sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}")
                        .format(psycopg_sql.Identifier(role), psycopg_sql.Literal(role_password))
                        .as_string(None)
                    )
                    await conn.exec_driver_sql(create_role_sql)

            await apply_post_migration_grants(
                pg_db.url,
                migrate_role=mig_role,
                gateway_role=gw_role,
                runbooks_role=rb_role,
                database_name=pg_db.db_name,
                checkpoint_role=cp_role,
                transfer_ownership=True,
            )

            # 1. mcp_runbooks: SELECT/INSERT/UPDATE on runbook_chunks ONLY; zero access elsewhere
            rb_engine = create_async_db_engine(rb_url)
            try:
                rb_sf = create_session_factory(rb_engine)
                async with rb_sf() as s:
                    await RunbookRepo(s).upsert_chunks(
                        "t-roles",
                        [
                            {
                                "doc_id": "rb-role-1",
                                "chunk_index": 0,
                                "service": "payments-api",
                                "title": "Role Test",
                                "content": "Runbook content",
                            }
                        ],
                    )
                    await s.commit()

                async with rb_sf() as s:
                    with pytest.raises(DBAPIError) as exc_del_rb:
                        await s.execute(sa.text("DELETE FROM runbook_chunks"))
                    _assert_pg_insufficient_privilege(exc_del_rb.value)
                    await s.rollback()

                    for forbidden_sql in (
                        "SELECT count(*) FROM incidents",
                        "SELECT count(*) FROM approvals",
                        "SELECT count(*) FROM audit_events",
                        "SELECT count(*) FROM audit_anchors",
                        "SELECT count(*) FROM revoked_tokens",
                        "SELECT count(*) FROM alembic_version",
                        "CREATE TABLE rogue_rb_table (id int)",
                    ):
                        with pytest.raises(DBAPIError) as exc_rb:
                            await s.execute(sa.text(forbidden_sql))
                        _assert_pg_insufficient_privilege(exc_rb.value)
                        await s.rollback()
            finally:
                await rb_engine.dispose()

            # 2. mcp_gateway: RW operational tables, INSERT+SELECT on audit_*, SELECT runbook_chunks
            gw_engine = create_async_db_engine(gw_url)
            try:
                gw_sf = create_session_factory(gw_engine)
                async with gw_sf() as s:
                    inc = await IncidentRepo(s).create(
                        "t-roles", "payments-api", "sev2", "GW Role Test", "Desc", "intake"
                    )
                    await AuditRepo(s).append_event(
                        tenant_id="t-roles",
                        event_type="incident_created",
                        actor_sub="intake",
                        correlation_id="cid-roles-1",
                        decision="allowed",
                        payload={"incident_id": inc.id},
                    )
                    rb_count = await s.scalar(sa.text("SELECT count(*) FROM runbook_chunks"))
                    assert rb_count == 1
                    await s.commit()

                async with gw_sf() as s:
                    for forbidden_gw_sql in (
                        "UPDATE audit_events SET decision = 'tampered'",
                        "DELETE FROM audit_events",
                        "DELETE FROM audit_anchors",
                        "UPDATE audit_anchors SET head_hash = 'tampered'",
                        "DELETE FROM runbook_chunks",
                        "UPDATE runbook_chunks SET title = 'tampered'",
                        "SELECT count(*) FROM alembic_version",
                        "CREATE TABLE rogue_gw_table (id int)",
                    ):
                        with pytest.raises(DBAPIError) as exc_gw:
                            await s.execute(sa.text(forbidden_gw_sql))
                        _assert_pg_insufficient_privilege(exc_gw.value)
                        await s.rollback()
            finally:
                await gw_engine.dispose()

            # 3. mcp_migrate: owns tables & schema DDL, can run DDL + read alembic_version
            mig_engine = create_async_db_engine(mig_url)
            try:
                async with mig_engine.begin() as conn:
                    ver = await conn.scalar(sa.text("SELECT version_num FROM alembic_version"))
                    assert ver == "0006_notifications"
                    await conn.execute(sa.text("CREATE TABLE mig_ddl_probe (id int)"))
                    await conn.execute(sa.text("DROP TABLE mig_ddl_probe"))
            finally:
                await mig_engine.dispose()

            # 4. mcp_checkpoint: cannot connect to mcp_guardrail isolated database
            cp_engine = create_async_db_engine(cp_url)
            try:
                with pytest.raises(DBAPIError) as exc_cp:
                    async with cp_engine.connect() as conn:
                        await conn.execute(sa.text("SELECT 1"))
                _assert_pg_insufficient_privilege(exc_cp.value)
            finally:
                await cp_engine.dispose()
        finally:
            async with pg_db.engine.begin() as cleanup_conn:
                for role in (mig_role, gw_role, rb_role, cp_role):
                    reassign_sql = (
                        psycopg_sql.SQL("REASSIGN OWNED BY {} TO CURRENT_USER")
                        .format(psycopg_sql.Identifier(role))
                        .as_string(None)
                    )
                    drop_owned_sql = (
                        psycopg_sql.SQL("DROP OWNED BY {}")
                        .format(psycopg_sql.Identifier(role))
                        .as_string(None)
                    )
                    drop_role_sql = (
                        psycopg_sql.SQL("DROP ROLE IF EXISTS {}")
                        .format(psycopg_sql.Identifier(role))
                        .as_string(None)
                    )
                    await cleanup_conn.exec_driver_sql(reassign_sql)
                    await cleanup_conn.exec_driver_sql(drop_owned_sql)
                    await cleanup_conn.exec_driver_sql(drop_role_sql)


# ---------------------------------------------------------------------------
# 16. Migration 0005 Round-Trip, WORM Anchoring, & Tamper-Safe Retention Prune
# ---------------------------------------------------------------------------


async def test_pg_worm_audit_anchor_and_retention_prune(tmp_path: Path) -> None:
    async with isolated_postgres_db() as pg_db:
        # 1. Verify 0005 downgrade -> upgrade round-trip
        await pg_db.engine.dispose()
        await _run_alembic(pg_db.url, "downgrade", "0004_product_features")

        check_engine = create_async_db_engine(pg_db.url)
        try:
            async with check_engine.connect() as conn:
                assert (
                    await conn.scalar(sa.text("SELECT to_regclass('public.audit_anchors')")) is None
                )
        finally:
            await check_engine.dispose()

        await _run_alembic(pg_db.url, "upgrade", "head")

        engine = create_async_db_engine(pg_db.url)
        sf = create_session_factory(engine)
        try:
            async with engine.connect() as conn:
                assert (
                    await conn.scalar(sa.text("SELECT to_regclass('public.audit_anchors')"))
                    == "audit_anchors"
                )

            now = datetime(2026, 12, 23, 18, 0, 0, tzinfo=UTC)
            old_ts = now - timedelta(days=400)

            # Seed 2 old events (seq 1..2)
            async with sf() as s:
                repo = AuditRepo(s)
                for idx in range(2):
                    await repo.append_event(
                        tenant_id="t-worm",
                        event_type="tool_call",
                        actor_sub="agent-worm",
                        correlation_id=f"cid-worm-old-{idx}",
                        decision="allowed",
                        payload={"idx": idx},
                        now=old_ts + timedelta(seconds=idx),
                    )
                await s.commit()

            # Anchor seq 1..2 to LocalWormFileAnchorSink
            sink = LocalWormFileAnchorSink(tmp_path / "pg_worm")
            svc = AuditAnchorService(sf, sink, utc_clock=lambda: now)
            anc = await svc.anchor_tenant("t-worm")
            assert anc is not None
            assert anc.first_seq == 1
            assert anc.last_seq == 2

            # Append 2 unanchored events (seq 3..4; seq 3 old-dated to test unanchored guard)
            async with sf() as s:
                repo = AuditRepo(s)
                await repo.append_event(
                    tenant_id="t-worm",
                    event_type="tool_call",
                    actor_sub="agent-worm",
                    correlation_id="cid-worm-unanchored-old",
                    decision="allowed",
                    payload={"idx": 2},
                    now=old_ts + timedelta(seconds=10),
                )
                await repo.append_event(
                    tenant_id="t-worm",
                    event_type="tool_call",
                    actor_sub="agent-worm",
                    correlation_id="cid-worm-recent",
                    decision="allowed",
                    payload={"idx": 3},
                    now=now,
                )
                await s.commit()

            async with sf() as s:
                # UPDATE always rejected
                with pytest.raises(DBAPIError, match="append-only"):
                    await s.execute(
                        sa.update(AuditEvent)
                        .where(AuditEvent.tenant_id == "t-worm", AuditEvent.seq == 1)
                        .values(decision="tampered")
                    )
                await s.rollback()

                # DELETE without SET LOCAL rejected
                with pytest.raises(DBAPIError, match="append-only"):
                    await s.execute(
                        sa.delete(AuditEvent).where(
                            AuditEvent.tenant_id == "t-worm", AuditEvent.seq == 1
                        )
                    )
                await s.rollback()

                # DELETE of unanchored seq=3 even WITH SET LOCAL rejected
                await s.execute(sa.text("SET LOCAL mcp_guardrail.allow_retention_prune = 'on'"))
                with pytest.raises(DBAPIError, match="append-only"):
                    await s.execute(
                        sa.delete(AuditEvent).where(
                            AuditEvent.tenant_id == "t-worm", AuditEvent.seq == 3
                        )
                    )
                await s.rollback()

                # Anchored prune_anchored_before deletes ONLY seq <= 2 and created_at < cutoff
                pruned = await AuditRepo(s).prune_anchored_before(
                    "t-worm",
                    cutoff=now - timedelta(days=365),
                    max_anchored_seq=2,
                )
                await s.commit()
                assert pruned == 2

                remaining_seqs = (
                    (
                        await s.execute(
                            sa.select(AuditEvent.seq)
                            .where(AuditEvent.tenant_id == "t-worm")
                            .order_by(AuditEvent.seq.asc())
                        )
                    )
                    .scalars()
                    .all()
                )
                assert list(remaining_seqs) == [3, 4]

                # Post-prune chain verification passes seamlessly
                chain_ok, checked, broken_seq = await AuditRepo(s).verify_chain("t-worm")
                assert chain_ok is True
                assert checked == 2
                assert broken_seq is None

            verify_res = await svc.verify_anchors("t-worm")
            assert verify_res["valid"] is True
            assert verify_res["anchors_checked"] == 1
            assert verify_res["events_checked"] == 2
        finally:
            await engine.dispose()


async def test_pg_two_workers_never_send_the_same_notification() -> None:
    async with isolated_postgres_db() as pg_db:
        now = datetime.now(UTC)
        async with pg_db.session_factory() as session:
            incident = await IncidentRepo(session).create(
                "default", "payments-api", "sev2", "Slow", "", "intake"
            )
            await AgentJobRepo(session).enqueue_triage_job(
                tenant_id="default",
                incident_id=incident.id,
                thread_id="thread-1",
                payload_json={},
                dedupe_key=f"alert:servicenow:{'a' * 32}",
                now=now,
            )
            job = await AgentJobRepo(session).get_by_dedupe_key(
                "default", f"alert:servicenow:{'a' * 32}"
            )
            assert job is not None
            job.status = "dead_letter"
            await session.flush()
            connectors = frozenset({"email", "servicenow"})
            await queue_abandoned_jobs(session, connectors, "default", now=now)
            await queue_abandoned_jobs(session, connectors, "default", now=now)
            await session.commit()

        async with pg_db.session_factory() as one, pg_db.session_factory() as two:
            first = await claim_notifications(one, "default", "w1", limit=1, now=now)
            second = await claim_notifications(two, "default", "w2", limit=10, now=now)
            assert len(first) == len(second) == 1
            assert first[0].id != second[0].id
            await one.commit()
            await two.commit()

        # A worker that stopped without reporting is replaced after five minutes.
        async with pg_db.session_factory() as session:
            assert await claim_notifications(session, "default", "w3", limit=10, now=now) == []
            later = now + timedelta(minutes=6)
            taken = await claim_notifications(session, "default", "w3", limit=10, now=later)
            assert len(taken) == 2
            await session.commit()
