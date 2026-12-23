"""Unit tests for BackgroundReaper, repository sweeps, metrics, and CLI."""

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa

from apps.gateway.metrics import GatewayMetrics
from apps.gateway.reaper import BackgroundReaper
from apps.gateway.reaper import main as reaper_main
from apps.shared.contracts import AgentJobStatus, AgentJobType, ApprovalStatus
from apps.shared.db.engine import (
    create_async_db_engine,
    create_session_factory,
    init_db_schema,
)
from apps.shared.db.models import AgentJob, Approval, IdempotencyLedger, RevokedToken
from apps.shared.db.repositories import (
    AgentJobRepo,
    ApprovalRepo,
    IdempotencyRepo,
    IncidentRepo,
    TokenRevocationRepo,
)


async def test_reaper_run_once_all_four_sweeps_metrics_and_tenant_scope() -> None:
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    session_factory = create_session_factory(engine)
    now = datetime(2026, 12, 23, 18, 0, 0, tzinfo=UTC)

    try:
        async with session_factory() as s:
            inc_t1 = await IncidentRepo(s).create("t1", "payments", "sev1", "T1", "desc", "intake")
            inc_t2 = await IncidentRepo(s).create("t2", "payments", "sev1", "T2", "desc", "intake")

            # 1. Idempotency: 1 expired in_progress (t1), 1 active in_progress (t1),
            #    1 completed (t1), 1 expired in_progress (t2)
            s.add_all(
                [
                    IdempotencyLedger(
                        id="idem_exp_t1",
                        tenant_id="t1",
                        idempotency_key="k-exp-1",
                        tool_name="github__create_issue",
                        args_hash="a" * 64,
                        status="in_progress",
                        lease_expires_at=now - timedelta(seconds=10),
                        expires_at=now + timedelta(hours=1),
                        created_at=now - timedelta(minutes=2),
                        updated_at=now - timedelta(minutes=2),
                    ),
                    IdempotencyLedger(
                        id="idem_act_t1",
                        tenant_id="t1",
                        idempotency_key="k-act-1",
                        tool_name="github__create_issue",
                        args_hash="b" * 64,
                        status="in_progress",
                        lease_expires_at=now + timedelta(seconds=60),
                        expires_at=now + timedelta(hours=1),
                        created_at=now,
                        updated_at=now,
                    ),
                    IdempotencyLedger(
                        id="idem_done_t1",
                        tenant_id="t1",
                        idempotency_key="k-done-1",
                        tool_name="github__create_issue",
                        args_hash="c" * 64,
                        status="completed",
                        response_payload={"ok": True},
                        lease_expires_at=None,
                        expires_at=now + timedelta(hours=1),
                        created_at=now - timedelta(minutes=5),
                        updated_at=now - timedelta(minutes=5),
                    ),
                    IdempotencyLedger(
                        id="idem_exp_t2",
                        tenant_id="t2",
                        idempotency_key="k-exp-2",
                        tool_name="github__create_issue",
                        args_hash="d" * 64,
                        status="in_progress",
                        lease_expires_at=now - timedelta(seconds=5),
                        expires_at=now + timedelta(hours=1),
                        created_at=now - timedelta(minutes=2),
                        updated_at=now - timedelta(minutes=2),
                    ),
                ]
            )

            # 2. Approvals: expired pending + expired approved -> expired;
            #    consumed + rejected + active pending untouched
            s.add_all(
                [
                    Approval(
                        id="apr_exp_pend",
                        tenant_id="t1",
                        requested_by="agent-1",
                        tool_name="github__post_pr_comment",
                        tool_schema_hash="s" * 64,
                        args_hash="1" * 64,
                        args_redacted={},
                        risk_level="medium",
                        status=ApprovalStatus.PENDING.value,
                        expires_at=now - timedelta(seconds=1),
                        created_at=now - timedelta(minutes=20),
                        updated_at=now - timedelta(minutes=20),
                    ),
                    Approval(
                        id="apr_exp_app",
                        tenant_id="t1",
                        requested_by="agent-1",
                        approved_by="human-1",
                        tool_name="github__post_pr_comment",
                        tool_schema_hash="s" * 64,
                        args_hash="2" * 64,
                        args_redacted={},
                        risk_level="medium",
                        status=ApprovalStatus.APPROVED.value,
                        expires_at=now,
                        created_at=now - timedelta(minutes=20),
                        updated_at=now - timedelta(minutes=10),
                    ),
                    Approval(
                        id="apr_consumed",
                        tenant_id="t1",
                        requested_by="agent-1",
                        approved_by="human-1",
                        tool_name="github__post_pr_comment",
                        tool_schema_hash="s" * 64,
                        args_hash="3" * 64,
                        args_redacted={},
                        risk_level="medium",
                        status=ApprovalStatus.CONSUMED.value,
                        expires_at=now - timedelta(minutes=5),
                        consumed_at=now - timedelta(minutes=10),
                        created_at=now - timedelta(minutes=20),
                        updated_at=now - timedelta(minutes=10),
                    ),
                    Approval(
                        id="apr_rejected",
                        tenant_id="t1",
                        requested_by="agent-1",
                        approved_by="human-1",
                        tool_name="github__post_pr_comment",
                        tool_schema_hash="s" * 64,
                        args_hash="4" * 64,
                        args_redacted={},
                        risk_level="medium",
                        status=ApprovalStatus.REJECTED.value,
                        expires_at=now - timedelta(minutes=5),
                        created_at=now - timedelta(minutes=20),
                        updated_at=now - timedelta(minutes=10),
                    ),
                    Approval(
                        id="apr_active",
                        tenant_id="t1",
                        requested_by="agent-1",
                        tool_name="github__post_pr_comment",
                        tool_schema_hash="s" * 64,
                        args_hash="5" * 64,
                        args_redacted={},
                        risk_level="medium",
                        status=ApprovalStatus.PENDING.value,
                        expires_at=now + timedelta(minutes=10),
                        created_at=now,
                        updated_at=now,
                    ),
                ]
            )

            # 3. AgentJobs: expired running retryable (attempts=2 < max=3 -> backoff 10s),
            #    expired running exhausted (attempts=3 >= max=3 -> dead_letter),
            #    active running untouched, t2 expired untouched when scoped to t1
            s.add_all(
                [
                    AgentJob(
                        id="job_retry_t1",
                        tenant_id="t1",
                        incident_id=inc_t1.id,
                        job_type=AgentJobType.TRIAGE.value,
                        status=AgentJobStatus.RUNNING.value,
                        thread_id="th-1",
                        payload_json={},
                        claimed_by="w1",
                        lease_expires_at=now - timedelta(seconds=5),
                        attempts=2,
                        max_attempts=3,
                        available_at=now - timedelta(minutes=1),
                        created_at=now - timedelta(minutes=2),
                        updated_at=now - timedelta(minutes=1),
                    ),
                    AgentJob(
                        id="job_dead_t1",
                        tenant_id="t1",
                        incident_id=inc_t1.id,
                        job_type=AgentJobType.TRIAGE.value,
                        status=AgentJobStatus.RUNNING.value,
                        thread_id="th-2",
                        payload_json={},
                        claimed_by="w1",
                        lease_expires_at=now - timedelta(seconds=5),
                        attempts=3,
                        max_attempts=3,
                        available_at=now - timedelta(minutes=1),
                        created_at=now - timedelta(minutes=2),
                        updated_at=now - timedelta(minutes=1),
                    ),
                    AgentJob(
                        id="job_active_t1",
                        tenant_id="t1",
                        incident_id=inc_t1.id,
                        job_type=AgentJobType.TRIAGE.value,
                        status=AgentJobStatus.RUNNING.value,
                        thread_id="th-3",
                        payload_json={},
                        claimed_by="w2",
                        lease_expires_at=now + timedelta(seconds=60),
                        attempts=1,
                        max_attempts=3,
                        available_at=now,
                        created_at=now,
                        updated_at=now,
                    ),
                    AgentJob(
                        id="job_retry_t2",
                        tenant_id="t2",
                        incident_id=inc_t2.id,
                        job_type=AgentJobType.TRIAGE.value,
                        status=AgentJobStatus.RUNNING.value,
                        thread_id="th-4",
                        payload_json={},
                        claimed_by="w3",
                        lease_expires_at=now - timedelta(seconds=5),
                        attempts=1,
                        max_attempts=3,
                        available_at=now - timedelta(minutes=1),
                        created_at=now - timedelta(minutes=2),
                        updated_at=now - timedelta(minutes=1),
                    ),
                ]
            )

            # 4. RevokedTokens: 1 expired (t1), 1 active (t1)
            s.add_all(
                [
                    RevokedToken(
                        jti="jti-exp-1",
                        tenant_id="t1",
                        revoked_by="admin",
                        expires_at=now - timedelta(seconds=1),
                        revoked_at=now - timedelta(hours=1),
                    ),
                    RevokedToken(
                        jti="jti-act-1",
                        tenant_id="t1",
                        revoked_by="admin",
                        expires_at=now + timedelta(hours=1),
                        revoked_at=now,
                    ),
                ]
            )
            await s.commit()

        metrics = GatewayMetrics()
        reaper = BackgroundReaper(
            session_factory,
            metrics=metrics,
            interval_seconds=30.0,
            job_retry_base_backoff_seconds=5,
            tenant_id="t1",
            utc_clock=lambda: now,
        )
        counts = await reaper.run_once()
        assert counts == {
            "idempotency": 1,
            "approval": 2,
            "job_retry": 1,
            "job_dead_letter": 1,
            "revoked_token": 1,
        }

        # Metrics incremented cleanly
        assert metrics.reaper_recovered_total.labels(kind="idempotency")._value.get() == 1.0
        assert metrics.reaper_recovered_total.labels(kind="approval")._value.get() == 2.0
        assert metrics.reaper_recovered_total.labels(kind="job_retry")._value.get() == 1.0
        assert metrics.reaper_recovered_total.labels(kind="job_dead_letter")._value.get() == 1.0
        assert metrics.reaper_recovered_total.labels(kind="revoked_token")._value.get() == 1.0

        # Verify DB state invariants
        async with session_factory() as s:
            idem_exp = (
                await s.execute(
                    sa.select(IdempotencyLedger).where(IdempotencyLedger.id == "idem_exp_t1")
                )
            ).scalar_one()
            assert idem_exp.status == "unknown"  # NEVER 'failed'
            assert idem_exp.lease_expires_at is None

            idem_t2 = (
                await s.execute(
                    sa.select(IdempotencyLedger).where(IdempotencyLedger.id == "idem_exp_t2")
                )
            ).scalar_one()
            assert idem_t2.status == "in_progress"

            assert (
                await ApprovalRepo(s).get_approval("apr_consumed", "t1")
            ).status == ApprovalStatus.CONSUMED  # type: ignore[union-attr]
            assert (
                await ApprovalRepo(s).get_approval("apr_rejected", "t1")
            ).status == ApprovalStatus.REJECTED  # type: ignore[union-attr]
            assert (
                await ApprovalRepo(s).get_approval("apr_active", "t1")
            ).status == ApprovalStatus.PENDING  # type: ignore[union-attr]
            assert (
                await ApprovalRepo(s).get_approval("apr_exp_pend", "t1")
            ).status == ApprovalStatus.EXPIRED  # type: ignore[union-attr]
            assert (
                await ApprovalRepo(s).get_approval("apr_exp_app", "t1")
            ).status == ApprovalStatus.EXPIRED  # type: ignore[union-attr]

            job_retried = await AgentJobRepo(s).get("job_retry_t1", "t1")
            assert job_retried is not None
            assert job_retried.status == AgentJobStatus.PENDING.value
            assert job_retried.claimed_by is None
            assert job_retried.lease_expires_at is None
            assert job_retried.available_at == now + timedelta(seconds=10)

            job_dead = await AgentJobRepo(s).get("job_dead_t1", "t1")
            assert job_dead is not None
            assert job_dead.status == AgentJobStatus.DEAD_LETTER.value
            assert job_dead.claimed_by is None

            assert (await AgentJobRepo(s).get("job_retry_t2", "t2")).status == "running"  # type: ignore[union-attr]
            assert await TokenRevocationRepo(s).is_revoked("jti-exp-1") is False
            assert await TokenRevocationRepo(s).is_revoked("jti-act-1") is True
    finally:
        await engine.dispose()


async def test_reaper_quiet_sweep_no_log_and_per_sweep_error_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    session_factory = create_session_factory(engine)
    now = datetime(2026, 12, 23, 18, 0, 0, tzinfo=UTC)

    info_calls: list[tuple[str, dict[str, Any]]] = []
    warn_calls: list[tuple[str, dict[str, Any]]] = []

    class _SpyLogger:
        def info(self, event: str, **kw: Any) -> None:
            info_calls.append((event, kw))

        def warning(self, event: str, **kw: Any) -> None:
            warn_calls.append((event, kw))

    monkeypatch.setattr("apps.gateway.reaper.logger", _SpyLogger())

    try:
        reaper = BackgroundReaper(session_factory, utc_clock=lambda: now)
        # Quiet sweep produces zero info logs
        quiet = await reaper.run_once()
        assert all(v == 0 for v in quiet.values())
        assert info_calls == []

        # Inject a failure in ApprovalRepo.expire_stale_approvals only; other sweeps still run
        async with session_factory() as s:
            s.add(
                RevokedToken(
                    jti="jti-iso-1",
                    tenant_id="t1",
                    revoked_by="admin",
                    expires_at=now - timedelta(seconds=1),
                    revoked_at=now - timedelta(minutes=5),
                )
            )
            await s.commit()

        async def _broken_expire(*_args: Any, **_kwargs: Any) -> int:
            raise RuntimeError("approval table locked")

        monkeypatch.setattr(ApprovalRepo, "expire_stale_approvals", _broken_expire)

        res = await reaper.run_once()
        assert res["approval"] == 0
        assert res["revoked_token"] == 1
        assert len(warn_calls) == 1
        assert warn_calls[0][0] == "reaper_sweep_failed"
        assert warn_calls[0][1]["sweep"] == "approval"
        assert len(info_calls) == 1
        assert info_calls[0][0] == "reaper_sweep_recovered"
    finally:
        await engine.dispose()


async def test_reaper_start_stop_clean_shutdown() -> None:
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    session_factory = create_session_factory(engine)
    try:
        reaper = BackgroundReaper(session_factory, interval_seconds=0.02)
        reaper.start()
        # Idempotent start while running
        reaper.start()
        await asyncio.sleep(0.05)
        await asyncio.wait_for(reaper.stop(), timeout=1.0)
        assert reaper._task is None
    finally:
        await engine.dispose()


def test_reaper_cli_once_against_temp_sqlite(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_file = tmp_path / f"reaper_{uuid.uuid4().hex[:8]}.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    async def _seed() -> None:
        engine = create_async_db_engine(db_url)
        await init_db_schema(engine)
        sf = create_session_factory(engine)
        past = datetime.now(UTC) - timedelta(minutes=5)
        async with sf() as s:
            s.add(
                Approval(
                    id="apr_cli_exp",
                    tenant_id="tenant-cli",
                    requested_by="agent-cli",
                    tool_name="github__post_pr_comment",
                    tool_schema_hash="x" * 64,
                    args_hash="y" * 64,
                    args_redacted={},
                    risk_level="medium",
                    status=ApprovalStatus.PENDING.value,
                    expires_at=past,
                    created_at=past - timedelta(minutes=10),
                    updated_at=past - timedelta(minutes=10),
                )
            )
            await s.commit()
        await engine.dispose()

    asyncio.run(_seed())

    monkeypatch.setenv("DATABASE_URL", db_url)
    from apps.shared.config import get_settings

    get_settings.cache_clear()
    try:
        rc = reaper_main(["--once", "--tenant-id", "tenant-cli"])
        assert rc == 0
    finally:
        get_settings.cache_clear()

    out = capsys.readouterr().out.strip()
    lines = [line for line in out.splitlines() if line.strip()]
    parsed = json.loads(lines[-1])
    assert parsed == {
        "idempotency": 0,
        "approval": 1,
        "job_retry": 0,
        "job_dead_letter": 0,
        "revoked_token": 0,
    }
    assert "sqlite" not in out.lower()
    assert "database_url" not in out.lower()


async def test_reaper_idempotency_repo_and_job_repo_direct_helpers() -> None:
    """Smoke-check repository helpers directly as well."""
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    sf = create_session_factory(engine)
    now = datetime(2026, 12, 23, 19, 0, 0, tzinfo=UTC)
    try:
        async with sf() as s:
            await IdempotencyRepo(s).claim_or_get(
                "t1", "k1", "github__create_issue", "z" * 64, lease_seconds=5, now=now
            )
            await s.commit()

        async with sf() as s:
            reaped = await IdempotencyRepo(s).reap_stale_in_progress(
                now=now + timedelta(seconds=6), tenant_id="t1"
            )
            await s.commit()
            assert reaped == 1
    finally:
        await engine.dispose()
