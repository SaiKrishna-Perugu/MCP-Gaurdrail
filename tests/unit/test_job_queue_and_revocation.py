"""Unit tests for Phase A repositories (TokenRevocationRepo, AgentJobRepo) and migration 0004."""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from apps.shared.config import GatewaySettings
from apps.shared.contracts import AgentJobStatus, AgentJobType, ErrorCode, GuardrailError
from apps.shared.db.engine import (
    create_async_db_engine,
    create_session_factory,
    init_db_schema,
)
from apps.shared.db.repositories import (
    AgentJobRepo,
    ApprovalRepo,
    IncidentRepo,
    TokenRevocationRepo,
)


@pytest.fixture
async def db_session() -> AsyncGenerator[tuple[AsyncSession, AsyncEngine], None]:
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    factory: async_sessionmaker[AsyncSession] = create_session_factory(engine)
    async with factory() as session:
        yield session, engine
    await engine.dispose()


def test_gateway_settings_defaults_without_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    cfg = GatewaySettings()
    assert cfg.ENVIRONMENT == "production"
    assert cfg.ANTHROPIC_MODEL == "claude-sonnet-5-6"
    assert cfg.JOB_DEFAULT_LEASE_SECONDS == 120
    assert cfg.JOB_DEFAULT_MAX_ATTEMPTS == 3
    assert cfg.JOB_RETRY_BASE_BACKOFF_SECONDS == 5
    assert cfg.ALLOW_MOCK_BACKENDS is False


async def test_token_revocation_repo_lifecycle(
    db_session: tuple[AsyncSession, AsyncEngine],
) -> None:
    session, _engine = db_session
    repo = TokenRevocationRepo(session)
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)

    rec1 = await repo.revoke(
        "jti-abc",
        "tenant-1",
        "admin-1",
        now + timedelta(minutes=30),
        reason="compromised",
        now=now,
    )
    assert await repo.is_revoked("jti-abc") is True
    assert await repo.is_revoked("jti-other") is False

    # Idempotent within same tenant
    rec2 = await repo.revoke(
        "jti-abc",
        "tenant-1",
        "admin-2",
        now + timedelta(minutes=60),
        now=now,
    )
    assert rec2.jti == rec1.jti

    # Cross-tenant revoke of same jti fails closed
    with pytest.raises(GuardrailError) as exc_cross:
        await repo.revoke(
            "jti-abc",
            "tenant-2",
            "admin-other",
            now + timedelta(minutes=30),
            now=now,
        )
    assert exc_cross.value.code == ErrorCode.FORBIDDEN
    assert exc_cross.value.status_code == 403

    # Expired token alongside active token
    await repo.revoke(
        "jti-old",
        "tenant-1",
        "admin-1",
        now - timedelta(minutes=1),
        now=now - timedelta(minutes=10),
    )
    listed = await repo.list_revoked("tenant-1")
    assert len(listed) == 2

    purged = await repo.purge_expired(now=now)
    assert purged == 1
    assert await repo.is_revoked("jti-old") is False
    assert await repo.is_revoked("jti-abc") is True


async def test_agent_job_repo_claim_lease_retry_dead_letter_and_resume(
    db_session: tuple[AsyncSession, AsyncEngine],
) -> None:
    session, _engine = db_session
    inc_repo = IncidentRepo(session)
    apr_repo = ApprovalRepo(session)
    job_repo = AgentJobRepo(session)
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)

    inc = await inc_repo.create(
        tenant_id="t1",
        service="payments-api",
        severity="sev1",
        title="Pool saturation",
        description="500 errors",
        created_by="intake-1",
    )

    job, created = await job_repo.enqueue_triage_job(
        "t1",
        inc.id,
        f"triage-{inc.id}-1111",
        {"incident_id": inc.id, "service": "payments-api"},
        dedupe_key="alert:alt-1",
        max_attempts=2,
        now=now,
    )
    assert created is True
    assert job.status == AgentJobStatus.PENDING.value

    # Dedupe collision returns existing job
    dup_job, dup_created = await job_repo.enqueue_triage_job(
        "t1",
        inc.id,
        f"triage-{inc.id}-2222",
        {"incident_id": inc.id},
        dedupe_key="alert:alt-1",
        now=now,
    )
    assert dup_created is False
    assert dup_job.id == job.id

    # Claim
    claimed = await job_repo.claim_next_job("t1", "sub:w1", lease_seconds=60, now=now)
    assert claimed is not None
    assert claimed.id == job.id
    assert claimed.status == AgentJobStatus.RUNNING.value
    assert claimed.attempts == 1
    assert claimed.claimed_by == "sub:w1"

    # Second claim sees empty queue
    assert await job_repo.claim_next_job("t1", "sub:w2", lease_seconds=60, now=now) is None

    # Wrong worker cannot heartbeat
    with pytest.raises(GuardrailError) as exc_hb:
        await job_repo.heartbeat(job.id, "t1", "sub:w2", lease_seconds=60, now=now)
    assert exc_hb.value.status_code == 409

    # Valid heartbeat extends lease
    hb = await job_repo.heartbeat(
        job.id, "t1", "sub:w1", lease_seconds=120, now=now + timedelta(seconds=30)
    )
    assert hb.lease_expires_at == now + timedelta(seconds=150)

    # Lease expires -> another worker reclaims; fail redacts secrets and schedules backoff
    reclaim_time = now + timedelta(seconds=200)
    reclaimed = await job_repo.claim_next_job("t1", "sub:w2", lease_seconds=60, now=reclaim_time)
    assert reclaimed is not None
    assert reclaimed.attempts == 2
    assert reclaimed.claimed_by == "sub:w2"

    # Exhausted attempts -> fail dead-letters and redacts secret
    failed = await job_repo.fail(
        job.id,
        "t1",
        "sub:w2",
        error_message="Connection failed with token sk-ant-secretvalue1234567890123456",
        base_backoff_seconds=5,
        now=reclaim_time + timedelta(seconds=5),
    )
    assert failed.status == AgentJobStatus.DEAD_LETTER.value
    assert failed.error_message is not None
    assert "sk-ant-" not in failed.error_message
    assert "[REDACTED:ANTHROPIC_KEY]" in failed.error_message

    # Test backoff retry when attempts < max_attempts
    job2, _ = await job_repo.enqueue_triage_job(
        "t1",
        inc.id,
        f"triage-{inc.id}-3333",
        {"incident_id": inc.id},
        max_attempts=3,
        now=reclaim_time,
    )
    c2 = await job_repo.claim_next_job("t1", "sub:w1", lease_seconds=60, now=reclaim_time)
    assert c2 is not None
    f2 = await job_repo.fail(
        job2.id,
        "t1",
        "sub:w1",
        error_message="transient error",
        base_backoff_seconds=5,
        now=reclaim_time + timedelta(seconds=1),
    )
    assert f2.status == AgentJobStatus.PENDING.value
    assert f2.available_at == reclaim_time + timedelta(seconds=6)
    # Not claimable before backoff expires
    assert (
        await job_repo.claim_next_job(
            "t1", "sub:w1", lease_seconds=60, now=reclaim_time + timedelta(seconds=4)
        )
        is None
    )
    # Claimable once backoff expires
    c2_retry = await job_repo.claim_next_job(
        "t1", "sub:w1", lease_seconds=60, now=reclaim_time + timedelta(seconds=6)
    )
    assert c2_retry is not None
    assert c2_retry.attempts == 2

    # Transition to awaiting_approval, find, enqueue resume, and supersede
    apr = await apr_repo.create_approval(
        tenant_id="t1",
        requested_by="sub",
        tool_name="github__post_pr_comment",
        tool_schema_hash="h1",
        args_hash="a1",
        args_redacted={"pr_number": 42},
        risk_level="medium",
        incident_id=inc.id,
        now=reclaim_time,
    )
    awaiting = await job_repo.mark_awaiting_approval(
        job2.id,
        "t1",
        "sub:w1",
        thread_id=job2.thread_id,
        pending_approval_id=apr.id,
        now=reclaim_time + timedelta(seconds=7),
    )
    assert awaiting.status == AgentJobStatus.AWAITING_APPROVAL.value
    assert awaiting.approval_id == apr.id

    found = await job_repo.find_awaiting_job_for_approval("t1", apr.id, incident_id=inc.id)
    assert found is not None
    assert found.id == job2.id

    res_job, res_created = await job_repo.enqueue_resume_job(
        "t1",
        inc.id,
        job2.thread_id,
        apr.id,
        "approved",
        now=reclaim_time + timedelta(seconds=10),
    )
    assert res_created is True
    assert res_job.job_type == AgentJobType.RESUME.value
    assert res_job.dedupe_key == f"resume:{apr.id}"

    # Duplicate resume enqueue dedupes
    res_dup, res_dup_created = await job_repo.enqueue_resume_job(
        "t1", inc.id, job2.thread_id, apr.id, "approved", now=reclaim_time + timedelta(seconds=11)
    )
    assert res_dup_created is False
    assert res_dup.id == res_job.id

    await job_repo.mark_superseded_by_resume(
        job2.id, "t1", res_job.id, "approved", now=reclaim_time + timedelta(seconds=10)
    )
    superseded = await job_repo.get(job2.id, "t1", populate_existing=True)
    assert superseded is not None
    assert superseded.status == AgentJobStatus.COMPLETED.value
    assert superseded.approval_decision == "approved"


def test_alembic_0004_upgrade_and_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "alembic_0004.db"
    sync_url = f"sqlite:///{db_file.as_posix()}"
    async_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", async_url)
    from apps.shared.config import get_settings

    get_settings.cache_clear()
    try:
        cfg = Config("alembic.ini")
        command.upgrade(cfg, "0004_product_features")

        engine = sa.create_engine(sync_url)
        insp = sa.inspect(engine)
        tables = set(insp.get_table_names())
        assert "agent_jobs" in tables
        assert "revoked_tokens" in tables
        engine.dispose()

        command.downgrade(cfg, "0003_security_blockers")
        engine = sa.create_engine(sync_url)
        insp = sa.inspect(engine)
        tables_after = set(insp.get_table_names())
        assert "agent_jobs" not in tables_after
        assert "revoked_tokens" not in tables_after
        engine.dispose()
    finally:
        get_settings.cache_clear()
