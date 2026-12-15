"""Unit tests for all Phase 0 async SQLAlchemy repositories on SQLite."""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from apps.shared.canonical import compute_args_fingerprint, compute_schema_hash
from apps.shared.contracts import ApprovalStatus, ErrorCode, GuardrailError
from apps.shared.db.engine import (
    create_async_db_engine,
    create_session_factory,
    init_db_schema,
)
from apps.shared.db.models import AuditEvent
from apps.shared.db.repositories import (
    ApprovalError,
    ApprovalRepo,
    AuditRepo,
    BudgetRepo,
    IdempotencyRepo,
    IncidentRepo,
    RunbookRepo,
)


@pytest.fixture
async def db_session() -> AsyncGenerator[tuple[AsyncSession, AsyncEngine], None]:
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    factory: async_sessionmaker[AsyncSession] = create_session_factory(engine)
    async with factory() as session:
        yield session, engine
    await engine.dispose()


async def test_incident_repo_lifecycle(db_session: tuple[AsyncSession, AsyncEngine]) -> None:
    session, _engine = db_session
    repo = IncidentRepo(session)

    inc = await repo.create(
        tenant_id="t1",
        service="payments-api",
        severity="sev1",
        title="Elevated 500s on checkout",
        description="Connection pool exhaustion after PR #42",
        created_by="agent-triage",
    )
    assert inc.status == "open"

    fetched = await repo.get(inc.id, "t1")
    assert fetched is not None
    assert fetched.title == "Elevated 500s on checkout"
    assert await repo.get(inc.id, "t2") is None

    updated = await repo.update_status(
        inc.id,
        "t1",
        status="triaged",
        triage_report={"summary": "Pool exhaustion"},
    )
    assert updated.status == "triaged"
    assert updated.triage_report == {"summary": "Pool exhaustion"}
    assert len(await repo.list_by_tenant("t1")) == 1


async def test_approval_lifecycle_atomic_consume_and_tamper_guards(
    db_session: tuple[AsyncSession, AsyncEngine],
) -> None:
    session, _engine = db_session
    repo = ApprovalRepo(session)
    schema_hash = compute_schema_hash({"type": "object"})
    args = {"repo": "acme/payments-api", "pr_number": 42, "body": "Root cause identified"}
    args_hash = compute_args_fingerprint("t1", "github__post_pr_comment", schema_hash, args)

    now = datetime(2026, 12, 14, 18, 0, 0, tzinfo=UTC)
    approval = await repo.create_approval(
        tenant_id="t1",
        requested_by="agent-1",
        tool_name="github__post_pr_comment",
        tool_schema_hash=schema_hash,
        args_hash=args_hash,
        args_redacted=args,
        risk_level="medium",
        ttl_seconds=900,
        now=now,
    )
    assert approval.status == ApprovalStatus.PENDING

    # Pending approval cannot be consumed
    with pytest.raises(ApprovalError) as exc_pending:
        await repo.consume_approved_atomic(
            approval.id, "t1", "agent-1", "github__post_pr_comment", args_hash, now=now
        )
    assert exc_pending.value.code == ErrorCode.APPROVAL_NOT_APPROVED

    # Self-approval is strictly forbidden
    with pytest.raises(ApprovalError) as exc_self:
        await repo.approve(approval.id, "t1", approver_sub="agent-1", now=now)
    assert exc_self.value.code == ErrorCode.SELF_APPROVAL_FORBIDDEN

    # Legitimate second-party approval succeeds
    approved = await repo.approve(
        approval.id, "t1", approver_sub="human-oncall", reason="Verified", now=now
    )
    assert approved.status == ApprovalStatus.APPROVED
    assert approved.approved_by == "human-oncall"

    # Tampered args_hash is rejected
    bad_hash = compute_args_fingerprint(
        "t1", "github__post_pr_comment", schema_hash, {**args, "pr_number": 99}
    )
    with pytest.raises(ApprovalError) as exc_tampered:
        await repo.consume_approved_atomic(
            approval.id, "t1", "agent-1", "github__post_pr_comment", bad_hash, now=now
        )
    assert exc_tampered.value.code == ErrorCode.APPROVAL_TAMPERED

    # First valid consume succeeds atomically
    consumed = await repo.consume_approved_atomic(
        approval.id, "t1", "agent-1", "github__post_pr_comment", args_hash, now=now
    )
    assert consumed.status == ApprovalStatus.CONSUMED
    assert consumed.consumed_at is not None

    # Replay (second consume) is rejected
    with pytest.raises(ApprovalError) as exc_replay:
        await repo.consume_approved_atomic(
            approval.id, "t1", "agent-1", "github__post_pr_comment", args_hash, now=now
        )
    assert exc_replay.value.code == ErrorCode.APPROVAL_ALREADY_CONSUMED

    # Expired approval is rejected
    expired_apr = await repo.create_approval(
        tenant_id="t1",
        requested_by="agent-1",
        tool_name="github__post_pr_comment",
        tool_schema_hash=schema_hash,
        args_hash=args_hash,
        args_redacted=args,
        risk_level="medium",
        ttl_seconds=60,
        now=now,
    )
    await repo.approve(expired_apr.id, "t1", approver_sub="human-oncall", now=now)
    with pytest.raises(ApprovalError) as exc_expired:
        await repo.consume_approved_atomic(
            expired_apr.id,
            "t1",
            "agent-1",
            "github__post_pr_comment",
            args_hash,
            now=now + timedelta(seconds=120),
        )
    assert exc_expired.value.code == ErrorCode.APPROVAL_EXPIRED


async def test_idempotency_claim_replay_and_conflict(
    db_session: tuple[AsyncSession, AsyncEngine],
) -> None:
    session, _engine = db_session
    repo = IdempotencyRepo(session)
    h1 = "a" * 64
    h2 = "b" * 64

    state, entry = await repo.claim_or_get("t1", "key-1", "github__create_issue", h1)
    assert state == "claimed"
    assert entry.status == "in_progress"

    # Concurrent in-progress call sees in_progress
    state_in_prog, _ = await repo.claim_or_get("t1", "key-1", "github__create_issue", h1)
    assert state_in_prog == "in_progress"

    # Complete and replay
    await repo.complete("t1", "key-1", {"issue_number": 101})
    state_replay, replay_entry = await repo.claim_or_get("t1", "key-1", "github__create_issue", h1)
    assert state_replay == "replay"
    assert replay_entry.response_payload == {"issue_number": 101}

    # Same key with different args_hash triggers conflict
    state_conflict, _ = await repo.claim_or_get("t1", "key-1", "github__create_issue", h2)
    assert state_conflict == "conflict"


async def test_audit_chain_verification_and_tamper_detection(
    db_session: tuple[AsyncSession, AsyncEngine],
) -> None:
    session, _engine = db_session
    repo = AuditRepo(session)

    await repo.append_event(
        tenant_id="t1",
        event_type="tool_call",
        actor_sub="agent-1",
        correlation_id="corr-1",
        tool_name="logs__query_logs",
        args_hash="1" * 64,
        decision="allow",
        policy_rule_id="triage-allow-logs-query",
        payload={"api_key": "sk-ant-1234567890abcdefghij1234567890", "limit": 50},
    )
    await repo.append_event(
        tenant_id="t1",
        event_type="approval_requested",
        actor_sub="agent-1",
        correlation_id="corr-2",
        tool_name="github__post_pr_comment",
        args_hash="2" * 64,
        decision="hitl_required",
        policy_rule_id="triage-allow-github-write-hitl",
        payload={"repo": "acme/payments-api"},
    )
    await session.commit()

    events = await repo.list_events("t1")
    assert len(events) == 2
    assert events[1].payload_redacted["api_key"] == "[REDACTED:SENSITIVE_KEY]"

    ok, checked, fail_seq = await repo.verify_chain("t1")
    assert ok is True
    assert checked == 2
    assert fail_seq is None

    # Simulate direct SQL tampering of event seq=1
    await session.execute(
        sa.update(AuditEvent)
        .where(AuditEvent.tenant_id == "t1", AuditEvent.seq == 1)
        .values(decision="deny")
    )
    await session.commit()

    ok_after, _checked_after, fail_seq_after = await repo.verify_chain("t1")
    assert ok_after is False
    assert fail_seq_after == 1


async def test_budget_repo_enforces_caps(db_session: tuple[AsyncSession, AsyncEngine]) -> None:
    session, _engine = db_session
    inc_repo = IncidentRepo(session)
    budget_repo = BudgetRepo(session)

    inc = await inc_repo.create(
        tenant_id="t1",
        service="auth-svc",
        severity="sev2",
        title="Token latency spike",
        description="Redis cache miss storm",
        created_by="user-1",
    )

    u1 = await budget_repo.check_and_increment_tool_call(
        "t1", inc.id, max_tool_calls=2, max_cost_microusd=1000
    )
    assert u1.tool_calls_count == 1
    u2 = await budget_repo.check_and_increment_tool_call(
        "t1", inc.id, max_tool_calls=2, max_cost_microusd=1000
    )
    assert u2.tool_calls_count == 2

    with pytest.raises(GuardrailError) as exc_calls:
        await budget_repo.check_and_increment_tool_call(
            "t1", inc.id, max_tool_calls=2, max_cost_microusd=1000
        )
    assert exc_calls.value.code == ErrorCode.BUDGET_EXCEEDED

    u_llm = await budget_repo.record_llm_usage(
        "t1", inc.id, input_tokens=500, output_tokens=200, cost_microusd=600, max_cost_microusd=1000
    )
    assert u_llm.cost_microusd == 600

    with pytest.raises(GuardrailError) as exc_cost:
        await budget_repo.record_llm_usage(
            "t1",
            inc.id,
            input_tokens=500,
            output_tokens=200,
            cost_microusd=500,
            max_cost_microusd=1000,
        )
    assert exc_cost.value.code == ErrorCode.BUDGET_EXCEEDED


async def test_runbook_repo_hybrid_search_ranking(
    db_session: tuple[AsyncSession, AsyncEngine],
) -> None:
    session, _engine = db_session
    repo = RunbookRepo(session)

    await repo.upsert_chunks(
        tenant_id="t1",
        chunks=[
            {
                "doc_id": "rb-payments-db",
                "chunk_index": 0,
                "service": "payments-api",
                "title": "PostgreSQL Connection Pool Exhaustion Mitigation",
                "content": (
                    "When payments-api reports SQLAlchemy pool timeout and 500 errors, "
                    "check pg_stat_activity for idle-in-transaction locks and roll back "
                    "recent connection pool size changes."
                ),
            },
            {
                "doc_id": "rb-auth-jwt",
                "chunk_index": 0,
                "service": "auth-svc",
                "title": "JWT Key Rotation Runbook",
                "content": (
                    "Rotate JWKS public keys gracefully with a 24-hour overlap window "
                    "to avoid 401 unauthorized spikes."
                ),
            },
            {
                "doc_id": "rb-payments-webhook",
                "chunk_index": 0,
                "service": "payments-api",
                "title": "Stripe Webhook Retry Backpressure",
                "content": "Enable dead-letter queueing if webhook latency exceeds 5 seconds.",
            },
        ],
    )
    await session.commit()

    doc_chunks = await repo.get_by_doc_id("t1", "rb-payments-db")
    assert len(doc_chunks) == 1

    hits = await repo.hybrid_search(
        tenant_id="t1",
        query="SQLAlchemy connection pool exhaustion 500 timeout",
        service="payments-api",
        top_k=2,
    )
    assert len(hits) == 2
    assert hits[0].chunk.doc_id == "rb-payments-db"
    assert hits[0].score > hits[1].score
    assert all(h.chunk.service == "payments-api" for h in hits)

    # Tenant isolation check
    assert await repo.hybrid_search(tenant_id="t2", query="SQLAlchemy pool", top_k=5) == []
