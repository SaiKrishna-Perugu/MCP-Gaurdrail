"""Unit tests for all Phase 0 async SQLAlchemy repositories on SQLite."""

import asyncio
import math
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any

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
from apps.shared.embeddings import (
    DEFAULT_EMBEDDING_DIM,
    GeminiSemanticEmbedder,
    HashEmbedder,
    cosine_similarity,
    embed_text,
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


async def test_idempotency_lease_recovery_conflict_race_and_reaper(
    db_session: tuple[AsyncSession, AsyncEngine],
) -> None:
    session, engine = db_session
    repo = IdempotencyRepo(session)
    t0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
    h1 = "c" * 64
    h2 = "d" * 64

    status, entry = await repo.claim_or_get(
        "t1", "k-lease", "github__create_issue", h1, lease_seconds=60, now=t0
    )
    assert status == "claimed"
    assert entry.lease_expires_at == t0 + timedelta(seconds=60)
    await session.commit()

    # Active lease blocks concurrent call
    status_active, _ = await repo.claim_or_get(
        "t1",
        "k-lease",
        "github__create_issue",
        h1,
        lease_seconds=60,
        now=t0 + timedelta(seconds=30),
    )
    assert status_active == "in_progress"

    # Stale lease transitions to unknown (no blind reclaim)
    t_stale = t0 + timedelta(seconds=61)
    status_conflict, _ = await repo.claim_or_get(
        "t1", "k-lease", "github__create_issue", h2, lease_seconds=60, now=t_stale
    )
    assert status_conflict == "conflict"

    status_unknown, unknown_entry = await repo.claim_or_get(
        "t1", "k-lease", "github__create_issue", h1, lease_seconds=60, now=t_stale
    )
    assert status_unknown == "unknown"
    assert unknown_entry.status == "unknown"
    assert unknown_entry.lease_expires_at is None
    await session.commit()

    # Within grace period, claim_unknown_retry stays unknown
    still_unknown, _ = await repo.claim_unknown_retry(
        "t1",
        "k-lease",
        "github__create_issue",
        h1,
        lease_seconds=60,
        now=t_stale + timedelta(seconds=5),
        grace_seconds=10,
    )
    assert still_unknown == "unknown"

    # Concurrent claim_unknown_retry race across two sessions after grace period: exactly one wins
    t_retry = t_stale + timedelta(seconds=11)
    factory = create_session_factory(engine)
    async with factory() as s1, factory() as s2:
        r1, r2 = await asyncio.gather(
            IdempotencyRepo(s1).claim_unknown_retry(
                "t1",
                "k-lease",
                "github__create_issue",
                h1,
                lease_seconds=60,
                now=t_retry,
                grace_seconds=10,
            ),
            IdempotencyRepo(s2).claim_unknown_retry(
                "t1",
                "k-lease",
                "github__create_issue",
                h1,
                lease_seconds=60,
                now=t_retry,
                grace_seconds=10,
            ),
        )
        await s1.commit()
        await s2.commit()
    statuses = sorted([r1[0], r2[0]])
    assert statuses == ["claimed", "in_progress"]

    # complete() and fail() clear lease_expires_at
    completed = await repo.complete("t1", "k-lease", {"ok": True}, now=t_retry)
    assert completed.lease_expires_at is None

    await repo.claim_or_get("t1", "k-fail", "github__create_issue", h1, lease_seconds=60, now=t0)
    failed = await repo.fail("t1", "k-fail", {"code": "DOWNSTREAM_ERROR"}, now=t0)
    assert failed.lease_expires_at is None

    # Reaper only transitions expired in_progress rows to unknown for the requested tenant
    await repo.claim_or_get(
        "t1", "k-reap-stale", "github__create_issue", h1, lease_seconds=30, now=t0
    )
    await repo.claim_or_get(
        "t1", "k-reap-fresh", "github__create_issue", h1, lease_seconds=120, now=t0
    )
    await repo.claim_or_get("t2", "k-other-t", "github__create_issue", h1, lease_seconds=30, now=t0)
    await session.commit()

    reaped = await repo.reap_stale_in_progress(now=t0 + timedelta(seconds=45), tenant_id="t1")
    assert reaped == 1
    await session.commit()

    reaped_entry = await repo._get_entry("t1", "k-reap-stale")
    assert reaped_entry is not None
    assert reaped_entry.status == "unknown"
    assert reaped_entry.lease_expires_at is None
    assert reaped_entry.error_payload is not None
    assert reaped_entry.error_payload["code"] == "LEASE_EXPIRED"

    fresh_entry = await repo._get_entry("t1", "k-reap-fresh")
    assert fresh_entry is not None
    assert fresh_entry.status == "in_progress"

    other_entry = await repo._get_entry("t2", "k-other-t")
    assert other_entry is not None
    assert other_entry.status == "in_progress"


async def test_semantic_hash_and_mocked_gemini_embeddings() -> None:
    db_vec = embed_text("database connection exhausted")
    pool_vec = embed_text("DB pool ran out")
    jwt_vec = embed_text("JWT clock skew 401")
    assert len(db_vec) == DEFAULT_EMBEDDING_DIM
    assert cosine_similarity(db_vec, pool_vec) > 0.45
    assert cosine_similarity(db_vec, jwt_vec) < 0.2

    hash_vec = HashEmbedder().embed_sync("database connection exhausted")
    assert len(hash_vec) == DEFAULT_EMBEDDING_DIM
    assert math.isclose(math.sqrt(sum(v * v for v in hash_vec)), 1.0, abs_tol=1e-6)

    with pytest.raises(ValueError, match="async-only"):
        embed_text("hello", backend="gemini")

    captured_calls: list[dict[str, Any]] = []

    class _FakeEmbeddingItem:
        def __init__(self, values: list[float]) -> None:
            self.values = values

    class _FakeEmbedResp:
        def __init__(self, values: list[float]) -> None:
            self.embeddings = [_FakeEmbeddingItem(values)]

    class _FakeModels:
        async def embed_content(self, *, model: str, contents: str, config: Any) -> Any:
            captured_calls.append({"model": model, "contents": contents, "config": config})
            if contents == "bad-dim":
                return _FakeEmbedResp([1.0, 2.0])
            return _FakeEmbedResp([3.0] * DEFAULT_EMBEDDING_DIM)

    class _FakeAio:
        models = _FakeModels()

    class _FakeGenAIClient:
        aio = _FakeAio()

    gemini_embedder = GeminiSemanticEmbedder(
        model="gemini-embedding-001", client=_FakeGenAIClient()
    )
    vec = await gemini_embedder.embed("DB pool ran out", dim=DEFAULT_EMBEDDING_DIM)
    assert len(vec) == DEFAULT_EMBEDDING_DIM
    assert math.isclose(math.sqrt(sum(v * v for v in vec)), 1.0, abs_tol=1e-6)
    assert captured_calls[0]["config"].output_dimensionality == DEFAULT_EMBEDDING_DIM

    with pytest.raises(ValueError, match="Expected 384-d"):
        await gemini_embedder.embed("bad-dim", dim=DEFAULT_EMBEDDING_DIM)
