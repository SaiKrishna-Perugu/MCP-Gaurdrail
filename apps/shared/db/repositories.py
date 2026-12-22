"""Async repositories for incidents, approvals, idempotency, audit chain, budgets, and runbooks."""

import asyncio
import hashlib
import math
import re
import uuid
import weakref
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from apps.shared.canonical import canonical_json_bytes
from apps.shared.contracts import ApprovalStatus, ErrorCode, GuardrailError
from apps.shared.db.models import (
    Approval,
    AuditChainHead,
    AuditEvent,
    BudgetUsage,
    IdempotencyLedger,
    Incident,
    RunbookChunk,
)
from apps.shared.embeddings import AsyncEmbedder, aembed_text
from apps.shared.redaction import redact_value

GENESIS_HASH = "0" * 64
_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_SQLITE_AUDIT_LOCKS: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop,
    weakref.WeakKeyDictionary[Any, dict[str, asyncio.Lock]],
] = weakref.WeakKeyDictionary()


def _get_sqlite_audit_lock(session: AsyncSession, tenant_id: str) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    bind = session.get_bind()
    if isinstance(bind, sa.Connection):
        bind = bind.engine

    by_bind = _SQLITE_AUDIT_LOCKS.get(loop)
    if by_bind is None:
        by_bind = weakref.WeakKeyDictionary()
        _SQLITE_AUDIT_LOCKS[loop] = by_bind

    by_tenant = by_bind.get(bind)
    if by_tenant is None:
        by_tenant = {}
        by_bind[bind] = by_tenant

    lock = by_tenant.get(tenant_id)
    if lock is None:
        lock = asyncio.Lock()
        by_tenant[tenant_id] = lock
    return lock


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    return now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


class ApprovalError(GuardrailError):
    """Typed error raised on approval lifecycle, tampering, or consumption failures."""


@dataclass(frozen=True)
class RunbookSearchHit:
    """Hybrid search result pairing a RunbookChunk with its RRF score and ranks."""

    chunk: RunbookChunk
    score: float
    vector_rank: int | None
    lexical_rank: int | None


class IncidentRepo:
    """Repository for incident CRUD and triage report persistence."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create(
        self,
        tenant_id: str,
        service: str,
        severity: str,
        title: str,
        description: str,
        created_by: str,
        incident_id: str | None = None,
    ) -> Incident:
        now = _utc_now()
        incident = Incident(
            id=incident_id or _new_id("inc"),
            tenant_id=tenant_id,
            service=service,
            severity=severity,
            title=title,
            description=description,
            status="open",
            created_by=created_by,
            triage_report=None,
            created_at=now,
            updated_at=now,
        )
        self.session.add(incident)
        await self.session.flush()
        return incident

    async def get(self, incident_id: str, tenant_id: str) -> Incident | None:
        stmt = sa.select(Incident).where(
            Incident.id == incident_id,
            Incident.tenant_id == tenant_id,
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def update_status(
        self,
        incident_id: str,
        tenant_id: str,
        status: str,
        triage_report: dict[str, Any] | None = None,
    ) -> Incident:
        incident = await self.get(incident_id, tenant_id)
        if incident is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND,
                f"Incident {incident_id} not found for tenant {tenant_id}",
                status_code=404,
            )
        incident.status = status
        if triage_report is not None:
            incident.triage_report = triage_report
        incident.updated_at = _utc_now()
        await self.session.flush()
        return incident

    async def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[Incident]:
        stmt = (
            sa.select(Incident)
            .where(Incident.tenant_id == tenant_id)
            .order_by(Incident.created_at.desc())
            .limit(limit)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())


class ApprovalRepo:
    """Repository for single-use, argument-fingerprinted HITL approvals."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create_approval(
        self,
        tenant_id: str,
        requested_by: str,
        tool_name: str,
        tool_schema_hash: str,
        args_hash: str,
        args_redacted: dict[str, Any],
        risk_level: str,
        ttl_seconds: int = 900,
        incident_id: str | None = None,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> Approval:
        current = _utc_now(now)
        approval = Approval(
            id=_new_id("apr"),
            tenant_id=tenant_id,
            incident_id=incident_id,
            requested_by=requested_by,
            tool_name=tool_name,
            tool_schema_hash=tool_schema_hash,
            args_hash=args_hash,
            args_redacted=args_redacted,
            risk_level=risk_level,
            status=ApprovalStatus.PENDING,
            approved_by=None,
            reason=reason,
            expires_at=current + timedelta(seconds=ttl_seconds),
            consumed_at=None,
            created_at=current,
            updated_at=current,
        )
        self.session.add(approval)
        await self.session.flush()
        return approval

    async def get_approval(self, approval_id: str, tenant_id: str) -> Approval | None:
        stmt = sa.select(Approval).where(
            Approval.id == approval_id,
            Approval.tenant_id == tenant_id,
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_approvals(
        self,
        tenant_id: str,
        status: str | None = None,
        limit: int = 50,
    ) -> list[Approval]:
        stmt = sa.select(Approval).where(Approval.tenant_id == tenant_id)
        if status is not None:
            stmt = stmt.where(Approval.status == status)
        stmt = stmt.order_by(Approval.created_at.desc()).limit(limit)
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def approve(
        self,
        approval_id: str,
        tenant_id: str,
        approver_sub: str,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> Approval:
        current = _utc_now(now)
        approval = await self.get_approval(approval_id, tenant_id)
        if approval is None:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_FOUND,
                f"Approval {approval_id} not found",
                status_code=404,
            )
        if approver_sub == approval.requested_by:
            raise ApprovalError(
                ErrorCode.SELF_APPROVAL_FORBIDDEN,
                "Requester cannot self-approve their own tool execution request",
                status_code=403,
            )
        if approval.expires_at <= current or approval.status == ApprovalStatus.EXPIRED:
            approval.status = ApprovalStatus.EXPIRED
            approval.updated_at = current
            await self.session.flush()
            raise ApprovalError(
                ErrorCode.APPROVAL_EXPIRED,
                f"Approval {approval_id} has expired",
                status_code=409,
            )
        if approval.status != ApprovalStatus.PENDING:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_APPROVED,
                f"Approval {approval_id} cannot be approved from status {approval.status}",
                status_code=409,
            )

        approval.status = ApprovalStatus.APPROVED
        approval.approved_by = approver_sub
        if reason is not None:
            approval.reason = reason
        approval.updated_at = current
        await self.session.flush()
        return approval

    async def reject(
        self,
        approval_id: str,
        tenant_id: str,
        approver_sub: str,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> Approval:
        current = _utc_now(now)
        approval = await self.get_approval(approval_id, tenant_id)
        if approval is None:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_FOUND,
                f"Approval {approval_id} not found",
                status_code=404,
            )
        if approval.status != ApprovalStatus.PENDING:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_APPROVED,
                f"Approval {approval_id} cannot be rejected from status {approval.status}",
                status_code=409,
            )
        approval.status = ApprovalStatus.REJECTED
        approval.approved_by = approver_sub
        if reason is not None:
            approval.reason = reason
        approval.updated_at = current
        await self.session.flush()
        return approval

    async def consume_approved_atomic(
        self,
        approval_id: str,
        tenant_id: str,
        requested_by: str,
        tool_name: str,
        args_hash: str,
        now: datetime | None = None,
    ) -> Approval:
        current = _utc_now(now)
        stmt = (
            sa.update(Approval)
            .where(
                Approval.id == approval_id,
                Approval.tenant_id == tenant_id,
                Approval.requested_by == requested_by,
                Approval.tool_name == tool_name,
                Approval.args_hash == args_hash,
                Approval.status == ApprovalStatus.APPROVED,
                Approval.consumed_at.is_(None),
                Approval.expires_at > current,
            )
            .values(
                status=ApprovalStatus.CONSUMED,
                consumed_at=current,
                updated_at=current,
            )
        )
        result = await self.session.execute(stmt)
        if isinstance(result, CursorResult) and result.rowcount == 1:
            updated = await self.get_approval(approval_id, tenant_id)
            if updated is None:
                raise ApprovalError(
                    ErrorCode.APPROVAL_NOT_FOUND,
                    f"Approval {approval_id} vanished after consume",
                    status_code=500,
                )
            self.session.expire(updated)
            refreshed = await self.get_approval(approval_id, tenant_id)
            if refreshed is None:
                raise ApprovalError(
                    ErrorCode.APPROVAL_NOT_FOUND,
                    f"Approval {approval_id} vanished after refresh",
                    status_code=500,
                )
            return refreshed

        existing = await self.get_approval(approval_id, tenant_id)
        if existing is None:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_FOUND,
                f"Approval {approval_id} not found",
                status_code=404,
            )
        if existing.status == ApprovalStatus.CONSUMED or existing.consumed_at is not None:
            raise ApprovalError(
                ErrorCode.APPROVAL_ALREADY_CONSUMED,
                f"Approval {approval_id} has already been consumed",
                status_code=409,
            )
        if (
            existing.requested_by != requested_by
            or existing.tool_name != tool_name
            or existing.args_hash != args_hash
        ):
            raise ApprovalError(
                ErrorCode.APPROVAL_TAMPERED,
                "Approval binding mismatch: actor, tool, or arguments do not match approval",
                status_code=403,
            )
        if existing.expires_at <= current or existing.status == ApprovalStatus.EXPIRED:
            raise ApprovalError(
                ErrorCode.APPROVAL_EXPIRED,
                f"Approval {approval_id} has expired",
                status_code=409,
            )
        raise ApprovalError(
            ErrorCode.APPROVAL_NOT_APPROVED,
            f"Approval {approval_id} is not approved (status={existing.status})",
            status_code=409,
        )


class IdempotencyRepo:
    """Repository for idempotency claim, replay, and argument-mismatch conflict checks."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def _get_entry(self, tenant_id: str, idempotency_key: str) -> IdempotencyLedger | None:
        stmt = sa.select(IdempotencyLedger).where(
            IdempotencyLedger.tenant_id == tenant_id,
            IdempotencyLedger.idempotency_key == idempotency_key,
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def claim_or_get(
        self,
        tenant_id: str,
        idempotency_key: str,
        tool_name: str,
        args_hash: str,
        ttl_seconds: int = 86400,
        lease_seconds: int = 60,
        now: datetime | None = None,
    ) -> tuple[Literal["claimed", "replay", "conflict", "in_progress"], IdempotencyLedger]:
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        current = _utc_now(now)
        lease_expires = current + timedelta(seconds=lease_seconds)
        existing = await self._get_entry(tenant_id, idempotency_key)
        if existing is not None and existing.expires_at <= current:
            await self.session.delete(existing)
            await self.session.flush()
            existing = None

        if existing is None:
            record = IdempotencyLedger(
                id=_new_id("idem"),
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                tool_name=tool_name,
                args_hash=args_hash,
                status="in_progress",
                response_payload=None,
                error_payload=None,
                lease_expires_at=lease_expires,
                expires_at=current + timedelta(seconds=ttl_seconds),
                created_at=current,
                updated_at=current,
            )
            try:
                async with self.session.begin_nested():
                    self.session.add(record)
                    await self.session.flush()
                return "claimed", record
            except IntegrityError:
                existing = await self._get_entry(tenant_id, idempotency_key)
                if existing is None:
                    raise

        if existing.tool_name != tool_name or existing.args_hash != args_hash:
            return "conflict", existing
        if existing.status == "completed":
            return "replay", existing
        if existing.status == "in_progress":
            if existing.lease_expires_at is None or existing.lease_expires_at > current:
                return "in_progress", existing
            stmt = (
                sa.update(IdempotencyLedger)
                .where(
                    IdempotencyLedger.id == existing.id,
                    IdempotencyLedger.status == "in_progress",
                    IdempotencyLedger.tool_name == tool_name,
                    IdempotencyLedger.args_hash == args_hash,
                    IdempotencyLedger.lease_expires_at <= current,
                )
                .values(
                    lease_expires_at=lease_expires,
                    expires_at=current + timedelta(seconds=ttl_seconds),
                    updated_at=current,
                )
            )
            result = await self.session.execute(stmt)
            if isinstance(result, CursorResult) and result.rowcount == 1:
                self.session.expire(existing)
                refreshed = await self._get_entry(tenant_id, idempotency_key)
                if refreshed is not None:
                    return "claimed", refreshed
            refetched = await self._get_entry(tenant_id, idempotency_key)
            return "in_progress", (refetched or existing)

        existing.status = "in_progress"
        existing.error_payload = None
        existing.lease_expires_at = lease_expires
        existing.expires_at = current + timedelta(seconds=ttl_seconds)
        existing.updated_at = current
        await self.session.flush()
        return "claimed", existing

    async def complete(
        self,
        tenant_id: str,
        idempotency_key: str,
        response_payload: dict[str, Any],
        now: datetime | None = None,
    ) -> IdempotencyLedger:
        entry = await self._get_entry(tenant_id, idempotency_key)
        if entry is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND,
                f"Idempotency entry {idempotency_key} not found",
                status_code=404,
            )
        entry.status = "completed"
        entry.response_payload = response_payload
        entry.lease_expires_at = None
        entry.updated_at = _utc_now(now)
        await self.session.flush()
        return entry

    async def fail(
        self,
        tenant_id: str,
        idempotency_key: str,
        error_payload: dict[str, Any],
        now: datetime | None = None,
    ) -> IdempotencyLedger:
        entry = await self._get_entry(tenant_id, idempotency_key)
        if entry is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND,
                f"Idempotency entry {idempotency_key} not found",
                status_code=404,
            )
        entry.status = "failed"
        entry.error_payload = error_payload
        entry.lease_expires_at = None
        entry.updated_at = _utc_now(now)
        await self.session.flush()
        return entry

    async def reap_stale_in_progress(
        self,
        now: datetime | None = None,
        tenant_id: str | None = None,
    ) -> int:
        """Mark expired in_progress idempotency leases as failed so callers can recover."""
        current = _utc_now(now)
        stmt = (
            sa.update(IdempotencyLedger)
            .where(
                IdempotencyLedger.status == "in_progress",
                IdempotencyLedger.lease_expires_at.is_not(None),
                IdempotencyLedger.lease_expires_at <= current,
            )
            .values(
                status="failed",
                lease_expires_at=None,
                error_payload={
                    "code": "LEASE_EXPIRED",
                    "message": "In-progress idempotency lease expired and was reaped",
                },
                updated_at=current,
            )
        )
        if tenant_id is not None:
            stmt = stmt.where(IdempotencyLedger.tenant_id == tenant_id)
        result = await self.session.execute(stmt)
        await self.session.flush()
        if isinstance(result, CursorResult) and result.rowcount is not None:
            return int(result.rowcount)
        return 0


def compute_audit_event_hash(
    *,
    prev_hash: str,
    seq: int,
    tenant_id: str,
    event_type: str,
    actor_sub: str,
    tool_name: str | None,
    args_hash: str | None,
    decision: str | None,
    policy_rule_id: str | None,
    correlation_id: str,
    payload_redacted: dict[str, Any],
    created_at: datetime,
) -> str:
    """Compute canonical SHA-256 hash linking an audit event to its predecessor."""
    envelope = {
        "prev_hash": prev_hash,
        "seq": seq,
        "tenant_id": tenant_id,
        "event_type": event_type,
        "actor_sub": actor_sub,
        "tool_name": tool_name,
        "args_hash": args_hash,
        "decision": decision,
        "policy_rule_id": policy_rule_id,
        "correlation_id": correlation_id,
        "payload_redacted": payload_redacted,
        "created_at": _utc_now(created_at).isoformat(),
    }
    return hashlib.sha256(canonical_json_bytes(envelope)).hexdigest()


class AuditRepo:
    """Repository for append-only, cryptographically hash-chained audit events."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def _is_postgres(self) -> bool:
        bind = self.session.get_bind()
        return bind.dialect.name == "postgresql"

    async def _acquire_head(self, tenant_id: str, now: datetime) -> AuditChainHead:
        if self._is_postgres():
            insert_stmt = (
                postgresql.insert(AuditChainHead)
                .values(
                    tenant_id=tenant_id,
                    last_seq=0,
                    last_hash=GENESIS_HASH,
                    updated_at=now,
                )
                .on_conflict_do_nothing(index_elements=["tenant_id"])
            )
            await self.session.execute(insert_stmt)
            select_stmt = (
                sa.select(AuditChainHead)
                .where(AuditChainHead.tenant_id == tenant_id)
                .with_for_update()
            )
            res = await self.session.execute(select_stmt)
            return res.scalar_one()

        res = await self.session.execute(
            sa.select(AuditChainHead).where(AuditChainHead.tenant_id == tenant_id)
        )
        head = res.scalar_one_or_none()
        if head is None:
            head = AuditChainHead(
                tenant_id=tenant_id,
                last_seq=0,
                last_hash=GENESIS_HASH,
                updated_at=now,
            )
            self.session.add(head)
            await self.session.flush()
        return head

    async def append_event(
        self,
        *,
        tenant_id: str,
        event_type: str,
        actor_sub: str,
        correlation_id: str,
        payload: dict[str, Any] | None = None,
        tool_name: str | None = None,
        args_hash: str | None = None,
        decision: str | None = None,
        policy_rule_id: str | None = None,
        now: datetime | None = None,
    ) -> AuditEvent:
        redacted_payload, _summary = redact_value(payload or {})
        if not isinstance(redacted_payload, dict):
            redacted_payload = {"value": redacted_payload}

        async def _write_locked() -> AuditEvent:
            current = _utc_now(now)
            head = await self._acquire_head(tenant_id, current)
            next_seq = head.last_seq + 1
            prev_hash = head.last_hash
            event_hash = compute_audit_event_hash(
                prev_hash=prev_hash,
                seq=next_seq,
                tenant_id=tenant_id,
                event_type=event_type,
                actor_sub=actor_sub,
                tool_name=tool_name,
                args_hash=args_hash,
                decision=decision,
                policy_rule_id=policy_rule_id,
                correlation_id=correlation_id,
                payload_redacted=redacted_payload,
                created_at=current,
            )
            event = AuditEvent(
                id=_new_id("aud"),
                tenant_id=tenant_id,
                seq=next_seq,
                event_type=event_type,
                actor_sub=actor_sub,
                tool_name=tool_name,
                args_hash=args_hash,
                decision=decision,
                policy_rule_id=policy_rule_id,
                correlation_id=correlation_id,
                payload_redacted=redacted_payload,
                prev_hash=prev_hash,
                event_hash=event_hash,
                created_at=current,
            )
            self.session.add(event)
            head.last_seq = next_seq
            head.last_hash = event_hash
            head.updated_at = current
            await self.session.flush()
            return event

        if self._is_postgres():
            return await _write_locked()

        lock = _get_sqlite_audit_lock(self.session, tenant_id)
        async with lock:
            return await _write_locked()

    async def verify_chain(self, tenant_id: str) -> tuple[bool, int, int | None]:
        stmt = (
            sa.select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.seq.asc())
        )
        events = list((await self.session.execute(stmt)).scalars().all())

        expected_seq = 1
        expected_prev_hash = GENESIS_HASH
        checked = 0

        for event in events:
            if event.seq != expected_seq or event.prev_hash != expected_prev_hash:
                return False, checked, event.seq

            recomputed = compute_audit_event_hash(
                prev_hash=event.prev_hash,
                seq=event.seq,
                tenant_id=event.tenant_id,
                event_type=event.event_type,
                actor_sub=event.actor_sub,
                tool_name=event.tool_name,
                args_hash=event.args_hash,
                decision=event.decision,
                policy_rule_id=event.policy_rule_id,
                correlation_id=event.correlation_id,
                payload_redacted=event.payload_redacted,
                created_at=event.created_at,
            )
            if recomputed != event.event_hash:
                return False, checked, event.seq

            checked += 1
            expected_seq += 1
            expected_prev_hash = event.event_hash

        head_res = await self.session.execute(
            sa.select(AuditChainHead).where(AuditChainHead.tenant_id == tenant_id)
        )
        head = head_res.scalar_one_or_none()
        if head is not None and (head.last_seq != checked or head.last_hash != expected_prev_hash):
            return False, checked, head.last_seq

        return True, checked, None

    async def list_events(self, tenant_id: str, limit: int = 100) -> list[AuditEvent]:
        stmt = (
            sa.select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.seq.desc())
            .limit(limit)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())


class BudgetRepo:
    """Repository for per-incident tool call and LLM cost budget enforcement."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_or_create_usage(self, tenant_id: str, incident_id: str) -> BudgetUsage:
        stmt = sa.select(BudgetUsage).where(
            BudgetUsage.tenant_id == tenant_id,
            BudgetUsage.incident_id == incident_id,
        )
        existing = (await self.session.execute(stmt)).scalar_one_or_none()
        if existing is not None:
            return existing

        usage = BudgetUsage(
            id=_new_id("bdg"),
            tenant_id=tenant_id,
            incident_id=incident_id,
            tool_calls_count=0,
            llm_input_tokens=0,
            llm_output_tokens=0,
            cost_microusd=0,
            updated_at=_utc_now(),
        )
        try:
            async with self.session.begin_nested():
                self.session.add(usage)
                await self.session.flush()
            return usage
        except IntegrityError:
            refetched = (await self.session.execute(stmt)).scalar_one()
            return refetched

    async def check_and_increment_tool_call(
        self,
        tenant_id: str,
        incident_id: str,
        max_tool_calls: int,
        max_cost_microusd: int,
        now: datetime | None = None,
    ) -> BudgetUsage:
        current = _utc_now(now)
        await self.get_or_create_usage(tenant_id, incident_id)
        stmt = (
            sa.update(BudgetUsage)
            .where(
                BudgetUsage.tenant_id == tenant_id,
                BudgetUsage.incident_id == incident_id,
                BudgetUsage.tool_calls_count < max_tool_calls,
                BudgetUsage.cost_microusd < max_cost_microusd,
            )
            .values(
                tool_calls_count=BudgetUsage.tool_calls_count + 1,
                updated_at=current,
            )
        )
        result = await self.session.execute(stmt)
        if not (isinstance(result, CursorResult) and result.rowcount == 1):
            raise GuardrailError(
                ErrorCode.BUDGET_EXCEEDED,
                (
                    f"Budget exceeded for incident {incident_id}: "
                    f"max_tool_calls={max_tool_calls}, max_cost_microusd={max_cost_microusd}"
                ),
                status_code=429,
            )
        select_stmt = sa.select(BudgetUsage).where(
            BudgetUsage.tenant_id == tenant_id,
            BudgetUsage.incident_id == incident_id,
        )
        usage = (await self.session.execute(select_stmt)).scalar_one()
        self.session.expire(usage)
        refreshed = (await self.session.execute(select_stmt)).scalar_one()
        return refreshed

    async def record_llm_usage(
        self,
        tenant_id: str,
        incident_id: str,
        input_tokens: int,
        output_tokens: int,
        cost_microusd: int,
        max_cost_microusd: int | None = None,
        now: datetime | None = None,
    ) -> BudgetUsage:
        if input_tokens < 0 or output_tokens < 0 or cost_microusd < 0:
            raise GuardrailError(
                ErrorCode.VALIDATION_ERROR,
                (
                    "LLM usage metrics (input_tokens, output_tokens, cost_microusd) "
                    "must be non-negative"
                ),
                status_code=400,
            )
        current = _utc_now(now)
        await self.get_or_create_usage(tenant_id, incident_id)
        stmt = sa.update(BudgetUsage).where(
            BudgetUsage.tenant_id == tenant_id,
            BudgetUsage.incident_id == incident_id,
        )
        if max_cost_microusd is not None:
            stmt = stmt.where(BudgetUsage.cost_microusd + cost_microusd <= max_cost_microusd)
        stmt = stmt.values(
            llm_input_tokens=BudgetUsage.llm_input_tokens + input_tokens,
            llm_output_tokens=BudgetUsage.llm_output_tokens + output_tokens,
            cost_microusd=BudgetUsage.cost_microusd + cost_microusd,
            updated_at=current,
        )
        result = await self.session.execute(stmt)
        if max_cost_microusd is not None and not (
            isinstance(result, CursorResult) and result.rowcount == 1
        ):
            raise GuardrailError(
                ErrorCode.BUDGET_EXCEEDED,
                f"LLM cost budget exceeded for incident {incident_id}",
                status_code=429,
            )
        select_stmt = sa.select(BudgetUsage).where(
            BudgetUsage.tenant_id == tenant_id,
            BudgetUsage.incident_id == incident_id,
        )
        usage = (await self.session.execute(select_stmt)).scalar_one()
        self.session.expire(usage)
        refreshed = (await self.session.execute(select_stmt)).scalar_one()
        return refreshed


class RunbookRepo:
    """Repository for runbook chunk storage and hybrid vector + lexical RRF search."""

    def __init__(
        self,
        session: AsyncSession,
        embedder: AsyncEmbedder | None = None,
    ) -> None:
        self.session = session
        self._embedder = embedder

    def _is_postgres(self) -> bool:
        bind = self.session.get_bind()
        return bind.dialect.name == "postgresql"

    async def upsert_chunks(
        self,
        tenant_id: str,
        chunks: list[dict[str, Any]],
        now: datetime | None = None,
    ) -> list[RunbookChunk]:
        current = _utc_now(now)
        persisted: list[RunbookChunk] = []

        for item in chunks:
            doc_id = str(item["doc_id"])
            chunk_index = int(item["chunk_index"])
            service = str(item["service"])
            title = str(item["title"])
            content = str(item["content"])
            metadata_json = dict(item.get("metadata_json") or {})
            raw_embedding = item.get("embedding")
            embedding = (
                [float(x) for x in raw_embedding]
                if raw_embedding is not None
                else await aembed_text(f"{title}\n{content}", embedder=self._embedder)
            )

            stmt = sa.select(RunbookChunk).where(
                RunbookChunk.tenant_id == tenant_id,
                RunbookChunk.doc_id == doc_id,
                RunbookChunk.chunk_index == chunk_index,
            )
            existing = (await self.session.execute(stmt)).scalar_one_or_none()
            if existing is None:
                chunk = RunbookChunk(
                    id=_new_id("rbk"),
                    tenant_id=tenant_id,
                    doc_id=doc_id,
                    chunk_index=chunk_index,
                    service=service,
                    title=title,
                    content=content,
                    content_tsv=None,
                    embedding=embedding,
                    metadata_json=metadata_json,
                    created_at=current,
                    updated_at=current,
                )
                self.session.add(chunk)
                await self.session.flush()
                target = chunk
            else:
                existing.service = service
                existing.title = title
                existing.content = content
                existing.embedding = embedding
                existing.metadata_json = metadata_json
                existing.updated_at = current
                await self.session.flush()
                target = existing

            if self._is_postgres():
                await self.session.execute(
                    sa.text(
                        "UPDATE runbook_chunks "
                        "SET content_tsv = to_tsvector("
                        "'english', coalesce(title, '') || ' ' || content"
                        ") "
                        "WHERE id = :chunk_id"
                    ),
                    {"chunk_id": target.id},
                )
            persisted.append(target)

        return persisted

    async def get_by_doc_id(self, tenant_id: str, doc_id: str) -> list[RunbookChunk]:
        stmt = (
            sa.select(RunbookChunk)
            .where(
                RunbookChunk.tenant_id == tenant_id,
                RunbookChunk.doc_id == doc_id,
            )
            .order_by(RunbookChunk.chunk_index.asc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def hybrid_search(
        self,
        tenant_id: str,
        query: str,
        service: str | None = None,
        top_k: int = 5,
    ) -> list[RunbookSearchHit]:
        if top_k <= 0:
            return []
        if self._is_postgres():
            return await self._hybrid_search_postgres(tenant_id, query, service, top_k)
        return await self._hybrid_search_sqlite(tenant_id, query, service, top_k)

    async def _hybrid_search_postgres(
        self,
        tenant_id: str,
        query: str,
        service: str | None,
        top_k: int,
    ) -> list[RunbookSearchHit]:
        query_vec = await aembed_text(query, embedder=self._embedder)
        has_non_zero_vec = any(v != 0.0 for v in query_vec)
        cand_limit = max(top_k * 4, 20)

        if not has_non_zero_vec:
            sql_lex_only_service = sa.text(
                """
                WITH lex_ranked AS (
                    SELECT id,
                           ROW_NUMBER() OVER (
                               ORDER BY ts_rank_cd(
                                   content_tsv,
                                   websearch_to_tsquery('english', :query)
                               ) DESC
                           ) AS r
                    FROM runbook_chunks
                    WHERE tenant_id = :tenant_id AND service = :service
                      AND content_tsv @@ websearch_to_tsquery('english', :query)
                    LIMIT :cand_limit
                )
                SELECT rc.id,
                       NULL::bigint AS vector_rank,
                       lex_ranked.r AS lexical_rank,
                       (1.0 / (60.0 + lex_ranked.r)) AS rrf_score
                FROM runbook_chunks rc
                JOIN lex_ranked ON rc.id = lex_ranked.id
                ORDER BY rrf_score DESC, rc.chunk_index ASC
                LIMIT :top_k
                """
            )
            sql_lex_only_all = sa.text(
                """
                WITH lex_ranked AS (
                    SELECT id,
                           ROW_NUMBER() OVER (
                               ORDER BY ts_rank_cd(
                                   content_tsv,
                                   websearch_to_tsquery('english', :query)
                               ) DESC
                           ) AS r
                    FROM runbook_chunks
                    WHERE tenant_id = :tenant_id
                      AND content_tsv @@ websearch_to_tsquery('english', :query)
                    LIMIT :cand_limit
                )
                SELECT rc.id,
                       NULL::bigint AS vector_rank,
                       lex_ranked.r AS lexical_rank,
                       (1.0 / (60.0 + lex_ranked.r)) AS rrf_score
                FROM runbook_chunks rc
                JOIN lex_ranked ON rc.id = lex_ranked.id
                ORDER BY rrf_score DESC, rc.chunk_index ASC
                LIMIT :top_k
                """
            )
            lex_params: dict[str, Any] = {
                "tenant_id": tenant_id,
                "query": query,
                "cand_limit": cand_limit,
                "top_k": top_k,
            }
            if service is not None:
                lex_params["service"] = service
                lex_sql = sql_lex_only_service
            else:
                lex_sql = sql_lex_only_all
            rows = (await self.session.execute(lex_sql, lex_params)).mappings().all()
        else:
            vec_literal = "[" + ",".join(f"{x:.8f}" for x in query_vec) + "]"

            sql_by_service = sa.text(
                """
                WITH vec_ranked AS (
                    SELECT id,
                           ROW_NUMBER() OVER (ORDER BY embedding <=> CAST(:qvec AS vector)) AS r
                    FROM runbook_chunks
                    WHERE tenant_id = :tenant_id AND service = :service
                    ORDER BY embedding <=> CAST(:qvec AS vector)
                    LIMIT :cand_limit
                ),
                lex_ranked AS (
                    SELECT id,
                           ROW_NUMBER() OVER (
                               ORDER BY ts_rank_cd(
                                   content_tsv,
                                   websearch_to_tsquery('english', :query)
                               ) DESC
                           ) AS r
                    FROM runbook_chunks
                    WHERE tenant_id = :tenant_id AND service = :service
                      AND content_tsv @@ websearch_to_tsquery('english', :query)
                    LIMIT :cand_limit
                )
                SELECT rc.id,
                       vec_ranked.r AS vector_rank,
                       lex_ranked.r AS lexical_rank,
                       (
                           COALESCE(1.0 / (60.0 + vec_ranked.r), 0.0) +
                           COALESCE(1.0 / (60.0 + lex_ranked.r), 0.0)
                       ) AS rrf_score
                FROM runbook_chunks rc
                LEFT JOIN vec_ranked ON rc.id = vec_ranked.id
                LEFT JOIN lex_ranked ON rc.id = lex_ranked.id
                WHERE vec_ranked.id IS NOT NULL OR lex_ranked.id IS NOT NULL
                ORDER BY rrf_score DESC, rc.chunk_index ASC
                LIMIT :top_k
                """
            )
            sql_all_services = sa.text(
                """
                WITH vec_ranked AS (
                    SELECT id,
                           ROW_NUMBER() OVER (ORDER BY embedding <=> CAST(:qvec AS vector)) AS r
                    FROM runbook_chunks
                    WHERE tenant_id = :tenant_id
                    ORDER BY embedding <=> CAST(:qvec AS vector)
                    LIMIT :cand_limit
                ),
                lex_ranked AS (
                    SELECT id,
                           ROW_NUMBER() OVER (
                               ORDER BY ts_rank_cd(
                                   content_tsv,
                                   websearch_to_tsquery('english', :query)
                               ) DESC
                           ) AS r
                    FROM runbook_chunks
                    WHERE tenant_id = :tenant_id
                      AND content_tsv @@ websearch_to_tsquery('english', :query)
                    LIMIT :cand_limit
                )
                SELECT rc.id,
                       vec_ranked.r AS vector_rank,
                       lex_ranked.r AS lexical_rank,
                       (
                           COALESCE(1.0 / (60.0 + vec_ranked.r), 0.0) +
                           COALESCE(1.0 / (60.0 + lex_ranked.r), 0.0)
                       ) AS rrf_score
                FROM runbook_chunks rc
                LEFT JOIN vec_ranked ON rc.id = vec_ranked.id
                LEFT JOIN lex_ranked ON rc.id = lex_ranked.id
                WHERE vec_ranked.id IS NOT NULL OR lex_ranked.id IS NOT NULL
                ORDER BY rrf_score DESC, rc.chunk_index ASC
                LIMIT :top_k
                """
            )
            params: dict[str, Any] = {
                "tenant_id": tenant_id,
                "qvec": vec_literal,
                "query": query,
                "cand_limit": cand_limit,
                "top_k": top_k,
            }
            if service is not None:
                params["service"] = service
                sql = sql_by_service
            else:
                sql = sql_all_services

            rows = (await self.session.execute(sql, params)).mappings().all()

        if not rows:
            return []

        ids = [str(row["id"]) for row in rows]
        chunks_res = await self.session.execute(
            sa.select(RunbookChunk).where(RunbookChunk.id.in_(ids))
        )
        by_id = {chunk.id: chunk for chunk in chunks_res.scalars().all()}
        hits: list[RunbookSearchHit] = []
        for row in rows:
            chunk = by_id.get(str(row["id"]))
            if chunk is not None:
                v_rank = int(row["vector_rank"]) if row["vector_rank"] is not None else None
                l_rank = int(row["lexical_rank"]) if row["lexical_rank"] is not None else None
                hits.append(
                    RunbookSearchHit(
                        chunk=chunk,
                        score=float(row["rrf_score"]),
                        vector_rank=v_rank,
                        lexical_rank=l_rank,
                    )
                )
        return hits

    async def _hybrid_search_sqlite(
        self,
        tenant_id: str,
        query: str,
        service: str | None,
        top_k: int,
    ) -> list[RunbookSearchHit]:
        stmt = sa.select(RunbookChunk).where(RunbookChunk.tenant_id == tenant_id)
        if service is not None:
            stmt = stmt.where(RunbookChunk.service == service)
        chunks = list((await self.session.execute(stmt)).scalars().all())
        if not chunks:
            return []

        query_vec = await aembed_text(query, embedder=self._embedder)
        query_tokens = _TOKEN_RE.findall(query.lower())

        vec_scored: list[tuple[float, RunbookChunk]] = []
        doc_tokens_map: dict[str, Counter[str]] = {}
        doc_lengths: dict[str, int] = {}
        df: Counter[str] = Counter()

        for chunk in chunks:
            sim = sum(a * b for a, b in zip(query_vec, chunk.embedding, strict=False))
            vec_scored.append((sim, chunk))
            tokens = _TOKEN_RE.findall(f"{chunk.title} {chunk.content}".lower())
            tf = Counter(tokens)
            doc_tokens_map[chunk.id] = tf
            doc_lengths[chunk.id] = max(len(tokens), 1)
            for tok in tf:
                df[tok] += 1

        vec_scored.sort(key=lambda pair: pair[0], reverse=True)
        vector_ranks = {chunk.id: idx + 1 for idx, (_sim, chunk) in enumerate(vec_scored)}
        vector_sims = {chunk.id: sim for sim, chunk in vec_scored}

        num_docs = len(chunks)
        avg_dl = sum(doc_lengths.values()) / max(num_docs, 1)
        k1 = 1.5
        b = 0.75

        lex_scored: list[tuple[float, RunbookChunk]] = []
        if query_tokens:
            unique_q_tokens = set(query_tokens)
            for chunk in chunks:
                tf = doc_tokens_map[chunk.id]
                dl = doc_lengths[chunk.id]
                bm25 = 0.0
                for term in unique_q_tokens:
                    freq = tf.get(term, 0)
                    if freq == 0:
                        continue
                    term_df = df.get(term, 0)
                    idf = math.log((num_docs - term_df + 0.5) / (term_df + 0.5) + 1.0)
                    denom = freq + k1 * (1.0 - b + b * (dl / avg_dl))
                    bm25 += idf * ((freq * (k1 + 1.0)) / denom)
                if bm25 > 0.0:
                    lex_scored.append((bm25, chunk))

        lex_scored.sort(key=lambda pair: pair[0], reverse=True)
        lexical_ranks = {chunk.id: idx + 1 for idx, (_bm25, chunk) in enumerate(lex_scored)}

        combined: list[RunbookSearchHit] = []
        for chunk in chunks:
            v_rank = vector_ranks.get(chunk.id)
            l_rank = lexical_ranks.get(chunk.id)
            rrf = (1.0 / (60.0 + v_rank) if v_rank is not None else 0.0) + (
                1.0 / (60.0 + l_rank) if l_rank is not None else 0.0
            )
            combined.append(
                RunbookSearchHit(
                    chunk=chunk,
                    score=rrf,
                    vector_rank=v_rank,
                    lexical_rank=l_rank,
                )
            )

        combined.sort(
            key=lambda hit: (hit.score, vector_sims.get(hit.chunk.id, 0.0)),
            reverse=True,
        )
        return combined[:top_k]
