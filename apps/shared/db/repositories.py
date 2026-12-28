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
from apps.shared.contracts import (
    MAX_ERROR_MSG_LEN,
    AgentJobStatus,
    AgentJobType,
    ApprovalStatus,
    ErrorCode,
    GuardrailError,
)
from apps.shared.db.models import (
    AgentJob,
    Approval,
    AuditAnchor,
    AuditChainHead,
    AuditEvent,
    BudgetUsage,
    DailyBudgetUsage,
    IdempotencyLedger,
    Incident,
    RevokedToken,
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
    ) -> Incident:
        now = _utc_now()
        incident = Incident(
            id=f"inc_{uuid.uuid4().hex[:24]}",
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

    async def get_approval(
        self,
        approval_id: str,
        tenant_id: str,
        *,
        populate_existing: bool = False,
    ) -> Approval | None:
        stmt = sa.select(Approval).where(
            Approval.id == approval_id,
            Approval.tenant_id == tenant_id,
        )
        if populate_existing:
            stmt = stmt.execution_options(populate_existing=True)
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

    async def validate_consumable(
        self,
        approval_id: str,
        tenant_id: str,
        requested_by: str,
        tool_name: str,
        args_hash: str,
        now: datetime | None = None,
    ) -> Approval:
        """Non-mutating pre-flight validation of an approval before budget/idempotency claims."""
        current = _utc_now(now)
        existing = await self.get_approval(approval_id, tenant_id, populate_existing=True)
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
        if existing.status == ApprovalStatus.REJECTED:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_APPROVED,
                f"Approval {approval_id} was rejected",
                status_code=409,
            )
        if existing.status != ApprovalStatus.APPROVED:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_APPROVED,
                f"Approval {approval_id} is not approved (status={existing.status})",
                status_code=409,
            )
        return existing

    async def approve(
        self,
        approval_id: str,
        tenant_id: str,
        approver_sub: str,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> Approval:
        current = _utc_now(now)
        values: dict[str, Any] = {
            "status": ApprovalStatus.APPROVED,
            "approved_by": approver_sub,
            "updated_at": current,
        }
        if reason is not None:
            values["reason"] = reason
        stmt = (
            sa.update(Approval)
            .where(
                Approval.id == approval_id,
                Approval.tenant_id == tenant_id,
                Approval.status == ApprovalStatus.PENDING,
                Approval.expires_at > current,
                Approval.requested_by != approver_sub,
            )
            .values(**values)
        )
        result = await self.session.execute(stmt)
        if isinstance(result, CursorResult) and result.rowcount == 1:
            refreshed = await self.get_approval(approval_id, tenant_id, populate_existing=True)
            if refreshed is None:
                raise ApprovalError(
                    ErrorCode.APPROVAL_NOT_FOUND,
                    f"Approval {approval_id} vanished after approve",
                    status_code=500,
                )
            return refreshed

        existing = await self.get_approval(approval_id, tenant_id, populate_existing=True)
        if existing is None:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_FOUND,
                f"Approval {approval_id} not found",
                status_code=404,
            )
        if approver_sub == existing.requested_by:
            raise ApprovalError(
                ErrorCode.SELF_APPROVAL_FORBIDDEN,
                "Requester cannot self-approve their own tool execution request",
                status_code=403,
            )
        if existing.status == ApprovalStatus.CONSUMED:
            raise ApprovalError(
                ErrorCode.APPROVAL_ALREADY_CONSUMED,
                f"Approval {approval_id} has already been consumed",
                status_code=409,
            )
        if existing.expires_at <= current or existing.status == ApprovalStatus.EXPIRED:
            raise ApprovalError(
                ErrorCode.APPROVAL_EXPIRED,
                f"Approval {approval_id} has expired",
                status_code=409,
            )
        raise ApprovalError(
            ErrorCode.APPROVAL_NOT_APPROVED,
            f"Approval {approval_id} cannot be approved from status {existing.status}",
            status_code=409,
        )

    async def reject(
        self,
        approval_id: str,
        tenant_id: str,
        approver_sub: str,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> Approval:
        current = _utc_now(now)
        values: dict[str, Any] = {
            "status": ApprovalStatus.REJECTED,
            "approved_by": approver_sub,
            "updated_at": current,
        }
        if reason is not None:
            values["reason"] = reason
        stmt = (
            sa.update(Approval)
            .where(
                Approval.id == approval_id,
                Approval.tenant_id == tenant_id,
                Approval.status == ApprovalStatus.PENDING,
                Approval.expires_at > current,
            )
            .values(**values)
        )
        result = await self.session.execute(stmt)
        if isinstance(result, CursorResult) and result.rowcount == 1:
            refreshed = await self.get_approval(approval_id, tenant_id, populate_existing=True)
            if refreshed is None:
                raise ApprovalError(
                    ErrorCode.APPROVAL_NOT_FOUND,
                    f"Approval {approval_id} vanished after reject",
                    status_code=500,
                )
            return refreshed

        existing = await self.get_approval(approval_id, tenant_id, populate_existing=True)
        if existing is None:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_FOUND,
                f"Approval {approval_id} not found",
                status_code=404,
            )
        if existing.status == ApprovalStatus.CONSUMED:
            raise ApprovalError(
                ErrorCode.APPROVAL_ALREADY_CONSUMED,
                f"Approval {approval_id} has already been consumed",
                status_code=409,
            )
        if existing.expires_at <= current or existing.status == ApprovalStatus.EXPIRED:
            raise ApprovalError(
                ErrorCode.APPROVAL_EXPIRED,
                f"Approval {approval_id} has expired",
                status_code=409,
            )
        raise ApprovalError(
            ErrorCode.APPROVAL_NOT_APPROVED,
            f"Approval {approval_id} cannot be rejected from status {existing.status}",
            status_code=409,
        )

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
            refreshed = await self.get_approval(approval_id, tenant_id, populate_existing=True)
            if refreshed is None:
                raise ApprovalError(
                    ErrorCode.APPROVAL_NOT_FOUND,
                    f"Approval {approval_id} vanished after consume",
                    status_code=500,
                )
            return refreshed

        existing = await self.get_approval(approval_id, tenant_id, populate_existing=True)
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
        if existing.status == ApprovalStatus.REJECTED:
            raise ApprovalError(
                ErrorCode.APPROVAL_NOT_APPROVED,
                f"Approval {approval_id} was rejected",
                status_code=409,
            )
        raise ApprovalError(
            ErrorCode.APPROVAL_NOT_APPROVED,
            f"Approval {approval_id} is not approved (status={existing.status})",
            status_code=409,
        )

    async def expire_stale_approvals(
        self,
        now: datetime | None = None,
        tenant_id: str | None = None,
    ) -> int:
        """Atomically mark expired pending or approved HITL approvals as expired."""
        current = _utc_now(now)
        stmt = (
            sa.update(Approval)
            .where(
                Approval.status.in_([ApprovalStatus.PENDING.value, ApprovalStatus.APPROVED.value]),
                Approval.expires_at <= current,
            )
            .values(
                status=ApprovalStatus.EXPIRED.value,
                updated_at=current,
            )
        )
        if tenant_id is not None:
            stmt = stmt.where(Approval.tenant_id == tenant_id)
        result = await self.session.execute(stmt)
        await self.session.flush()
        if isinstance(result, CursorResult) and result.rowcount is not None:
            return int(result.rowcount)
        return 0


class IdempotencyRepo:
    """Repository for idempotency claim, replay, unknown reconciliation, and conflict checks."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def _get_entry(
        self,
        tenant_id: str,
        idempotency_key: str,
        *,
        populate_existing: bool = False,
    ) -> IdempotencyLedger | None:
        stmt = sa.select(IdempotencyLedger).where(
            IdempotencyLedger.tenant_id == tenant_id,
            IdempotencyLedger.idempotency_key == idempotency_key,
        )
        if populate_existing:
            stmt = stmt.execution_options(populate_existing=True)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    def _is_conflict(
        existing: IdempotencyLedger,
        tool_name: str,
        args_hash: str,
        actor_sub: str | None,
    ) -> bool:
        if existing.tool_name != tool_name or existing.args_hash != args_hash:
            return True
        if existing.actor_sub is not None and actor_sub is not None:
            return existing.actor_sub != actor_sub
        return False

    async def find_unresolved_write(
        self,
        tenant_id: str,
        actor_sub: str,
        tool_name: str,
        args_hash: str,
        *,
        window_seconds: int,
        now: datetime | None = None,
    ) -> IdempotencyLedger | None:
        """Return the caller's oldest identical write whose outcome is still unresolved."""
        current = _utc_now(now)
        stmt = (
            sa.select(IdempotencyLedger)
            .where(
                IdempotencyLedger.tenant_id == tenant_id,
                IdempotencyLedger.actor_sub == actor_sub,
                IdempotencyLedger.tool_name == tool_name,
                IdempotencyLedger.args_hash == args_hash,
                IdempotencyLedger.updated_at > current - timedelta(seconds=window_seconds),
                sa.or_(
                    IdempotencyLedger.status == "unknown",
                    sa.and_(
                        IdempotencyLedger.status == "in_progress",
                        IdempotencyLedger.lease_expires_at <= current,
                    ),
                ),
            )
            .order_by(IdempotencyLedger.created_at, IdempotencyLedger.id)
            .limit(1)
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def claim_or_get(
        self,
        tenant_id: str,
        idempotency_key: str,
        tool_name: str,
        args_hash: str,
        ttl_seconds: int = 86400,
        lease_seconds: int = 60,
        now: datetime | None = None,
        actor_sub: str | None = None,
        dedupe_marker: str | None = None,
    ) -> tuple[
        Literal["claimed", "replay", "conflict", "in_progress", "unknown"],
        IdempotencyLedger,
    ]:
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        current = _utc_now(now)
        lease_expires = current + timedelta(seconds=lease_seconds)
        existing = await self._get_entry(tenant_id, idempotency_key, populate_existing=True)
        if (
            existing is not None
            and existing.expires_at <= current
            and existing.status in ("completed", "failed")
        ):
            # Only settled outcomes may expire. An unknown (or abandoned in_progress) write
            # must be reconciled however old it is, or a retry would silently repeat it.
            await self.session.delete(existing)
            await self.session.flush()
            existing = None

        if existing is None:
            record = IdempotencyLedger(
                id=_new_id("idem"),
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                actor_sub=actor_sub,
                tool_name=tool_name,
                args_hash=args_hash,
                dedupe_marker=dedupe_marker,
                reconcile_attempts=0,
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
                existing = await self._get_entry(tenant_id, idempotency_key, populate_existing=True)
                if existing is None:
                    raise

        if self._is_conflict(existing, tool_name, args_hash, actor_sub):
            return "conflict", existing
        if existing.status == "completed":
            return "replay", existing
        if existing.status == "unknown":
            return "unknown", existing
        if existing.status == "in_progress":
            if existing.lease_expires_at is None or existing.lease_expires_at > current:
                return "in_progress", existing
            err_payload = {
                "code": "LEASE_EXPIRED",
                "message": "Idempotency lease expired; downstream outcome unknown",
            }
            stmt = (
                sa.update(IdempotencyLedger)
                .where(
                    IdempotencyLedger.id == existing.id,
                    IdempotencyLedger.status == "in_progress",
                    IdempotencyLedger.lease_expires_at <= current,
                )
                .values(
                    status="unknown",
                    lease_expires_at=None,
                    error_payload=err_payload,
                    updated_at=current,
                )
            )
            await self.session.execute(stmt)
            self.session.expire(existing)
            refreshed = await self._get_entry(tenant_id, idempotency_key, populate_existing=True)
            target = refreshed or existing
            if target.status == "completed":
                return "replay", target
            if target.status == "in_progress":
                return "in_progress", target
            return "unknown", target

        # status == "failed" -> atomically reclaim if still failed
        reclaim_values: dict[str, Any] = {
            "status": "in_progress",
            "lease_expires_at": lease_expires,
            "error_payload": None,
            "expires_at": current + timedelta(seconds=ttl_seconds),
            "updated_at": current,
        }
        if actor_sub is not None:
            reclaim_values["actor_sub"] = sa.func.coalesce(IdempotencyLedger.actor_sub, actor_sub)
        if dedupe_marker is not None:
            reclaim_values["dedupe_marker"] = sa.func.coalesce(
                IdempotencyLedger.dedupe_marker, dedupe_marker
            )
        reclaim_stmt = (
            sa.update(IdempotencyLedger)
            .where(
                IdempotencyLedger.id == existing.id,
                IdempotencyLedger.status == "failed",
                IdempotencyLedger.tool_name == tool_name,
                IdempotencyLedger.args_hash == args_hash,
            )
            .values(**reclaim_values)
        )
        reclaim_res = await self.session.execute(reclaim_stmt)
        self.session.expire(existing)
        refreshed = await self._get_entry(tenant_id, idempotency_key, populate_existing=True)
        target = refreshed or existing
        if isinstance(reclaim_res, CursorResult) and reclaim_res.rowcount == 1:
            return "claimed", target
        if target.status == "completed":
            return "replay", target
        if target.status == "unknown":
            return "unknown", target
        return "in_progress", target

    async def _update_entry(
        self,
        tenant_id: str,
        idempotency_key: str,
        now: datetime | None,
        **values: Any,
    ) -> IdempotencyLedger:
        current = _utc_now(now)
        entry = await self._get_entry(tenant_id, idempotency_key, populate_existing=True)
        if entry is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND,
                f"Idempotency entry {idempotency_key} not found",
                status_code=404,
            )
        # Explicit Core UPDATE prevents SQLAlchemy's onupdate=utc_now from firing
        # when caller-supplied `now` equals the previous `updated_at` timestamp.
        stmt = (
            sa.update(IdempotencyLedger)
            .where(IdempotencyLedger.id == entry.id)
            .values(**values, updated_at=current)
        )
        await self.session.execute(stmt)
        await self.session.flush()
        self.session.expire(entry)
        refreshed = await self._get_entry(tenant_id, idempotency_key, populate_existing=True)
        return refreshed or entry

    async def complete(
        self,
        tenant_id: str,
        idempotency_key: str,
        response_payload: dict[str, Any],
        now: datetime | None = None,
    ) -> IdempotencyLedger:
        values: dict[str, Any] = {
            "status": "completed",
            "response_payload": response_payload,
            "error_payload": None,
            "lease_expires_at": None,
        }
        current = _utc_now(now)
        entry = await self._get_entry(tenant_id, idempotency_key, populate_existing=True)
        if entry is not None and entry.expires_at <= current:
            # Settled after its original TTL: grant a fresh replay window of the same length.
            values["expires_at"] = current + (entry.expires_at - entry.created_at)
        return await self._update_entry(tenant_id, idempotency_key, current, **values)

    async def fail(
        self,
        tenant_id: str,
        idempotency_key: str,
        error_payload: dict[str, Any],
        now: datetime | None = None,
    ) -> IdempotencyLedger:
        return await self._update_entry(
            tenant_id,
            idempotency_key,
            now,
            status="failed",
            error_payload=error_payload,
            lease_expires_at=None,
        )

    async def mark_unknown(
        self,
        tenant_id: str,
        idempotency_key: str,
        error_payload: dict[str, Any],
        now: datetime | None = None,
    ) -> IdempotencyLedger:
        """Mark an idempotency entry as unknown when downstream outcome cannot be verified."""
        return await self._update_entry(
            tenant_id,
            idempotency_key,
            now,
            status="unknown",
            error_payload=error_payload,
            lease_expires_at=None,
        )

    async def mark_expired_lease_unknown(
        self,
        tenant_id: str,
        idempotency_key: str,
        now: datetime | None = None,
    ) -> IdempotencyLedger | None:
        """Atomically transition an expired in_progress lease to unknown."""
        current = _utc_now(now)
        stmt = (
            sa.update(IdempotencyLedger)
            .where(
                IdempotencyLedger.tenant_id == tenant_id,
                IdempotencyLedger.idempotency_key == idempotency_key,
                IdempotencyLedger.status == "in_progress",
                IdempotencyLedger.lease_expires_at.is_not(None),
                IdempotencyLedger.lease_expires_at <= current,
            )
            .values(
                status="unknown",
                lease_expires_at=None,
                error_payload={
                    "code": "LEASE_EXPIRED",
                    "message": "Idempotency lease expired; downstream outcome unknown",
                },
                updated_at=current,
            )
        )
        await self.session.execute(stmt)
        await self.session.flush()
        return await self._get_entry(tenant_id, idempotency_key, populate_existing=True)

    async def record_reconcile_attempt(
        self,
        tenant_id: str,
        idempotency_key: str,
        now: datetime | None = None,
    ) -> None:
        """Increment reconcile_attempts counter without resetting grace-period updated_at."""
        _ = now
        stmt = (
            sa.update(IdempotencyLedger)
            .where(
                IdempotencyLedger.tenant_id == tenant_id,
                IdempotencyLedger.idempotency_key == idempotency_key,
            )
            .values(
                reconcile_attempts=IdempotencyLedger.reconcile_attempts + 1,
                updated_at=IdempotencyLedger.updated_at,
            )
        )
        await self.session.execute(stmt)
        await self.session.flush()

    async def claim_unknown_retry(
        self,
        tenant_id: str,
        idempotency_key: str,
        tool_name: str,
        args_hash: str,
        lease_seconds: int = 60,
        now: datetime | None = None,
        grace_seconds: int = 0,
        actor_sub: str | None = None,
        ttl_seconds: int = 86400,
    ) -> tuple[
        Literal["claimed", "in_progress", "replay", "conflict", "unknown"],
        IdempotencyLedger,
    ]:
        """Atomically reclaim an unknown idempotency entry after reconciliation and grace wait."""
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        current = _utc_now(now)
        existing = await self._get_entry(tenant_id, idempotency_key, populate_existing=True)
        if existing is None:
            return await self.claim_or_get(
                tenant_id,
                idempotency_key,
                tool_name,
                args_hash,
                ttl_seconds=ttl_seconds,
                lease_seconds=lease_seconds,
                now=current,
                actor_sub=actor_sub,
            )
        if self._is_conflict(existing, tool_name, args_hash, actor_sub):
            return "conflict", existing
        if existing.status == "completed":
            return "replay", existing
        if existing.status == "in_progress":
            return "in_progress", existing
        if existing.status == "failed":
            return await self.claim_or_get(
                tenant_id,
                idempotency_key,
                tool_name,
                args_hash,
                ttl_seconds=ttl_seconds,
                lease_seconds=lease_seconds,
                now=current,
                actor_sub=actor_sub,
            )

        cutoff = current - timedelta(seconds=max(0, grace_seconds))
        if existing.updated_at > cutoff:
            return "unknown", existing

        lease_expires = current + timedelta(seconds=lease_seconds)
        values: dict[str, Any] = {
            "status": "in_progress",
            "lease_expires_at": lease_expires,
            "error_payload": None,
            "reconcile_attempts": IdempotencyLedger.reconcile_attempts + 1,
            "expires_at": current + timedelta(seconds=ttl_seconds),
            "updated_at": current,
        }
        if actor_sub is not None:
            values["actor_sub"] = sa.func.coalesce(IdempotencyLedger.actor_sub, actor_sub)

        stmt = (
            sa.update(IdempotencyLedger)
            .where(
                IdempotencyLedger.id == existing.id,
                IdempotencyLedger.status == "unknown",
                IdempotencyLedger.tool_name == tool_name,
                IdempotencyLedger.args_hash == args_hash,
                IdempotencyLedger.updated_at <= cutoff,
            )
            .values(**values)
        )
        result = await self.session.execute(stmt)
        self.session.expire(existing)
        refreshed = await self._get_entry(tenant_id, idempotency_key, populate_existing=True)
        target = refreshed or existing
        if isinstance(result, CursorResult) and result.rowcount == 1:
            return "claimed", target
        if target.status == "completed":
            return "replay", target
        if target.status == "in_progress":
            return "in_progress", target
        return "unknown", target

    async def reap_stale_in_progress(
        self,
        now: datetime | None = None,
        tenant_id: str | None = None,
    ) -> int:
        """Mark expired in_progress idempotency leases as unknown pending reconciliation."""
        current = _utc_now(now)
        stmt = (
            sa.update(IdempotencyLedger)
            .where(
                IdempotencyLedger.status == "in_progress",
                IdempotencyLedger.lease_expires_at.is_not(None),
                IdempotencyLedger.lease_expires_at <= current,
            )
            .values(
                status="unknown",
                lease_expires_at=None,
                error_payload={
                    "code": "LEASE_EXPIRED",
                    "message": "In-progress idempotency lease expired; downstream outcome unknown",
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


_AUDIT_COLUMN_LIMITS: dict[str, int] = {
    "tenant_id": 64,
    "event_type": 64,
    "actor_sub": 128,
    "tool_name": 128,
    "args_hash": 64,
    "decision": 32,
    "policy_rule_id": 128,
    "correlation_id": 128,
}


def _sanitize_null_bytes(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", "\ufffd")
    if isinstance(value, list):
        return [_sanitize_null_bytes(item) for item in value]
    if isinstance(value, dict):
        return {
            (k.replace("\x00", "\ufffd") if isinstance(k, str) else k): _sanitize_null_bytes(v)
            for k, v in value.items()
        }
    return value


def _bound_audit_field(
    value: str | None,
    field_name: str,
    truncated_meta: dict[str, Any],
) -> str | None:
    if value is None:
        return None
    max_len = _AUDIT_COLUMN_LIMITS[field_name]
    cleaned = value.replace("\x00", "\ufffd")
    if len(cleaned) <= max_len:
        return cleaned
    digest16 = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]
    truncated_meta[field_name] = {
        "original_len": len(value),
        "sha256_prefix": digest16,
    }
    return f"{cleaned[: max_len - 18]}..{digest16}"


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
        truncated_meta: dict[str, Any] = {}
        b_tenant_id = _bound_audit_field(tenant_id, "tenant_id", truncated_meta) or ""
        b_event_type = _bound_audit_field(event_type, "event_type", truncated_meta) or ""
        b_actor_sub = _bound_audit_field(actor_sub, "actor_sub", truncated_meta) or ""
        b_correlation_id = (
            _bound_audit_field(correlation_id, "correlation_id", truncated_meta) or ""
        )
        b_tool_name = _bound_audit_field(tool_name, "tool_name", truncated_meta)
        b_args_hash = _bound_audit_field(args_hash, "args_hash", truncated_meta)
        b_decision = _bound_audit_field(decision, "decision", truncated_meta)
        b_policy_rule_id = _bound_audit_field(policy_rule_id, "policy_rule_id", truncated_meta)

        redacted_payload, _summary = redact_value(_sanitize_null_bytes(payload or {}))
        if not isinstance(redacted_payload, dict):
            redacted_payload = {"value": redacted_payload}
        else:
            redacted_payload = dict(redacted_payload)
        if truncated_meta:
            redacted_payload["_truncated_fields"] = truncated_meta

        async def _write_locked() -> AuditEvent:
            current = _utc_now(now)
            head = await self._acquire_head(b_tenant_id, current)
            next_seq = head.last_seq + 1
            prev_hash = head.last_hash
            event_hash = compute_audit_event_hash(
                prev_hash=prev_hash,
                seq=next_seq,
                tenant_id=b_tenant_id,
                event_type=b_event_type,
                actor_sub=b_actor_sub,
                tool_name=b_tool_name,
                args_hash=b_args_hash,
                decision=b_decision,
                policy_rule_id=b_policy_rule_id,
                correlation_id=b_correlation_id,
                payload_redacted=redacted_payload,
                created_at=current,
            )
            event = AuditEvent(
                id=_new_id("aud"),
                tenant_id=b_tenant_id,
                seq=next_seq,
                event_type=b_event_type,
                actor_sub=b_actor_sub,
                tool_name=b_tool_name,
                args_hash=b_args_hash,
                decision=b_decision,
                policy_rule_id=b_policy_rule_id,
                correlation_id=b_correlation_id,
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

        lock = _get_sqlite_audit_lock(self.session, b_tenant_id)
        async with lock:
            return await _write_locked()

    async def verify_chain(
        self,
        tenant_id: str,
        *,
        expected_start_prev_hash: str | None = None,
    ) -> tuple[bool, int, int | None]:
        """Verify cryptographic hash chain continuity across retained and anchored events."""
        stmt = (
            sa.select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.seq.asc())
        )
        events = list((await self.session.execute(stmt)).scalars().all())

        head_res = await self.session.execute(
            sa.select(AuditChainHead).where(AuditChainHead.tenant_id == tenant_id)
        )
        head = head_res.scalar_one_or_none()

        if not events:
            if head is None or head.last_seq == 0:
                return True, 0, None
            latest_anchor = await AuditAnchorRepo(self.session).get_latest(tenant_id)
            if (
                latest_anchor is not None
                and latest_anchor.last_seq == head.last_seq
                and latest_anchor.head_hash == head.last_hash
            ):
                return True, 0, None
            return False, 0, head.last_seq

        first_event = events[0]
        if first_event.seq < 1:
            return False, 0, first_event.seq

        if first_event.seq == 1:
            expected_seq = 1
            expected_prev_hash = (
                expected_start_prev_hash if expected_start_prev_hash is not None else GENESIS_HASH
            )
        else:
            expected_seq = first_event.seq
            if expected_start_prev_hash is not None:
                expected_prev_hash = expected_start_prev_hash
            else:
                boundary_anchor = await AuditAnchorRepo(self.session).get_by_last_seq(
                    tenant_id, first_event.seq - 1
                )
                if boundary_anchor is None:
                    return False, 0, first_event.seq
                expected_prev_hash = boundary_anchor.head_hash

        checked = 0
        last_seen_seq = 0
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
            last_seen_seq = event.seq
            expected_seq += 1
            expected_prev_hash = event.event_hash

        if head is not None and (
            last_seen_seq != head.last_seq or expected_prev_hash != head.last_hash
        ):
            return False, checked, head.last_seq

        return True, checked, None

    async def prune_anchored_before(
        self,
        tenant_id: str,
        *,
        cutoff: datetime,
        max_anchored_seq: int,
    ) -> int:
        """Delete anchored audit_events strictly older than cutoff and <= max_anchored_seq."""
        if max_anchored_seq < 1:
            return 0
        cutoff_utc = _utc_now(cutoff)
        if self._is_postgres():
            await self.session.execute(
                sa.text("SET LOCAL mcp_guardrail.allow_retention_prune = 'on'")
            )
        stmt = sa.delete(AuditEvent).where(
            AuditEvent.tenant_id == tenant_id,
            AuditEvent.created_at < cutoff_utc,
            AuditEvent.seq <= max_anchored_seq,
        )
        res = await self.session.execute(stmt)
        await self.session.flush()
        if isinstance(res, CursorResult) and res.rowcount is not None:
            return int(res.rowcount)
        return 0

    async def list_events(self, tenant_id: str, limit: int = 100) -> list[AuditEvent]:
        stmt = (
            sa.select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.seq.desc())
            .limit(limit)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())


class AuditAnchorRepo:
    """Repository for WORM-anchored audit chain checkpoints."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create_anchor(
        self,
        *,
        tenant_id: str,
        first_seq: int,
        last_seq: int,
        head_hash: str,
        previous_anchor_hash: str,
        anchor_hash: str,
        sink_backend: str,
        anchor_uri: str,
        anchored_at: datetime | None = None,
    ) -> AuditAnchor:
        """Persist a WORM-anchored audit checkpoint row."""
        current = _utc_now(anchored_at)
        anchor = AuditAnchor(
            id=_new_id("anc"),
            tenant_id=tenant_id,
            first_seq=first_seq,
            last_seq=last_seq,
            head_hash=head_hash,
            previous_anchor_hash=previous_anchor_hash,
            anchor_hash=anchor_hash,
            sink_backend=sink_backend,
            anchor_uri=anchor_uri,
            anchored_at=current,
        )
        self.session.add(anchor)
        await self.session.flush()
        return anchor

    async def get_latest(self, tenant_id: str) -> AuditAnchor | None:
        """Return the most recent AuditAnchor for tenant_id, if any."""
        stmt = (
            sa.select(AuditAnchor)
            .where(AuditAnchor.tenant_id == tenant_id)
            .order_by(AuditAnchor.last_seq.desc())
            .limit(1)
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def get_by_last_seq(self, tenant_id: str, last_seq: int) -> AuditAnchor | None:
        """Return the AuditAnchor covering exact ending sequence last_seq for tenant_id."""
        stmt = sa.select(AuditAnchor).where(
            AuditAnchor.tenant_id == tenant_id,
            AuditAnchor.last_seq == last_seq,
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_anchors(
        self,
        tenant_id: str,
        limit: int = 100,
        *,
        ascending: bool = False,
    ) -> list[AuditAnchor]:
        """List AuditAnchor records for tenant_id."""
        order_col = AuditAnchor.last_seq.asc() if ascending else AuditAnchor.last_seq.desc()
        stmt = (
            sa.select(AuditAnchor)
            .where(AuditAnchor.tenant_id == tenant_id)
            .order_by(order_col)
            .limit(limit)
        )
        return list((await self.session.execute(stmt)).scalars().all())


class BudgetRepo:
    """Repository for per-incident, per-agent daily, and per-tenant daily budget enforcement."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def _is_postgres(self) -> bool:
        bind = self.session.get_bind()
        return bind.dialect.name == "postgresql"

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

    async def get_or_create_daily_usage(
        self,
        tenant_id: str,
        scope_type: Literal["agent", "tenant"],
        scope_id: str,
        usage_date: str,
        now: datetime | None = None,
    ) -> DailyBudgetUsage:
        """Fetch or create a UTC-daily budget counter row for an agent or tenant."""
        current = _utc_now(now)
        select_stmt = sa.select(DailyBudgetUsage).where(
            DailyBudgetUsage.tenant_id == tenant_id,
            DailyBudgetUsage.scope_type == scope_type,
            DailyBudgetUsage.scope_id == scope_id,
            DailyBudgetUsage.usage_date == usage_date,
        )
        if self._is_postgres():
            insert_stmt = (
                postgresql.insert(DailyBudgetUsage)
                .values(
                    id=_new_id("dbdg"),
                    tenant_id=tenant_id,
                    scope_type=scope_type,
                    scope_id=scope_id,
                    usage_date=usage_date,
                    tool_calls_count=0,
                    llm_input_tokens=0,
                    llm_output_tokens=0,
                    cost_microusd=0,
                    updated_at=current,
                )
                .on_conflict_do_nothing(constraint="uq_daily_budget_scope_date")
            )
            await self.session.execute(insert_stmt)
            return (
                await self.session.execute(select_stmt.execution_options(populate_existing=True))
            ).scalar_one()

        existing = (await self.session.execute(select_stmt)).scalar_one_or_none()
        if existing is not None:
            return existing

        record = DailyBudgetUsage(
            id=_new_id("dbdg"),
            tenant_id=tenant_id,
            scope_type=scope_type,
            scope_id=scope_id,
            usage_date=usage_date,
            tool_calls_count=0,
            llm_input_tokens=0,
            llm_output_tokens=0,
            cost_microusd=0,
            updated_at=current,
        )
        try:
            async with self.session.begin_nested():
                self.session.add(record)
                await self.session.flush()
            return record
        except IntegrityError:
            return (
                await self.session.execute(select_stmt.execution_options(populate_existing=True))
            ).scalar_one()

    async def check_budgets_available(
        self,
        *,
        tenant_id: str,
        actor_sub: str,
        incident_id: str | None,
        max_calls_incident: int,
        max_cost_incident: int,
        max_calls_agent_daily: int,
        max_cost_agent_daily: int,
        max_calls_tenant_daily: int,
        max_cost_tenant_daily: int,
        now: datetime | None = None,
    ) -> None:
        """Read-only check verifying tenant daily, agent daily, and incident budgets."""
        current = _utc_now(now)
        usage_date = current.strftime("%Y-%m-%d")

        tenant_row = (
            await self.session.execute(
                sa.select(DailyBudgetUsage).where(
                    DailyBudgetUsage.tenant_id == tenant_id,
                    DailyBudgetUsage.scope_type == "tenant",
                    DailyBudgetUsage.scope_id == tenant_id,
                    DailyBudgetUsage.usage_date == usage_date,
                )
            )
        ).scalar_one_or_none()
        if tenant_row is not None and (
            tenant_row.tool_calls_count >= max_calls_tenant_daily
            or tenant_row.cost_microusd >= max_cost_tenant_daily
        ):
            raise GuardrailError(
                ErrorCode.BUDGET_EXCEEDED,
                (
                    f"Daily tenant budget exceeded for tenant {tenant_id} ({usage_date}): "
                    f"max_calls={max_calls_tenant_daily}, max_cost_microusd={max_cost_tenant_daily}"
                ),
                status_code=429,
                details={"scope": "tenant_daily", "usage_date": usage_date},
            )

        agent_row = (
            await self.session.execute(
                sa.select(DailyBudgetUsage).where(
                    DailyBudgetUsage.tenant_id == tenant_id,
                    DailyBudgetUsage.scope_type == "agent",
                    DailyBudgetUsage.scope_id == actor_sub,
                    DailyBudgetUsage.usage_date == usage_date,
                )
            )
        ).scalar_one_or_none()
        if agent_row is not None and (
            agent_row.tool_calls_count >= max_calls_agent_daily
            or agent_row.cost_microusd >= max_cost_agent_daily
        ):
            raise GuardrailError(
                ErrorCode.BUDGET_EXCEEDED,
                (
                    f"Daily agent budget exceeded for agent {actor_sub} ({usage_date}): "
                    f"max_calls={max_calls_agent_daily}, max_cost_microusd={max_cost_agent_daily}"
                ),
                status_code=429,
                details={"scope": "agent_daily", "usage_date": usage_date},
            )

        if incident_id is not None:
            inc_row = (
                await self.session.execute(
                    sa.select(BudgetUsage).where(
                        BudgetUsage.tenant_id == tenant_id,
                        BudgetUsage.incident_id == incident_id,
                    )
                )
            ).scalar_one_or_none()
            if inc_row is not None and (
                inc_row.tool_calls_count >= max_calls_incident
                or inc_row.cost_microusd >= max_cost_incident
            ):
                raise GuardrailError(
                    ErrorCode.BUDGET_EXCEEDED,
                    (
                        f"Budget exceeded for incident {incident_id}: "
                        f"max_tool_calls={max_calls_incident}, "
                        f"max_cost_microusd={max_cost_incident}"
                    ),
                    status_code=429,
                    details={"scope": "incident", "incident_id": incident_id},
                )

    async def check_and_increment_budgets(
        self,
        *,
        tenant_id: str,
        actor_sub: str,
        incident_id: str | None,
        max_calls_incident: int,
        max_cost_incident: int,
        max_calls_agent_daily: int,
        max_cost_agent_daily: int,
        max_calls_tenant_daily: int,
        max_cost_tenant_daily: int,
        now: datetime | None = None,
    ) -> None:
        """Atomically enforce and increment tenant daily -> agent daily -> incident budgets."""
        current = _utc_now(now)
        usage_date = current.strftime("%Y-%m-%d")

        # 1. Tenant daily budget (strict lock order: tenant -> agent -> incident)
        await self.get_or_create_daily_usage(
            tenant_id, "tenant", tenant_id, usage_date, now=current
        )
        tenant_stmt = (
            sa.update(DailyBudgetUsage)
            .where(
                DailyBudgetUsage.tenant_id == tenant_id,
                DailyBudgetUsage.scope_type == "tenant",
                DailyBudgetUsage.scope_id == tenant_id,
                DailyBudgetUsage.usage_date == usage_date,
                DailyBudgetUsage.tool_calls_count < max_calls_tenant_daily,
                DailyBudgetUsage.cost_microusd < max_cost_tenant_daily,
            )
            .values(
                tool_calls_count=DailyBudgetUsage.tool_calls_count + 1,
                updated_at=current,
            )
        )
        tenant_res = await self.session.execute(tenant_stmt)
        if not (isinstance(tenant_res, CursorResult) and tenant_res.rowcount == 1):
            raise GuardrailError(
                ErrorCode.BUDGET_EXCEEDED,
                (
                    f"Daily tenant budget exceeded for tenant {tenant_id} ({usage_date}): "
                    f"max_calls={max_calls_tenant_daily}, max_cost_microusd={max_cost_tenant_daily}"
                ),
                status_code=429,
                details={"scope": "tenant_daily", "usage_date": usage_date},
            )

        # 2. Agent daily budget
        await self.get_or_create_daily_usage(tenant_id, "agent", actor_sub, usage_date, now=current)
        agent_stmt = (
            sa.update(DailyBudgetUsage)
            .where(
                DailyBudgetUsage.tenant_id == tenant_id,
                DailyBudgetUsage.scope_type == "agent",
                DailyBudgetUsage.scope_id == actor_sub,
                DailyBudgetUsage.usage_date == usage_date,
                DailyBudgetUsage.tool_calls_count < max_calls_agent_daily,
                DailyBudgetUsage.cost_microusd < max_cost_agent_daily,
            )
            .values(
                tool_calls_count=DailyBudgetUsage.tool_calls_count + 1,
                updated_at=current,
            )
        )
        agent_res = await self.session.execute(agent_stmt)
        if not (isinstance(agent_res, CursorResult) and agent_res.rowcount == 1):
            raise GuardrailError(
                ErrorCode.BUDGET_EXCEEDED,
                (
                    f"Daily agent budget exceeded for agent {actor_sub} ({usage_date}): "
                    f"max_calls={max_calls_agent_daily}, max_cost_microusd={max_cost_agent_daily}"
                ),
                status_code=429,
                details={"scope": "agent_daily", "usage_date": usage_date},
            )

        # 3. Incident budget (when incident_id present)
        if incident_id is not None:
            await self.check_and_increment_tool_call(
                tenant_id=tenant_id,
                incident_id=incident_id,
                max_tool_calls=max_calls_incident,
                max_cost_microusd=max_cost_incident,
                now=current,
            )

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
                details={"scope": "incident", "incident_id": incident_id},
            )
        select_stmt = sa.select(BudgetUsage).where(
            BudgetUsage.tenant_id == tenant_id,
            BudgetUsage.incident_id == incident_id,
        )
        return (
            await self.session.execute(select_stmt.execution_options(populate_existing=True))
        ).scalar_one()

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
        return (
            await self.session.execute(select_stmt.execution_options(populate_existing=True))
        ).scalar_one()

    async def record_llm_usage_with_daily(
        self,
        *,
        tenant_id: str,
        actor_sub: str,
        incident_id: str,
        input_tokens: int,
        output_tokens: int,
        cost_microusd: int,
        max_cost_incident: int | None = None,
        max_cost_agent_daily: int | None = None,
        max_cost_tenant_daily: int | None = None,
        now: datetime | None = None,
    ) -> tuple[BudgetUsage, DailyBudgetUsage, DailyBudgetUsage]:
        """Atomically record LLM token/cost usage across tenant daily -> agent daily -> incident."""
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
        usage_date = current.strftime("%Y-%m-%d")

        # 1. Tenant daily
        await self.get_or_create_daily_usage(
            tenant_id, "tenant", tenant_id, usage_date, now=current
        )
        tenant_stmt = sa.update(DailyBudgetUsage).where(
            DailyBudgetUsage.tenant_id == tenant_id,
            DailyBudgetUsage.scope_type == "tenant",
            DailyBudgetUsage.scope_id == tenant_id,
            DailyBudgetUsage.usage_date == usage_date,
        )
        if max_cost_tenant_daily is not None:
            tenant_stmt = tenant_stmt.where(
                DailyBudgetUsage.cost_microusd + cost_microusd <= max_cost_tenant_daily
            )
        tenant_stmt = tenant_stmt.values(
            llm_input_tokens=DailyBudgetUsage.llm_input_tokens + input_tokens,
            llm_output_tokens=DailyBudgetUsage.llm_output_tokens + output_tokens,
            cost_microusd=DailyBudgetUsage.cost_microusd + cost_microusd,
            updated_at=current,
        )
        t_res = await self.session.execute(tenant_stmt)
        if max_cost_tenant_daily is not None and not (
            isinstance(t_res, CursorResult) and t_res.rowcount == 1
        ):
            raise GuardrailError(
                ErrorCode.BUDGET_EXCEEDED,
                f"Daily tenant LLM cost budget exceeded for tenant {tenant_id}",
                status_code=429,
                details={"scope": "tenant_daily", "usage_date": usage_date},
            )
        tenant_daily = (
            await self.session.execute(
                sa.select(DailyBudgetUsage)
                .where(
                    DailyBudgetUsage.tenant_id == tenant_id,
                    DailyBudgetUsage.scope_type == "tenant",
                    DailyBudgetUsage.scope_id == tenant_id,
                    DailyBudgetUsage.usage_date == usage_date,
                )
                .execution_options(populate_existing=True)
            )
        ).scalar_one()

        # 2. Agent daily
        await self.get_or_create_daily_usage(tenant_id, "agent", actor_sub, usage_date, now=current)
        agent_stmt = sa.update(DailyBudgetUsage).where(
            DailyBudgetUsage.tenant_id == tenant_id,
            DailyBudgetUsage.scope_type == "agent",
            DailyBudgetUsage.scope_id == actor_sub,
            DailyBudgetUsage.usage_date == usage_date,
        )
        if max_cost_agent_daily is not None:
            agent_stmt = agent_stmt.where(
                DailyBudgetUsage.cost_microusd + cost_microusd <= max_cost_agent_daily
            )
        agent_stmt = agent_stmt.values(
            llm_input_tokens=DailyBudgetUsage.llm_input_tokens + input_tokens,
            llm_output_tokens=DailyBudgetUsage.llm_output_tokens + output_tokens,
            cost_microusd=DailyBudgetUsage.cost_microusd + cost_microusd,
            updated_at=current,
        )
        a_res = await self.session.execute(agent_stmt)
        if max_cost_agent_daily is not None and not (
            isinstance(a_res, CursorResult) and a_res.rowcount == 1
        ):
            raise GuardrailError(
                ErrorCode.BUDGET_EXCEEDED,
                f"Daily agent LLM cost budget exceeded for agent {actor_sub}",
                status_code=429,
                details={"scope": "agent_daily", "usage_date": usage_date},
            )
        agent_daily = (
            await self.session.execute(
                sa.select(DailyBudgetUsage)
                .where(
                    DailyBudgetUsage.tenant_id == tenant_id,
                    DailyBudgetUsage.scope_type == "agent",
                    DailyBudgetUsage.scope_id == actor_sub,
                    DailyBudgetUsage.usage_date == usage_date,
                )
                .execution_options(populate_existing=True)
            )
        ).scalar_one()

        # 3. Incident
        incident_usage = await self.record_llm_usage(
            tenant_id=tenant_id,
            incident_id=incident_id,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_microusd=cost_microusd,
            max_cost_microusd=max_cost_incident,
            now=current,
        )
        return incident_usage, agent_daily, tenant_daily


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


class TokenRevocationRepo:
    """Repository for fail-closed JWT token revocation (jti) persistence."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def revoke(
        self,
        jti: str,
        tenant_id: str,
        revoked_by: str,
        expires_at: datetime,
        *,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> RevokedToken:
        """Revoke a token jti idempotently within the owning tenant."""
        current = _utc_now(now)
        exp_utc = _utc_now(expires_at)

        existing = (
            await self.session.execute(
                sa.select(RevokedToken)
                .where(RevokedToken.jti == jti)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if existing is not None:
            if existing.tenant_id != tenant_id:
                raise GuardrailError(
                    ErrorCode.FORBIDDEN,
                    f"Token jti {jti!r} cannot be revoked across tenants",
                    status_code=403,
                )
            return existing

        record = RevokedToken(
            jti=jti,
            tenant_id=tenant_id,
            revoked_by=revoked_by,
            reason=reason,
            expires_at=exp_utc,
            revoked_at=current,
        )
        try:
            async with self.session.begin_nested():
                self.session.add(record)
                await self.session.flush()
            return record
        except IntegrityError:
            refetched = (
                await self.session.execute(
                    sa.select(RevokedToken)
                    .where(RevokedToken.jti == jti)
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            if refetched is None:
                raise
            if refetched.tenant_id != tenant_id:
                raise GuardrailError(
                    ErrorCode.FORBIDDEN,
                    f"Token jti {jti!r} cannot be revoked across tenants",
                    status_code=403,
                ) from None
            return refetched

    async def is_revoked(self, jti: str) -> bool:
        """Return True if the given jti has been revoked."""
        stmt = sa.select(RevokedToken.jti).where(RevokedToken.jti == jti)
        return (await self.session.execute(stmt)).scalar_one_or_none() is not None

    async def list_revoked(self, tenant_id: str, *, limit: int = 100) -> list[RevokedToken]:
        """List revoked tokens for a tenant ordered most recent first."""
        stmt = (
            sa.select(RevokedToken)
            .where(RevokedToken.tenant_id == tenant_id)
            .order_by(RevokedToken.revoked_at.desc())
            .limit(limit)
        )
        return list((await self.session.execute(stmt)).scalars().all())

    async def purge_expired(
        self,
        now: datetime | None = None,
        tenant_id: str | None = None,
    ) -> int:
        """Delete revoked token entries whose original token expiration has passed."""
        current = _utc_now(now)
        stmt = sa.delete(RevokedToken).where(RevokedToken.expires_at <= current)
        if tenant_id is not None:
            stmt = stmt.where(RevokedToken.tenant_id == tenant_id)
        res = await self.session.execute(stmt)
        await self.session.flush()
        if isinstance(res, CursorResult) and res.rowcount is not None:
            return int(res.rowcount)
        return 0


class AgentJobRepo:
    """Repository for durable agent triage/resume job queuing, leasing, and completion."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def _is_postgres(self) -> bool:
        bind = self.session.get_bind()
        return bind.dialect.name == "postgresql"

    async def get(
        self,
        job_id: str,
        tenant_id: str,
        *,
        populate_existing: bool = False,
    ) -> AgentJob | None:
        """Fetch an AgentJob scoped by tenant_id."""
        stmt = sa.select(AgentJob).where(
            AgentJob.id == job_id,
            AgentJob.tenant_id == tenant_id,
        )
        if populate_existing:
            stmt = stmt.execution_options(populate_existing=True)
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def get_by_dedupe_key(
        self,
        tenant_id: str,
        dedupe_key: str,
    ) -> AgentJob | None:
        """Fetch an AgentJob by (tenant_id, dedupe_key)."""
        stmt = sa.select(AgentJob).where(
            AgentJob.tenant_id == tenant_id,
            AgentJob.dedupe_key == dedupe_key,
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_jobs(
        self,
        tenant_id: str,
        *,
        status: str | None = None,
        incident_id: str | None = None,
        limit: int = 50,
    ) -> list[AgentJob]:
        """List jobs for a tenant with optional status and incident filters."""
        stmt = sa.select(AgentJob).where(AgentJob.tenant_id == tenant_id)
        if status is not None:
            stmt = stmt.where(AgentJob.status == status)
        if incident_id is not None:
            stmt = stmt.where(AgentJob.incident_id == incident_id)
        stmt = stmt.order_by(AgentJob.created_at.desc()).limit(limit)
        return list((await self.session.execute(stmt)).scalars().all())

    async def _enqueue_with_dedupe(
        self,
        *,
        tenant_id: str,
        incident_id: str,
        job_type: str,
        thread_id: str,
        payload_json: dict[str, Any],
        approval_id: str | None = None,
        approval_decision: str | None = None,
        dedupe_key: str | None = None,
        max_attempts: int = 3,
        now: datetime | None = None,
    ) -> tuple[AgentJob, bool]:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        current = _utc_now(now)
        if dedupe_key is not None:
            existing = await self.get_by_dedupe_key(tenant_id, dedupe_key)
            if existing is not None:
                return existing, False

        job = AgentJob(
            id=_new_id("job"),
            tenant_id=tenant_id,
            incident_id=incident_id,
            job_type=job_type,
            status=AgentJobStatus.PENDING.value,
            thread_id=thread_id,
            approval_id=approval_id,
            approval_decision=approval_decision,
            dedupe_key=dedupe_key,
            payload_json=payload_json,
            result_json=None,
            error_message=None,
            claimed_by=None,
            lease_expires_at=None,
            attempts=0,
            max_attempts=max_attempts,
            available_at=current,
            created_at=current,
            updated_at=current,
        )
        try:
            async with self.session.begin_nested():
                self.session.add(job)
                await self.session.flush()
            return job, True
        except IntegrityError:
            if dedupe_key is not None:
                existing = await self.get_by_dedupe_key(tenant_id, dedupe_key)
                if existing is not None:
                    return existing, False
            raise

    async def enqueue_triage_job(
        self,
        tenant_id: str,
        incident_id: str,
        thread_id: str,
        payload_json: dict[str, Any],
        *,
        dedupe_key: str | None = None,
        max_attempts: int = 3,
        now: datetime | None = None,
    ) -> tuple[AgentJob, bool]:
        """Enqueue a triage job, returning (existing, False) on dedupe_key collision."""
        return await self._enqueue_with_dedupe(
            tenant_id=tenant_id,
            incident_id=incident_id,
            job_type=AgentJobType.TRIAGE.value,
            thread_id=thread_id,
            payload_json=payload_json,
            dedupe_key=dedupe_key,
            max_attempts=max_attempts,
            now=now,
        )

    async def enqueue_resume_job(
        self,
        tenant_id: str,
        incident_id: str,
        thread_id: str,
        approval_id: str,
        approval_decision: str,
        *,
        payload_json: dict[str, Any] | None = None,
        max_attempts: int = 3,
        now: datetime | None = None,
    ) -> tuple[AgentJob, bool]:
        """Enqueue an HITL resume job deduplicated by approval_id."""
        if approval_decision not in ("approved", "rejected"):
            raise GuardrailError(
                ErrorCode.VALIDATION_ERROR,
                f"Invalid approval_decision {approval_decision!r}",
                status_code=400,
            )
        return await self._enqueue_with_dedupe(
            tenant_id=tenant_id,
            incident_id=incident_id,
            job_type=AgentJobType.RESUME.value,
            thread_id=thread_id,
            payload_json=payload_json if payload_json is not None else {},
            approval_id=approval_id,
            approval_decision=approval_decision,
            dedupe_key=f"resume:{approval_id}",
            max_attempts=max_attempts,
            now=now,
        )

    async def find_awaiting_job_for_approval(
        self,
        tenant_id: str,
        approval_id: str,
        incident_id: str | None = None,
    ) -> AgentJob | None:
        """Locate an awaiting_approval job by approval_id or fallback incident_id."""
        exact_stmt = (
            sa.select(AgentJob)
            .where(
                AgentJob.tenant_id == tenant_id,
                AgentJob.approval_id == approval_id,
                AgentJob.status == AgentJobStatus.AWAITING_APPROVAL.value,
            )
            .order_by(AgentJob.updated_at.desc())
            .limit(1)
        )
        exact = (await self.session.execute(exact_stmt)).scalar_one_or_none()
        if exact is not None or incident_id is None:
            return exact

        fallback_stmt = (
            sa.select(AgentJob)
            .where(
                AgentJob.tenant_id == tenant_id,
                AgentJob.incident_id == incident_id,
                AgentJob.status == AgentJobStatus.AWAITING_APPROVAL.value,
                AgentJob.approval_id.is_(None),
            )
            .order_by(AgentJob.updated_at.desc())
            .limit(1)
        )
        return (await self.session.execute(fallback_stmt)).scalar_one_or_none()

    async def list_undecided_expired_approvals(
        self, tenant_id: str, *, now: datetime
    ) -> list[Approval]:
        """Find approvals that ran out while a job was still waiting for them."""
        stmt = (
            sa.select(Approval)
            .join(AgentJob, AgentJob.approval_id == Approval.id)
            .where(
                AgentJob.tenant_id == tenant_id,
                AgentJob.status == AgentJobStatus.AWAITING_APPROVAL.value,
                Approval.tenant_id == tenant_id,
                Approval.status.in_((ApprovalStatus.PENDING.value, ApprovalStatus.EXPIRED.value)),
                Approval.expires_at <= now,
            )
            .limit(20)
        )
        return list((await self.session.execute(stmt)).scalars().all())

    async def claim_next_job(
        self,
        tenant_id: str,
        worker_id: str,
        *,
        lease_seconds: int = 120,
        now: datetime | None = None,
    ) -> AgentJob | None:
        """Reap exhausted expired leases and claim the next eligible job for worker_id."""
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        current = _utc_now(now)
        lease_expires = current + timedelta(seconds=lease_seconds)

        reap_stmt = (
            sa.update(AgentJob)
            .where(
                AgentJob.tenant_id == tenant_id,
                AgentJob.status == AgentJobStatus.RUNNING.value,
                AgentJob.lease_expires_at.is_not(None),
                AgentJob.lease_expires_at <= current,
                AgentJob.attempts >= AgentJob.max_attempts,
            )
            .values(
                status=AgentJobStatus.DEAD_LETTER.value,
                claimed_by=None,
                lease_expires_at=None,
                error_message=sa.func.coalesce(
                    AgentJob.error_message,
                    "Lease expired after exhausting max_attempts",
                ),
                updated_at=current,
            )
        )
        await self.session.execute(reap_stmt)

        eligibility = sa.or_(
            sa.and_(
                AgentJob.status == AgentJobStatus.PENDING.value,
                AgentJob.available_at <= current,
            ),
            sa.and_(
                AgentJob.status == AgentJobStatus.RUNNING.value,
                AgentJob.lease_expires_at.is_not(None),
                AgentJob.lease_expires_at <= current,
                AgentJob.attempts < AgentJob.max_attempts,
            ),
        )

        if self._is_postgres():
            select_stmt = (
                sa.select(AgentJob.id)
                .where(AgentJob.tenant_id == tenant_id, eligibility)
                .order_by(AgentJob.available_at.asc(), AgentJob.created_at.asc())
                .limit(1)
                .with_for_update(skip_locked=True)
            )
            job_id = (await self.session.execute(select_stmt)).scalar_one_or_none()
            if job_id is None:
                return None
            upd_stmt = (
                sa.update(AgentJob)
                .where(AgentJob.id == job_id, AgentJob.tenant_id == tenant_id)
                .values(
                    status=AgentJobStatus.RUNNING.value,
                    claimed_by=worker_id,
                    lease_expires_at=lease_expires,
                    attempts=AgentJob.attempts + 1,
                    updated_at=current,
                )
            )
            await self.session.execute(upd_stmt)
            await self.session.flush()
            return await self.get(job_id, tenant_id, populate_existing=True)

        for _ in range(3):
            select_stmt = (
                sa.select(AgentJob.id)
                .where(AgentJob.tenant_id == tenant_id, eligibility)
                .order_by(AgentJob.available_at.asc(), AgentJob.created_at.asc())
                .limit(1)
            )
            job_id = (await self.session.execute(select_stmt)).scalar_one_or_none()
            if job_id is None:
                return None
            upd_stmt = (
                sa.update(AgentJob)
                .where(AgentJob.id == job_id, AgentJob.tenant_id == tenant_id, eligibility)
                .values(
                    status=AgentJobStatus.RUNNING.value,
                    claimed_by=worker_id,
                    lease_expires_at=lease_expires,
                    attempts=AgentJob.attempts + 1,
                    updated_at=current,
                )
            )
            res = await self.session.execute(upd_stmt)
            if isinstance(res, CursorResult) and res.rowcount == 1:
                await self.session.flush()
                return await self.get(job_id, tenant_id, populate_existing=True)
        return None

    async def _lease_checked_update(
        self,
        job_id: str,
        tenant_id: str,
        worker_id: str,
        current: datetime,
        values: dict[str, Any],
        *,
        extra_where: tuple[Any, ...] = (),
    ) -> AgentJob:
        stmt = (
            sa.update(AgentJob)
            .where(
                AgentJob.id == job_id,
                AgentJob.tenant_id == tenant_id,
                AgentJob.status == AgentJobStatus.RUNNING.value,
                AgentJob.claimed_by == worker_id,
                AgentJob.lease_expires_at.is_not(None),
                AgentJob.lease_expires_at > current,
                *extra_where,
            )
            .values(**values, updated_at=current)
        )
        res = await self.session.execute(stmt)
        if isinstance(res, CursorResult) and res.rowcount == 1:
            await self.session.flush()
            refreshed = await self.get(job_id, tenant_id, populate_existing=True)
            if refreshed is None:
                raise GuardrailError(
                    ErrorCode.NOT_FOUND,
                    f"Job {job_id} vanished after update",
                    status_code=500,
                )
            return refreshed

        existing = await self.get(job_id, tenant_id, populate_existing=True)
        if existing is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND,
                f"Job {job_id} not found for tenant {tenant_id}",
                status_code=404,
            )
        raise GuardrailError(
            ErrorCode.CONFLICT,
            f"Worker {worker_id} lost lease for job {job_id} (status={existing.status})",
            status_code=409,
        )

    async def heartbeat(
        self,
        job_id: str,
        tenant_id: str,
        worker_id: str,
        *,
        lease_seconds: int = 120,
        now: datetime | None = None,
    ) -> AgentJob:
        """Extend the active lease for a running job held by worker_id."""
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        current = _utc_now(now)
        return await self._lease_checked_update(
            job_id,
            tenant_id,
            worker_id,
            current,
            {"lease_expires_at": current + timedelta(seconds=lease_seconds)},
        )

    async def mark_awaiting_approval(
        self,
        job_id: str,
        tenant_id: str,
        worker_id: str,
        *,
        thread_id: str,
        pending_approval_id: str,
        result_json: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> AgentJob:
        """Transition a running job to awaiting_approval linked to pending_approval_id."""
        current = _utc_now(now)
        values: dict[str, Any] = {
            "status": AgentJobStatus.AWAITING_APPROVAL.value,
            "thread_id": thread_id,
            "approval_id": pending_approval_id,
            "claimed_by": None,
            "lease_expires_at": None,
        }
        if result_json is not None:
            values["result_json"] = result_json
        return await self._lease_checked_update(
            job_id,
            tenant_id,
            worker_id,
            current,
            values,
        )

    async def complete(
        self,
        job_id: str,
        tenant_id: str,
        worker_id: str,
        *,
        result_json: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> AgentJob:
        """Mark a running job completed and clear its worker lease."""
        current = _utc_now(now)
        values: dict[str, Any] = {
            "status": AgentJobStatus.COMPLETED.value,
            "error_message": None,
            "claimed_by": None,
            "lease_expires_at": None,
        }
        if result_json is not None:
            values["result_json"] = result_json
        return await self._lease_checked_update(
            job_id,
            tenant_id,
            worker_id,
            current,
            values,
        )

    async def fail(
        self,
        job_id: str,
        tenant_id: str,
        worker_id: str,
        *,
        error_message: str,
        base_backoff_seconds: int = 5,
        now: datetime | None = None,
    ) -> AgentJob:
        """Record a job execution failure, retrying with backoff or dead-lettering."""
        current = _utc_now(now)
        existing = await self.get(job_id, tenant_id, populate_existing=True)
        if existing is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND,
                f"Job {job_id} not found for tenant {tenant_id}",
                status_code=404,
            )
        redacted_err, _ = redact_value(error_message)
        safe_err = str(redacted_err)[:MAX_ERROR_MSG_LEN]
        exhausted = existing.attempts >= existing.max_attempts
        next_status = (
            AgentJobStatus.DEAD_LETTER.value if exhausted else AgentJobStatus.PENDING.value
        )
        backoff = min(300, base_backoff_seconds * (2 ** max(0, existing.attempts - 1)))
        next_available = current if exhausted else current + timedelta(seconds=backoff)

        return await self._lease_checked_update(
            job_id,
            tenant_id,
            worker_id,
            current,
            {
                "status": next_status,
                "claimed_by": None,
                "lease_expires_at": None,
                "error_message": safe_err,
                "available_at": next_available,
            },
            extra_where=(AgentJob.attempts == existing.attempts,),
        )

    async def mark_superseded_by_resume(
        self,
        job_id: str,
        tenant_id: str,
        resume_job_id: str,
        approval_decision: str,
        now: datetime | None = None,
    ) -> None:
        """Mark an awaiting_approval job as completed once superseded by a resume job."""
        current = _utc_now(now)
        existing = await self.get(job_id, tenant_id, populate_existing=True)
        if existing is None:
            return
        merged_result = dict(existing.result_json) if isinstance(existing.result_json, dict) else {}
        merged_result["superseded_by_resume_job_id"] = resume_job_id
        stmt = (
            sa.update(AgentJob)
            .where(
                AgentJob.id == job_id,
                AgentJob.tenant_id == tenant_id,
                AgentJob.status == AgentJobStatus.AWAITING_APPROVAL.value,
            )
            .values(
                status=AgentJobStatus.COMPLETED.value,
                approval_decision=approval_decision,
                result_json=merged_result,
                updated_at=current,
            )
        )
        await self.session.execute(stmt)
        await self.session.flush()

    async def reap_stale_running_jobs(
        self,
        now: datetime | None = None,
        tenant_id: str | None = None,
        base_backoff_seconds: int = 5,
    ) -> tuple[int, int]:
        """Reap expired running job leases into pending retries or dead_letter."""
        current = _utc_now(now)

        dead_stmt = (
            sa.update(AgentJob)
            .where(
                AgentJob.status == AgentJobStatus.RUNNING.value,
                AgentJob.lease_expires_at.is_not(None),
                AgentJob.lease_expires_at <= current,
                AgentJob.attempts >= AgentJob.max_attempts,
            )
            .values(
                status=AgentJobStatus.DEAD_LETTER.value,
                claimed_by=None,
                lease_expires_at=None,
                error_message=sa.func.coalesce(
                    AgentJob.error_message,
                    "Lease expired after exhausting max_attempts",
                ),
                updated_at=current,
            )
        )
        if tenant_id is not None:
            dead_stmt = dead_stmt.where(AgentJob.tenant_id == tenant_id)
        dead_res = await self.session.execute(dead_stmt)
        dead_letter_count = (
            int(dead_res.rowcount)
            if isinstance(dead_res, CursorResult) and dead_res.rowcount is not None
            else 0
        )

        select_stmt = (
            sa.select(AgentJob)
            .where(
                AgentJob.status == AgentJobStatus.RUNNING.value,
                AgentJob.lease_expires_at.is_not(None),
                AgentJob.lease_expires_at <= current,
                AgentJob.attempts < AgentJob.max_attempts,
            )
            .order_by(AgentJob.lease_expires_at.asc(), AgentJob.created_at.asc())
            .limit(100)
        )
        if tenant_id is not None:
            select_stmt = select_stmt.where(AgentJob.tenant_id == tenant_id)
        candidates = list((await self.session.execute(select_stmt)).scalars().all())

        retried_count = 0
        for row in candidates:
            backoff = min(300, base_backoff_seconds * (2 ** max(0, row.attempts - 1)))
            retry_stmt = (
                sa.update(AgentJob)
                .where(
                    AgentJob.id == row.id,
                    AgentJob.status == AgentJobStatus.RUNNING.value,
                    AgentJob.lease_expires_at.is_not(None),
                    AgentJob.lease_expires_at <= current,
                    AgentJob.attempts == row.attempts,
                )
                .values(
                    status=AgentJobStatus.PENDING.value,
                    claimed_by=None,
                    lease_expires_at=None,
                    available_at=current + timedelta(seconds=backoff),
                    error_message=sa.func.coalesce(
                        AgentJob.error_message,
                        "Lease expired; requeued for retry",
                    ),
                    updated_at=current,
                )
            )
            retry_res = await self.session.execute(retry_stmt)
            if isinstance(retry_res, CursorResult) and retry_res.rowcount == 1:
                retried_count += 1

        await self.session.flush()
        return retried_count, dead_letter_count
