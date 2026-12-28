"""Queue messages for ServiceNow and email. The agent worker sends them.

The gateway has no internet access on Google Cloud, so it only stores each message in the
same transaction as the event it describes. The worker claims it, sends it, and reports back.
"""

import uuid
from datetime import datetime, timedelta
from typing import Any, Literal, cast

import sqlalchemy as sa
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from apps.shared.connectors import (
    EMAIL,
    SERVICENOW,
    SERVICENOW_ALERT_ID_RE,
    SERVICENOW_ALERT_PREFIX,
)
from apps.shared.contracts import MAX_ERROR_MSG_LEN, AgentJobStatus, ErrorCode, GuardrailError
from apps.shared.db.models import AgentJob, Approval, Incident, Notification
from apps.shared.redaction import redact_value

# Eight tries spread over about two hours, the longest a Microsoft permission change takes.
MAX_ATTEMPTS = 8
_FIRST_RETRY_SECONDS = 60
_LEASE = timedelta(minutes=5)
_REPORT_LIFETIME = timedelta(hours=24)

Kind = Literal["approval", "report", "needs_person"]


def _add(
    session: AsyncSession,
    *,
    tenant_id: str,
    incident_id: str | None,
    channel: str,
    kind: Kind,
    source_id: str,
    payload: dict[str, Any],
    now: datetime,
    expires_at: datetime,
) -> None:
    session.add(
        Notification(
            id=f"ntf_{uuid.uuid4().hex[:24]}",
            tenant_id=tenant_id,
            incident_id=incident_id,
            channel=channel,
            kind=kind,
            dedupe_key=f"{channel}:{kind}:{source_id}",
            payload_json=payload,
            status="pending",
            attempts=0,
            available_at=now,
            expires_at=expires_at,
            created_at=now,
            updated_at=now,
        )
    )


def _incident_fields(incident: Incident | None) -> dict[str, Any]:
    if incident is None:
        return {}
    return {
        "incident_id": incident.id,
        "title": incident.title,
        "service": incident.service,
        "severity": incident.severity,
    }


def _redacted(payload: dict[str, Any]) -> dict[str, Any]:
    return cast(dict[str, Any], redact_value(payload)[0])


async def queue_approval_email(
    session: AsyncSession, connectors: frozenset[str], approval: Approval, *, now: datetime
) -> None:
    """Tell people that a request is waiting for their decision."""
    if EMAIL not in connectors:
        return
    incident = await session.get(Incident, approval.incident_id) if approval.incident_id else None
    payload = _incident_fields(incident) | {
        "tool_name": approval.tool_name,
        "risk_level": approval.risk_level,
        "expires_at": approval.expires_at.isoformat(),
    }
    _add(
        session,
        tenant_id=approval.tenant_id,
        incident_id=incident.id if incident is not None else None,
        channel=EMAIL,
        kind="approval",
        source_id=approval.id,
        payload=_redacted(payload),
        now=now,
        expires_at=approval.expires_at,
    )


async def queue_outcome(
    session: AsyncSession,
    connectors: frozenset[str],
    job: AgentJob,
    *,
    kind: Literal["report", "needs_person"],
    now: datetime,
) -> None:
    """Send the finished report, or say that the agent could not finish."""
    if not connectors:
        return
    incident = await session.get(Incident, job.incident_id)
    if incident is None:
        return
    payload = _redacted(_incident_fields(incident) | {"report": incident.triage_report})

    targets: list[tuple[str, dict[str, Any]]] = []
    if EMAIL in connectors:
        targets.append((EMAIL, payload))
    if SERVICENOW in connectors:
        sys_id = await _servicenow_sys_id(session, job)
        if sys_id is not None:
            targets.append((SERVICENOW, payload | {"sys_id": sys_id}))
    for channel, body in targets:
        _add(
            session,
            tenant_id=job.tenant_id,
            incident_id=incident.id,
            channel=channel,
            kind=kind,
            source_id=job.id,
            payload=body,
            now=now,
            expires_at=now + _REPORT_LIFETIME,
        )


async def queue_abandoned_jobs(
    session: AsyncSession, connectors: frozenset[str], tenant_id: str, *, now: datetime
) -> None:
    """Report jobs that were given up on, whether the agent failed or its worker crashed."""
    reported = sa.exists().where(
        Notification.tenant_id == tenant_id,
        Notification.dedupe_key.in_(
            [sa.literal(f"{channel}:needs_person:") + AgentJob.id for channel in connectors]
        ),
    )
    jobs = await session.scalars(
        sa.select(AgentJob)
        .where(
            AgentJob.tenant_id == tenant_id,
            AgentJob.status == AgentJobStatus.DEAD_LETTER.value,
            AgentJob.updated_at > now - _REPORT_LIFETIME,
            ~reported,
        )
        .order_by(AgentJob.updated_at.desc())
        .limit(50)
    )
    for job in jobs.all():
        await queue_outcome(session, connectors, job, kind="needs_person", now=now)
    await session.flush()


async def _servicenow_sys_id(session: AsyncSession, job: AgentJob) -> str | None:
    """Find the ServiceNow record behind an incident, from the alert that created it."""
    alert_key = await session.scalar(
        sa.select(AgentJob.dedupe_key)
        .where(
            AgentJob.tenant_id == job.tenant_id,
            AgentJob.incident_id == job.incident_id,
            AgentJob.dedupe_key.startswith(f"alert:{SERVICENOW_ALERT_PREFIX}"),
        )
        .limit(1)
    )
    alert_id = (alert_key or "").removeprefix("alert:")
    if not SERVICENOW_ALERT_ID_RE.fullmatch(alert_id):
        return None
    return alert_id.removeprefix(SERVICENOW_ALERT_PREFIX)


async def claim_notifications(
    session: AsyncSession, tenant_id: str, claimed_by: str, *, limit: int, now: datetime
) -> list[Notification]:
    """Reserve messages that are due, including any whose sender stopped without reporting."""
    unsent = Notification.status.in_(("pending", "sending"))
    await session.execute(
        sa.update(Notification)
        .where(Notification.tenant_id == tenant_id, unsent, Notification.expires_at <= now)
        .values(status="expired", claimed_by=None, updated_at=now)
    )
    await session.execute(
        sa.update(Notification)
        .where(
            Notification.tenant_id == tenant_id,
            Notification.status == "sending",
            Notification.available_at <= now,
            Notification.attempts >= MAX_ATTEMPTS,
        )
        .values(status="failed", claimed_by=None, updated_at=now)
    )
    due = await session.execute(
        sa.select(Notification.id, Notification.attempts)
        .where(Notification.tenant_id == tenant_id, unsent, Notification.available_at <= now)
        .order_by(Notification.available_at)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    claimed: list[str] = []
    for notification_id, attempts in due.all():
        result = await session.execute(
            sa.update(Notification)
            .where(Notification.id == notification_id, Notification.attempts == attempts, unsent)
            .values(
                status="sending",
                attempts=attempts + 1,
                claimed_by=claimed_by,
                # While a message is being sent, this is when another worker may take it over.
                available_at=now + _LEASE,
                updated_at=now,
            )
        )
        if cast(CursorResult[Any], result).rowcount == 1:
            claimed.append(notification_id)
    if not claimed:
        return []
    rows = await session.scalars(
        sa.select(Notification)
        .where(Notification.id.in_(claimed))
        .order_by(Notification.created_at)
        .execution_options(populate_existing=True)
    )
    return list(rows)


async def finish_notification(
    session: AsyncSession,
    tenant_id: str,
    notification_id: str,
    claimed_by: str,
    *,
    error: str | None,
    now: datetime,
) -> Notification:
    """Record that a message was sent, or plan the next try."""
    item = await session.scalar(
        sa.select(Notification)
        .where(
            Notification.id == notification_id,
            Notification.tenant_id == tenant_id,
            Notification.status == "sending",
            Notification.claimed_by == claimed_by,
        )
        .with_for_update()
    )
    if item is None:
        raise GuardrailError(
            ErrorCode.CONFLICT,
            f"Notification '{notification_id}' is not being sent by this worker",
            status_code=409,
        )
    item.claimed_by = None
    item.updated_at = now
    if error is None:
        item.status = "sent"
        item.last_error = None
    else:
        item.status = "failed" if item.attempts >= MAX_ATTEMPTS else "pending"
        item.last_error = str(redact_value(error)[0])[:MAX_ERROR_MSG_LEN]
        item.available_at = now + timedelta(seconds=_FIRST_RETRY_SECONDS * 2 ** (item.attempts - 1))
    await session.flush()
    return item
