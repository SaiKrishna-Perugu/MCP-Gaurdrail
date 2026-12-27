"""Record suspicious text in the audit log and show it to the people who approve writes."""

from collections.abc import Collection
from datetime import datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncSession

from apps.gateway.metrics import GatewayMetrics
from apps.shared.contracts import InjectionWarning
from apps.shared.db.models import AuditEvent
from apps.shared.db.repositories import AuditRepo
from apps.shared.injection import InjectionScanResult

_EVENT_TYPE = "injection_signal"


async def record_injection_signal(
    session: AsyncSession,
    metrics: GatewayMetrics,
    scan: InjectionScanResult,
    *,
    tenant_id: str,
    actor_sub: str,
    correlation_id: str,
    incident_id: str | None,
    now: datetime,
    tool_name: str | None = None,
    args_hash: str | None = None,
    policy_rule_id: str | None = None,
) -> None:
    """Audit and count a suspicious scan result. Clean results are ignored."""
    if not scan.suspicious:
        return
    for pattern in scan.matched_patterns:
        metrics.injection_signals_total.labels(source=scan.source, pattern=pattern).inc()
    await AuditRepo(session).append_event(
        tenant_id=tenant_id,
        event_type=_EVENT_TYPE,
        actor_sub=actor_sub,
        correlation_id=correlation_id,
        tool_name=tool_name,
        args_hash=args_hash,
        decision="flagged",
        policy_rule_id=policy_rule_id,
        payload={
            "incident_id": incident_id,
            "source": scan.source,
            "matched_patterns": scan.matched_patterns,
            "risk_score": scan.risk_score,
            "classifier_score": scan.classifier_score,
            "delimiters_neutralized": scan.delimiters_neutralized,
        },
        now=now,
    )


async def load_injection_warnings(
    session: AsyncSession, tenant_id: str, incident_ids: Collection[str | None]
) -> dict[str, list[InjectionWarning]]:
    """Return the suspicious sources seen in each incident, one entry per source."""
    wanted = sorted({item for item in incident_ids if item})
    if not wanted:
        return {}
    incident_id = sa.type_coerce(AuditEvent.payload_redacted, sa.JSON)["incident_id"].as_string()
    rows = await session.scalars(
        sa.select(AuditEvent.payload_redacted)
        .where(
            AuditEvent.tenant_id == tenant_id,
            AuditEvent.event_type == _EVENT_TYPE,
            incident_id.in_(wanted),
        )
        .order_by(AuditEvent.seq)
    )
    merged: dict[str, dict[str, InjectionWarning]] = {}
    for payload in rows:
        _merge(merged.setdefault(str(payload["incident_id"]), {}), payload)
    return {key: list(by_source.values()) for key, by_source in merged.items()}


def _merge(by_source: dict[str, InjectionWarning], payload: dict[str, Any]) -> None:
    source = str(payload.get("source") or "unknown")
    warning = by_source.setdefault(source, InjectionWarning(source=source))
    warning.risk_score = max(warning.risk_score, float(payload.get("risk_score") or 0.0))
    for pattern in payload.get("matched_patterns") or []:
        if pattern not in warning.patterns:
            warning.patterns.append(pattern)
