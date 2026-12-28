"""Show a reviewer what the agent had found when it asked for approval."""

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from apps.shared.contracts import ApprovalFindingsDTO, FindingDTO
from apps.shared.db.models import Approval
from apps.shared.db.repositories import AgentJobRepo, IncidentRepo

_MAX_TEXT_CHARS = 4000


def _as_lines(value: Any, indent: str = "") -> list[str]:
    """Lay out a tool result as indented text, keeping real line breaks in logs and diffs."""
    if isinstance(value, dict):
        items = [(f"{key}:", item) for key, item in value.items() if key != "_provenance"]
    elif isinstance(value, list):
        items = [("-", item) for item in value]
    else:
        return [indent + line for line in str(value).splitlines()]
    lines: list[str] = []
    for label, item in items:
        if item is None or item == "" or item == [] or item == {}:
            continue
        nested = _as_lines(item, indent + "  ")
        if isinstance(item, dict | list) or len(nested) > 1:
            lines += [indent + label, *nested]
        else:
            lines.append(f"{indent}{label} {''.join(nested).strip()}")
    return lines


def _finding(step: dict[str, Any]) -> FindingDTO:
    failed = bool(step.get("is_error"))
    text = "\n".join(_as_lines(step.get("payload") or {}))
    if failed:
        text = str(step.get("error_message") or text or "The check failed.")
    provenance = step.get("provenance")
    return FindingDTO(
        tool_name=str(step.get("tool_name") or "unknown"),
        arguments=step.get("arguments") or {},
        text=text[:_MAX_TEXT_CHARS],
        truncated=len(text) > _MAX_TEXT_CHARS,
        failed=failed,
        suspicious=isinstance(provenance, dict) and bool(provenance.get("injection_detected")),
    )


async def load_findings(session: AsyncSession, approval: Approval) -> ApprovalFindingsDTO:
    """Return the incident and the checks made before the agent paused for this approval.

    The worker saves these a moment after it creates the approval, and other agents never save
    any, so `checks` is None until they exist. Secrets were removed before they were stored.
    """
    result = ApprovalFindingsDTO(approval_id=approval.id)
    if approval.incident_id is None:
        return result
    incident = await IncidentRepo(session).get(approval.incident_id, approval.tenant_id)
    if incident is None:
        return result
    result.incident_title = incident.title
    result.incident_description = incident.description
    result.service = incident.service
    result.severity = incident.severity

    jobs = await AgentJobRepo(session).list_jobs(approval.tenant_id, incident_id=incident.id)
    for job in jobs:
        saved = job.result_json or {}
        pending = saved.get("pending_approval")
        # Match the saved request, because a later job for the same approval holds newer steps.
        if isinstance(pending, dict) and pending.get("approval_id") == approval.id:
            steps = saved.get("tool_history") or []
            result.checks = [_finding(step) for step in steps if isinstance(step, dict)]
            break
    return result
