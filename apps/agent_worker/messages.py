"""Turn queued notifications into plain text for email and ServiceNow work notes."""

import re
from datetime import UTC, datetime
from typing import Any

_MAX_FIELD_CHARS = 2000
_MAX_ACTIONS = 10
_CODE_TAG_RE = re.compile(r"\[\s*/?\s*code\s*\]", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def plain(value: Any, limit: int = _MAX_FIELD_CHARS) -> str:
    """Make text from an alert or the AI safe to show.

    Attackers can influence this text. ServiceNow renders HTML between [code] tags, and mail
    programs turn web addresses into links, so both are broken on purpose.
    """
    text = _CONTROL_RE.sub(" ", str(value or ""))
    # Repeat, because removing one tag can join the halves of another.
    while (cleaned := _CODE_TAG_RE.sub("", text)) != text:
        text = cleaned
    text = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", text)
    text = re.sub(r"(?i)\bwww\.", "www[.]", text).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _line(value: Any, limit: int = 200) -> str:
    return " ".join(plain(value, limit).split())


def _action(item: Any) -> str:
    if not isinstance(item, dict):
        return _line(item, 500)
    name = _line(item.get("action")).replace("_", " ")
    details = ", ".join(
        f"{_line(key).replace('_', ' ')}: {_line(value, 500)}"
        for key, value in item.items()
        if key != "action" and value not in (None, "", [])
    )
    return " - ".join(filter(None, (name, details)))


def _incident_lines(payload: dict[str, Any]) -> list[str]:
    if not payload.get("incident_id"):
        return []
    return [
        f"Incident: {_line(payload.get('title'), 300)}",
        f"Service: {_line(payload.get('service'))} ({_line(payload.get('severity'))})",
        f"Reference: {_line(payload.get('incident_id'))}",
    ]


def report_text(kind: str, payload: dict[str, Any]) -> str:
    """Write the report for a ServiceNow work note, and for the middle of an email."""
    report = payload.get("report")
    report = report if isinstance(report, dict) else {}
    intro = (
        "The AI incident assistant finished its investigation. Check it before you act on it."
        if kind == "report"
        else "The AI incident assistant could not finish. A person needs to look at this incident."
    )
    sections = [intro, "\n".join(_incident_lines(payload))]
    for heading, key in (("Summary", "summary"), ("Likely cause", "root_cause_hypothesis")):
        if text := plain(report.get(key)):
            sections.append(f"{heading}:\n{text}")
    if isinstance(confidence := report.get("confidence"), int | float):
        sections.append(f"The assistant's own confidence: {confidence:.0%}")
    for heading, items in (
        ("Suggested actions", [_action(item) for item in report.get("recommended_actions") or []]),
        ("Runbooks used", [_line(item) for item in report.get("runbook_citations") or []]),
        ("Warnings", [_line(item, 500) for item in report.get("warnings") or []]),
    ):
        lines = [f"- {item}" for item in items if item][:_MAX_ACTIONS]
        if lines:
            sections.append("\n".join([f"{heading}:", *lines]))
    return "\n\n".join(filter(None, sections))


def email(kind: str, payload: dict[str, Any], review_url: str) -> tuple[str, str]:
    """Return the subject and body of an email."""
    title = _line(payload.get("title"), 150) or "No incident title"
    if kind != "approval":
        label = "Incident report" if kind == "report" else "Incident needs a person"
        return f"{label}: {title}", report_text(kind, payload)

    expires = datetime.fromisoformat(str(payload["expires_at"])).astimezone(UTC)
    deadline = f"{expires:%H:%M} UTC"
    sections = [
        "The AI incident assistant wants to make a change and is waiting for a person to decide.",
        "\n".join(
            [
                *_incident_lines(payload),
                f"Requested action: {_line(payload.get('tool_name'))}",
                f"Risk: {_line(payload.get('risk_level'))}",
                f"Decide before: {expires:%d %B %Y}, {deadline}. After that the request expires.",
            ]
        ),
        f"Sign in to read the full request and decide:\n{review_url}",
        "Nothing changes until someone approves it there. Replying to this email does nothing.",
    ]
    return f"Approval needed before {deadline}: {title}", "\n\n".join(sections)
