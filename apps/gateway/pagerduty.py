"""Translate signed PagerDuty V3 webhooks into gateway alerts."""

import hashlib
import hmac
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from apps.shared.config import GatewaySettings
from apps.shared.contracts import MAX_DESCRIPTION_LEN, MAX_SERVICE_LEN, MAX_TITLE_LEN

TRIGGERED = "incident.triggered"
_MIN_SECRET_LEN = 16
_SERVICE_PATTERN = r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$"
_PRIORITY_RE = re.compile(r"^(?:P|SEV)[- ]?([1-5])\b", re.IGNORECASE)

Severity = Literal["sev1", "sev2", "sev3", "sev4"]
_BY_PRIORITY: dict[str, Severity] = {
    "1": "sev1",
    "2": "sev2",
    "3": "sev3",
    "4": "sev4",
    "5": "sev4",
}


class ServiceTarget(BaseModel):
    """What a PagerDuty service is called in the logs, and where its code lives."""

    model_config = ConfigDict(extra="forbid")

    service: str = Field(min_length=1, max_length=MAX_SERVICE_LEN, pattern=_SERVICE_PATTERN)
    repo: str | None = Field(default=None, max_length=256, pattern=r"^[\w.-]+/[\w.-]+$")


class _Reference(BaseModel):
    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9]+$")
    summary: str | None = None


class _Priority(BaseModel):
    summary: str | None = None


class _Incident(BaseModel):
    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9]+$")
    number: int | None = None
    title: str | None = None
    html_url: str | None = None
    urgency: str | None = None
    priority: _Priority | None = None
    service: _Reference


class _Event(BaseModel):
    event_type: str = Field(min_length=1, max_length=128)
    data: Any = None


class _Envelope(BaseModel):
    event: _Event


def _severity(incident: _Incident) -> Severity:
    """Use the priority the team set, and fall back to urgency when there is none."""
    match = _PRIORITY_RE.match((incident.priority and incident.priority.summary) or "")
    if match:
        return _BY_PRIORITY[match.group(1)]
    return "sev2" if incident.urgency == "high" else "sev3"


class PagerDutyReceiver:
    """Checks PagerDuty's signature and builds the gateway's own alert format."""

    def __init__(
        self, *, secret: str, services: dict[str, ServiceTarget], tenant_id: str = "default"
    ) -> None:
        self._secret = secret.encode("utf-8")
        self._services = services
        self.tenant_id = tenant_id

    @classmethod
    def from_settings(cls, settings: GatewaySettings) -> "PagerDutyReceiver | None":
        """Return None when no signing secret is set, which keeps the receiver off."""
        secret = (settings.PAGERDUTY_WEBHOOK_SECRET or "").strip()
        if not secret:
            return None
        if len(secret) < _MIN_SECRET_LEN:
            raise ValueError(
                f"PAGERDUTY_WEBHOOK_SECRET must have at least {_MIN_SECRET_LEN} characters"
            )
        try:
            services = TypeAdapter(dict[str, ServiceTarget]).validate_json(
                (settings.PAGERDUTY_SERVICES_JSON or "").strip() or "{}"
            )
        except ValidationError as exc:
            raise ValueError(f"PAGERDUTY_SERVICES_JSON is not valid: {exc}") from exc
        return cls(secret=secret, services=services, tenant_id=settings.PAGERDUTY_TENANT_ID)

    def is_signed(self, raw_body: bytes, header: str | None) -> bool:
        """Accept any matching v1 signature: PagerDuty sends two while a secret is rotated."""
        expected = b"v1=" + hmac.new(self._secret, raw_body, hashlib.sha256).hexdigest().encode()
        # Compare every entry as bytes: compare_digest rejects non-ASCII text.
        matches = [
            hmac.compare_digest(expected, item.strip().encode("utf-8"))
            for item in (header or "").split(",")
        ]
        return any(matches)

    def to_alert(self, raw_body: bytes) -> tuple[str, dict[str, Any] | None]:
        """Return the event type, plus alert fields when it is a newly triggered incident."""
        event = _Envelope.model_validate_json(raw_body).event
        if event.event_type != TRIGGERED:
            return event.event_type, None

        incident = _Incident.model_validate(event.data)
        name = (incident.service.summary or "").replace("\x00", "") or incident.service.id
        target = self._services.get(incident.service.id)
        if target is None:
            slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:MAX_SERVICE_LEN]
            target = ServiceTarget(service=slug.strip("-") or incident.service.id)

        label = f"PagerDuty incident #{incident.number or incident.id}"
        # PostgreSQL cannot store NUL characters.
        title = (incident.title or "").replace("\x00", "").strip() or label
        description = f"{label} on {name}: {title}"
        # The link goes last, so keep room for it when the title is long.
        link = (incident.html_url or "").replace("\x00", "")
        link = f"\n{link}" if 0 < len(link) <= 512 else ""
        return event.event_type, {
            "alert_id": f"pagerduty:{incident.id}",
            "service": target.service,
            "severity": _severity(incident),
            "title": title[:MAX_TITLE_LEN],
            "description": description[: MAX_DESCRIPTION_LEN - len(link)] + link,
            "repo": target.repo,
        }
