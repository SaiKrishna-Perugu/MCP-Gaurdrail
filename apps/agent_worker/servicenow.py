"""Read new incidents from ServiceNow and write work notes back to them."""

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from apps.agent_worker.oauth_api import ConnectorError, OAuthApi, client_credentials, required
from apps.shared.config import GatewaySettings
from apps.shared.connectors import SERVICENOW_ALERT_PREFIX
from apps.shared.contracts import MAX_DESCRIPTION_LEN, MAX_TITLE_LEN
from apps.shared.service_map import ServiceTarget, parse_service_map, unlisted_service
from apps.shared.telemetry import get_logger

logger = get_logger(__name__)

_TABLE = "/api/now/table/incident"
_FIELDS = (
    "sys_id,number,short_description,description,priority,business_service,cmdb_ci,sys_created_on"
)
_PAGE_SIZE = 200
_SYS_ID_RE = re.compile(r"[0-9a-f]{32}")
_SEVERITY = {"1": "sev1", "2": "sev2", "3": "sev3", "4": "sev4", "5": "sev4"}
_CLOCK_TOLERANCE = timedelta(minutes=5)


def _text(record: dict[str, Any], field: str, *, shown: bool = True) -> str:
    """Read a field as people see it, or its stored value when shown is False."""
    cell = record.get(field)
    if isinstance(cell, dict):
        cell = cell.get("display_value" if shown else "value")
    # PostgreSQL cannot store NUL characters.
    return str(cell or "").replace("\x00", "").strip()


class ServiceNowClient:
    """Calls the ServiceNow Table API as an integration user."""

    def __init__(
        self,
        api: OAuthApi,
        *,
        query: str,
        services: dict[str, ServiceTarget],
        lookback_minutes: int,
        utc_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        # "^NQ" starts a separate query, which would get around the time limit below.
        if "^NQ" in query.upper():
            raise ValueError("SERVICENOW_QUERY must not contain ^NQ")
        self._api = api
        self._query = query.strip().strip("^")
        self._services = {name.casefold(): target for name, target in services.items()}
        self._lookback = timedelta(minutes=lookback_minutes)
        self._clock = utc_clock

    @classmethod
    def from_settings(
        cls, settings: GatewaySettings, *, transport: httpx.AsyncBaseTransport | None = None
    ) -> "ServiceNowClient":
        """Build the client, or explain which setting is missing."""
        base_url = required(settings.SERVICENOW_INSTANCE_URL, "SERVICENOW_INSTANCE_URL").rstrip("/")
        return cls(
            OAuthApi(
                "ServiceNow",
                base_url=base_url,
                tokens=client_credentials(
                    token_url=f"{base_url}/oauth_token.do",
                    client_id=required(settings.SERVICENOW_CLIENT_ID, "SERVICENOW_CLIENT_ID"),
                    client_secret=required(
                        settings.SERVICENOW_CLIENT_SECRET, "SERVICENOW_CLIENT_SECRET"
                    ),
                    transport=transport,
                ),
                transport=transport,
            ),
            query=settings.SERVICENOW_QUERY,
            services=parse_service_map(
                settings.SERVICENOW_SERVICES_JSON, "SERVICENOW_SERVICES_JSON"
            ),
            lookback_minutes=settings.SERVICENOW_LOOKBACK_MINUTES,
        )

    async def recent_incidents(self) -> list[dict[str, Any]]:
        """Return incidents created recently, newest first, as gateway alerts."""
        minutes = int(self._lookback.total_seconds() // 60)
        parts = [self._query, f"sys_created_onRELATIVEGT@minute@ago@{minutes}"]
        reply = await self._api.request(
            "GET",
            _TABLE,
            params={
                "sysparm_query": "^".join(filter(None, parts)) + "^ORDERBYDESCsys_created_on",
                "sysparm_fields": _FIELDS,
                "sysparm_display_value": "all",
                "sysparm_exclude_reference_link": "true",
                "sysparm_limit": str(_PAGE_SIZE),
            },
        )
        try:
            records = json.loads(reply)["result"]
        except (ValueError, KeyError, TypeError):
            records = None
        if not isinstance(records, list):
            raise ConnectorError(
                "ServiceNow did not send a list of incidents. "
                "A sleeping developer instance does this until you wake it up."
            )
        if len(records) == _PAGE_SIZE:
            logger.warning("servicenow_page_full", limit=_PAGE_SIZE)
        alerts = [self._to_alert(item) for item in records if isinstance(item, dict)]
        return [alert for alert in alerts if alert is not None]

    def _to_alert(self, record: dict[str, Any]) -> dict[str, Any] | None:
        sys_id = _text(record, "sys_id", shown=False)
        if not _SYS_ID_RE.fullmatch(sys_id):
            return None
        # ServiceNow can ignore a query that it does not understand and return every incident.
        try:
            created = datetime.strptime(
                _text(record, "sys_created_on", shown=False), "%Y-%m-%d %H:%M:%S"
            ).replace(tzinfo=UTC)
        except ValueError:
            return None
        if created < self._clock() - self._lookback - _CLOCK_TOLERANCE:
            return None

        number = _text(record, "number") or sys_id
        summary = _text(record, "short_description") or "No short description"
        affected = _text(record, "business_service") or _text(record, "cmdb_ci")
        target = self._services.get(affected.casefold()) or unlisted_service(affected, "unknown")
        details = _text(record, "description")
        description = f"ServiceNow incident {number} on {affected or 'an unknown service'}: "
        return {
            "alert_id": f"{SERVICENOW_ALERT_PREFIX}{sys_id}",
            "service": target.service,
            "severity": _SEVERITY.get(_text(record, "priority", shown=False), "sev3"),
            "title": f"{number}: {summary}"[:MAX_TITLE_LEN],
            "description": f"{description}{summary}\n{details}".strip()[:MAX_DESCRIPTION_LEN],
            "repo": target.repo,
        }

    async def add_work_note(self, sys_id: str, text: str) -> None:
        """Add an internal note. The incident's other fields are left alone."""
        if not _SYS_ID_RE.fullmatch(sys_id):
            raise ConnectorError("The ServiceNow record ID is not valid")
        await self._api.request(
            "PATCH",
            f"{_TABLE}/{sys_id}",
            params={"sysparm_fields": "sys_id"},
            body={"work_notes": text},
        )
