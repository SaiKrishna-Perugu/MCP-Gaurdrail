"""Connect the agent worker to ServiceNow and email.

Run `python -m apps.agent_worker.connectors` to check the settings. It reads recent ServiceNow
incidents without importing them, and sends one test email.
"""

import asyncio
import sys
import time
from collections.abc import Callable
from typing import Any

import httpx

from apps.agent_worker import messages
from apps.agent_worker.graph_mail import GraphMailer
from apps.agent_worker.mcp_client import McpGatewayClient
from apps.agent_worker.oauth_api import ConnectorError
from apps.agent_worker.servicenow import ServiceNowClient
from apps.shared.config import GatewaySettings, get_settings
from apps.shared.connectors import EMAIL, SERVICENOW, enabled_connectors
from apps.shared.contracts import NotificationDTO
from apps.shared.telemetry import get_logger

logger = get_logger(__name__)

_IMPORT_EVERY_SECONDS = 60.0
_SEND_EVERY_SECONDS = 10.0


class Connectors:
    """Brings incidents in and sends messages out. A failure never stops the agent."""

    def __init__(
        self,
        gateway: McpGatewayClient,
        *,
        worker_id: str,
        servicenow: ServiceNowClient | None,
        mailer: GraphMailer | None,
        review_url: str,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._gateway = gateway
        self._worker_id = worker_id
        self._servicenow = servicenow
        self._mailer = mailer
        self._review_url = review_url
        self._clock = monotonic_clock
        self._next_import = self._next_send = float("-inf")
        self._imported: set[str] = set()

    @classmethod
    def from_settings(
        cls,
        settings: GatewaySettings,
        gateway: McpGatewayClient,
        *,
        worker_id: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> "Connectors | None":
        """Return None when no connector is on."""
        names = enabled_connectors(settings)
        if not names:
            return None
        servicenow, mailer = build_clients(settings, transport=transport)
        return cls(
            gateway,
            worker_id=worker_id,
            servicenow=servicenow,
            mailer=mailer,
            review_url=settings.REVIEW_PAGE_URL,
        )

    async def import_incidents(self) -> None:
        """Hand new ServiceNow incidents to the gateway, which ignores ones it already has."""
        if self._servicenow is None or self._clock() < self._next_import:
            return
        self._next_import = self._clock() + _IMPORT_EVERY_SECONDS
        try:
            alerts = await self._servicenow.recent_incidents()
        except Exception as exc:
            logger.warning("servicenow_import_failed", error=_describe(exc))
            return
        self._imported &= {alert["alert_id"] for alert in alerts}
        # Oldest first, so that incidents are investigated in the order they were raised.
        for alert in reversed(alerts):
            if alert["alert_id"] in self._imported:
                continue
            try:
                created = await self._gateway.create_servicenow_alert(alert)
            except Exception as exc:
                logger.warning(
                    "servicenow_incident_refused", alert_id=alert["alert_id"], error=_describe(exc)
                )
                continue
            self._imported.add(alert["alert_id"])
            if created:
                logger.info("servicenow_incident_imported", alert_id=alert["alert_id"])

    async def send_messages(self, *, now: bool = False) -> None:
        """Send messages that are due. The gateway plans another try for any that fail."""
        if not now and self._clock() < self._next_send:
            return
        self._next_send = self._clock() + _SEND_EVERY_SECONDS
        try:
            for item in await self._gateway.claim_notifications(worker_id=self._worker_id):
                error = await self._send(item)
                await self._gateway.finish_notification(
                    item.id, worker_id=self._worker_id, error=error
                )
        except Exception as exc:
            logger.warning("notifications_failed", error=_describe(exc))

    async def _send(self, item: NotificationDTO) -> str | None:
        try:
            if item.channel == EMAIL and self._mailer is not None:
                await self._mailer.send(*messages.email(item.kind, item.payload, self._review_url))
            elif item.channel == SERVICENOW and self._servicenow is not None:
                await self._servicenow.add_work_note(
                    str(item.payload.get("sys_id")), messages.report_text(item.kind, item.payload)
                )
            else:
                raise ConnectorError(f"The {item.channel} connector is off in the worker")
        except Exception as exc:
            error = _describe(exc)
            logger.warning(
                "notification_not_sent", notification_id=item.id, channel=item.channel, error=error
            )
            return error
        logger.info("notification_sent", notification_id=item.id, channel=item.channel)
        return None


def _describe(exc: Exception) -> str:
    """Describe a failure without message text or addresses."""
    if isinstance(exc, ConnectorError):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        return f"The gateway answered HTTP {exc.response.status_code}"
    return type(exc).__name__


def build_clients(
    settings: GatewaySettings, *, transport: httpx.AsyncBaseTransport | None = None
) -> tuple[ServiceNowClient | None, GraphMailer | None]:
    """Build the clients that CONNECTORS switches on."""
    names = enabled_connectors(settings)
    return (
        ServiceNowClient.from_settings(settings, transport=transport)
        if SERVICENOW in names
        else None,
        GraphMailer.from_settings(settings, transport=transport) if EMAIL in names else None,
    )


async def check(
    settings: GatewaySettings, *, transport: httpx.AsyncBaseTransport | None = None
) -> bool:
    """Try each connector and print what happened."""
    try:
        servicenow, mailer = build_clients(settings, transport=transport)
    except ValueError as exc:
        print(f"Settings: {exc}")
        return False
    if servicenow is None and mailer is None:
        print("CONNECTORS is empty, so there is nothing to check.")
        return False

    ok = True
    if servicenow is not None:
        try:
            found: list[dict[str, Any]] = await servicenow.recent_incidents()
            print(f"ServiceNow: signed in. {len(found)} recent incident(s) match the filter.")
        except ConnectorError as exc:
            print(f"ServiceNow: failed. {exc}")
            ok = False
    if mailer is not None:
        try:
            await mailer.send(
                "Test email from the incident assistant",
                "Email is set up. No incident is behind this message.",
            )
            print("Email: Microsoft accepted a test message. Check that it arrived.")
        except ConnectorError as exc:
            print(f"Email: failed. {exc}")
            ok = False
    return ok


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(check(get_settings())) else 1)
