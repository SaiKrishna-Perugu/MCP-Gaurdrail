"""Send plain-text email from one mailbox with Microsoft Graph."""

import re
from urllib.parse import quote

import httpx

from apps.agent_worker.oauth_api import OAuthApi, required
from apps.shared.config import GatewaySettings

_ADDRESS_RE = re.compile(r"[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[^@\s,;<>\"]+")
_TENANT_RE = re.compile(r"[A-Za-z0-9.-]+")
_MAX_RECIPIENTS = 20


class GraphMailer:
    """Sends mail as the application itself, so nobody has to be signed in."""

    def __init__(self, api: OAuthApi, *, sender: str, recipients: list[str]) -> None:
        if not recipients or len(recipients) > _MAX_RECIPIENTS:
            raise ValueError(f"EMAIL_RECIPIENTS must list 1 to {_MAX_RECIPIENTS} addresses")
        for address in (sender, *recipients):
            if not _ADDRESS_RE.fullmatch(address):
                raise ValueError("GRAPH_SENDER and EMAIL_RECIPIENTS must be email addresses")
        self._api = api
        self._path = f"/v1.0/users/{quote(sender, safe='@')}/sendMail"
        self._recipients = [{"emailAddress": {"address": item}} for item in recipients]

    @classmethod
    def from_settings(
        cls, settings: GatewaySettings, *, transport: httpx.AsyncBaseTransport | None = None
    ) -> "GraphMailer":
        """Build the sender, or explain which setting is missing."""
        tenant = required(settings.GRAPH_TENANT_ID, "GRAPH_TENANT_ID")
        if not _TENANT_RE.fullmatch(tenant):
            raise ValueError("GRAPH_TENANT_ID must be a tenant ID or domain name")
        return cls(
            OAuthApi(
                "Microsoft Graph",
                base_url="https://graph.microsoft.com",
                token_url=f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
                client_id=required(settings.GRAPH_CLIENT_ID, "GRAPH_CLIENT_ID"),
                client_secret=required(settings.GRAPH_CLIENT_SECRET, "GRAPH_CLIENT_SECRET"),
                scope="https://graph.microsoft.com/.default",
                transport=transport,
            ),
            sender=required(settings.GRAPH_SENDER, "GRAPH_SENDER"),
            recipients=[
                item.strip() for item in settings.EMAIL_RECIPIENTS.split(",") if item.strip()
            ],
        )

    async def send(self, subject: str, text: str) -> None:
        """Hand one message to Microsoft. Acceptance does not prove delivery."""
        await self._api.request(
            "POST",
            self._path,
            body={
                "message": {
                    "subject": subject,
                    "body": {"contentType": "Text", "content": text},
                    "toRecipients": self._recipients,
                },
                "saveToSentItems": False,
            },
        )
