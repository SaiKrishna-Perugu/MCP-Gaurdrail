"""Send plain-text email from one mailbox with Microsoft Graph."""

import re
from urllib.parse import quote

import httpx

from apps.agent_worker.oauth_api import OAuthApi, TokenSource, client_credentials, required
from apps.agent_worker.outlook_account import OutlookSignIn
from apps.shared.config import GatewaySettings

_ADDRESS_RE = re.compile(r"[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[^@\s,;<>\"]+")
_TENANT_RE = re.compile(r"[A-Za-z0-9.-]+")
_MAX_RECIPIENTS = 20


class GraphMailer:
    """Sends as a work mailbox with an app secret, or as a signed-in Outlook.com account."""

    def __init__(
        self, api: OAuthApi, *, sender: str, recipients: list[str], personal: bool = False
    ) -> None:
        if not recipients or len(recipients) > _MAX_RECIPIENTS:
            raise ValueError(f"EMAIL_RECIPIENTS must list 1 to {_MAX_RECIPIENTS} addresses")
        for address in (sender, *recipients):
            if not _ADDRESS_RE.fullmatch(address):
                raise ValueError("GRAPH_SENDER and EMAIL_RECIPIENTS must be email addresses")
        self._api = api
        mailbox = "me" if personal else f"users/{quote(sender, safe='@')}"
        self._path = f"/v1.0/{mailbox}/sendMail"
        self._recipients = [{"emailAddress": {"address": item}} for item in recipients]

    @classmethod
    def from_settings(
        cls, settings: GatewaySettings, *, transport: httpx.AsyncBaseTransport | None = None
    ) -> "GraphMailer":
        """Build the sender, or explain which setting is missing."""
        client_id = required(settings.GRAPH_CLIENT_ID, "GRAPH_CLIENT_ID")
        personal = settings.GRAPH_PERSONAL_ACCOUNT
        tokens: TokenSource
        if personal:
            tokens = OutlookSignIn(client_id, transport=transport)
        else:
            tenant = required(settings.GRAPH_TENANT_ID, "GRAPH_TENANT_ID")
            if not _TENANT_RE.fullmatch(tenant):
                raise ValueError("GRAPH_TENANT_ID must be a tenant ID or domain name")
            tokens = client_credentials(
                client_id=client_id,
                client_secret=required(settings.GRAPH_CLIENT_SECRET, "GRAPH_CLIENT_SECRET"),
                token_url=f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
                scope="https://graph.microsoft.com/.default",
                transport=transport,
            )
        return cls(
            OAuthApi(
                "Microsoft Graph",
                base_url="https://graph.microsoft.com",
                tokens=tokens,
                transport=transport,
            ),
            personal=personal,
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
