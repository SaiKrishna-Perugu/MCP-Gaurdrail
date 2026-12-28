"""ServiceNow and email, from a new ServiceNow incident to the report written back."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
import sqlalchemy as sa

from apps.agent_worker import (
    AgentWorkerDaemon,
    McpGatewayClient,
    ResilientLLMRouter,
    ScriptedAdversarialSimulatorAdapter,
    TriageAgentWorker,
)
from apps.agent_worker.connectors import Connectors, check
from apps.gateway.auth import load_workload_clients
from apps.shared.config import GatewaySettings
from apps.shared.connectors import enabled_connectors
from apps.shared.db.models import AgentJob, Notification
from tests.conftest import TEST_JWT_SECRET, GatewayTestEnv, build_gateway_test_env

SYS_ID = "9d385017c611228701d22104cc95c371"
SERVICENOW_SECRET = "servicenow-client-secret-for-tests"
GRAPH_SECRET = "graph-client-secret-for-tests"


def _settings(**overrides: Any) -> GatewaySettings:
    values: dict[str, Any] = {
        "ENVIRONMENT": "test",
        "JWT_SECRET": TEST_JWT_SECRET,
        "REAPER_ENABLED": False,
        "DOWNSTREAM_REDISCOVERY_INTERVAL_SECONDS": 0.0,
        "CONNECTORS": "servicenow,email",
        "SERVICENOW_INSTANCE_URL": "https://acme.service-now.com/",
        "SERVICENOW_CLIENT_ID": "sn-client",
        "SERVICENOW_CLIENT_SECRET": SERVICENOW_SECRET,
        "SERVICENOW_SERVICES_JSON": json.dumps(
            {"Payments API": {"service": "payments-api", "repo": "acme/payments-api"}}
        ),
        "GRAPH_TENANT_ID": "11111111-2222-3333-4444-555555555555",
        "GRAPH_CLIENT_ID": "graph-client",
        "GRAPH_CLIENT_SECRET": GRAPH_SECRET,
        "GRAPH_SENDER": "incidents@acme.example",
        "EMAIL_RECIPIENTS": "oncall@acme.example, lead@acme.example",
        "REVIEW_PAGE_URL": "https://gateway.acme.example/ui",
    }
    return GatewaySettings(**{**values, **overrides})


def _cell(value: str, shown: str | None = None) -> dict[str, str]:
    return {"value": value, "display_value": shown if shown is not None else value}


def _record(created: datetime, **changes: dict[str, str]) -> dict[str, Any]:
    return {
        "sys_id": _cell(SYS_ID),
        "number": _cell("INC0010001"),
        "short_description": _cell("Checkout returns HTTP 500"),
        "description": _cell("Started after the last release."),
        "priority": _cell("1", "1 - Critical"),
        "business_service": _cell("26da329f0a0a0bb400f69d8159bc753d", "Payments API"),
        "cmdb_ci": _cell(""),
        "sys_created_on": _cell(f"{created:%Y-%m-%d %H:%M:%S}", "in the reader's own time zone"),
        **changes,
    }


@dataclass
class Outside:
    """Stands in for ServiceNow and Microsoft."""

    records: list[dict[str, Any]] = field(default_factory=list)
    queries: list[dict[str, str]] = field(default_factory=list)
    notes: list[tuple[str, str]] = field(default_factory=list)
    mails: list[dict[str, Any]] = field(default_factory=list)
    token_requests: list[tuple[str, dict[str, list[str]]]] = field(default_factory=list)
    mail_status: int = 202
    refuse_next_token: bool = False
    asleep: bool = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = f"{request.url.scheme}://{request.url.host}{request.url.path}"
        if url.endswith("/oauth_token.do") or url.endswith("/oauth2/v2.0/token"):
            self.token_requests.append((url, parse_qs(request.content.decode())))
            return httpx.Response(200, json={"access_token": "token", "expires_in": 1799})
        assert request.headers["Authorization"] == "Bearer token"
        if self.refuse_next_token:
            self.refuse_next_token = False
            return httpx.Response(401, json={"error": {"message": "User Not Authenticated"}})
        if url == "https://acme.service-now.com/api/now/table/incident":
            self.queries.append(dict(request.url.params))
            if self.asleep:
                return httpx.Response(200, text="<html>Your instance is hibernating</html>")
            return httpx.Response(200, json={"result": self.records})
        if url == f"https://acme.service-now.com/api/now/table/incident/{SYS_ID}":
            assert request.method == "PATCH"
            body = json.loads(request.content)
            assert list(body) == ["work_notes"]
            self.notes.append((SYS_ID, body["work_notes"]))
            return httpx.Response(200, json={"result": {"sys_id": SYS_ID}})
        assert url == "https://graph.microsoft.com/v1.0/users/incidents@acme.example/sendMail"
        if self.mail_status != 202:
            return httpx.Response(self.mail_status, json={"error": {"code": "ErrorAccessDenied"}})
        self.mails.append(json.loads(request.content))
        return httpx.Response(202)

    def subjects(self) -> list[str]:
        return [str(mail["message"]["subject"]) for mail in self.mails]


@dataclass
class Setup:
    env: GatewayTestEnv
    outside: Outside
    connectors: Connectors
    daemon: AgentWorkerDaemon
    client: httpx.AsyncClient

    def auth(self, role: str | list[str], sub: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.env.mint_jwt(role=role, sub=sub)}"}

    async def rows(self) -> list[tuple[str, str, str, int]]:
        async with self.env.session_factory() as session:
            rows = await session.scalars(sa.select(Notification).order_by(Notification.dedupe_key))
            return [(row.channel, row.kind, row.status, row.attempts) for row in rows]

    async def add_servicenow_incident_that_wants_a_change(self) -> str:
        resp = await self.client.post(
            "/v1/alerts/servicenow",
            headers=self.auth("connector", "worker"),
            json={
                "alert_id": f"servicenow:{SYS_ID}",
                "service": "payments-api",
                "severity": "sev1",
                "title": "INC0010001: Checkout returns HTTP 500",
                "description": "Started after the last release.",
                "repo": "acme/payments-api",
                "pr_number": 42,
                "trace_id": "tr-pay-9001",
                "require_remediation_write": True,
            },
        )
        assert resp.status_code == 201, resp.text
        return str(resp.json()["incident"]["id"])


@asynccontextmanager
async def _setup(settings: GatewaySettings | None = None) -> AsyncIterator[Setup]:
    cfg = settings or _settings()
    outside = Outside()
    async with build_gateway_test_env(settings_override=cfg) as env, env.http_client() as client:
        gateway = McpGatewayClient(
            gateway_url="http://testserver",
            jwt_token=env.mint_jwt(role=["triage_agent", "connector"], sub="worker"),
            asgi_app=env.app,
        )
        connectors = Connectors.from_settings(
            cfg, gateway, worker_id="wrk-1", transport=httpx.MockTransport(outside)
        )
        assert connectors is not None
        connectors._clock = env.clock.monotonic_now
        if connectors._servicenow is not None:
            connectors._servicenow._clock = env.clock.utc_now
        daemon = AgentWorkerDaemon(
            worker=TriageAgentWorker(
                mcp_client=gateway,
                llm_router=ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter()),
            ),
            mcp_client=gateway,
            connectors=connectors,
            worker_id="wrk-1",
            environment="test",
        )
        yield Setup(env, outside, connectors, daemon, client)


async def test_servicenow_incident_is_investigated_and_the_report_goes_back() -> None:
    async with _setup() as s:
        s.outside.records = [_record(s.env.clock.utc_now())]
        assert await s.daemon._cycle() is True
        # Later rounds, and a restarted worker, must not investigate or report it again.
        s.env.clock.advance(61)
        s.connectors._imported.clear()
        assert await s.daemon._cycle() is False
        incidents = (await s.client.get("/v1/incidents", headers=s.auth("viewer", "vera"))).json()
        rows = await s.rows()

    [incident] = incidents
    assert incident["title"] == "INC0010001: Checkout returns HTTP 500"
    assert (incident["service"], incident["severity"]) == ("payments-api", "sev1")
    assert incident["status"] == "triaged"

    assert len(s.outside.queries) == 2
    query = s.outside.queries[0]
    assert query["sysparm_query"] == (
        "active=true^sys_created_onRELATIVEGT@minute@ago@240^ORDERBYDESCsys_created_on"
    )

    [(sys_id, note)] = s.outside.notes
    assert sys_id == SYS_ID
    assert "Likely cause:" in note and incident["triage_report"]["summary"][:40] in note

    [mail] = s.outside.mails
    assert mail["message"]["subject"] == ("Incident report: INC0010001: Checkout returns HTTP 500")
    assert mail["message"]["body"]["contentType"] == "Text"
    assert [item["emailAddress"]["address"] for item in mail["message"]["toRecipients"]] == [
        "oncall@acme.example",
        "lead@acme.example",
    ]
    assert rows == [("email", "report", "sent", 1), ("servicenow", "report", "sent", 1)]

    tokens = dict(s.outside.token_requests)
    graph = tokens[
        "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token"
    ]
    assert graph["scope"] == ["https://graph.microsoft.com/.default"]
    assert graph["client_secret"] == [GRAPH_SECRET]
    assert tokens["https://acme.service-now.com/oauth_token.do"]["client_secret"] == [
        SERVICENOW_SECRET
    ]


async def test_records_the_filter_should_have_excluded_are_skipped() -> None:
    async with _setup() as s:
        now = s.env.clock.utc_now()
        s.outside.records = [
            _record(now - timedelta(days=30)),
            _record(now, sys_id=_cell("not-a-sys-id")),
            _record(now, sys_created_on=_cell("yesterday")),
        ]
        assert await s.daemon._cycle() is False
        incidents = await s.client.get("/v1/incidents", headers=s.auth("viewer", "vera"))
    assert incidents.json() == []


async def test_missing_details_get_safe_defaults() -> None:
    async with _setup() as s:
        assert s.connectors._servicenow is not None
        s.outside.records = [
            _record(
                s.env.clock.utc_now(),
                short_description=_cell("x\x00" * 400),
                description=_cell("y" * 20_000),
                priority=_cell(""),
                business_service=_cell(""),
                cmdb_ci=_cell("abc", "Web Shop (EU)"),
            )
        ]
        [alert] = await s.connectors._servicenow.recent_incidents()
        await s.connectors.import_incidents()
        [incident] = (await s.client.get("/v1/incidents", headers=s.auth("viewer", "vera"))).json()
    assert (alert["service"], alert["severity"], alert["repo"]) == ("web-shop-eu", "sev3", None)
    assert "\x00" not in incident["title"]
    assert incident["service"] == "web-shop-eu"


async def test_approval_request_is_emailed_and_expiry_still_produces_a_report() -> None:
    async with _setup() as s:
        incident_id = await s.add_servicenow_incident_that_wants_a_change()
        assert await s.daemon._cycle() is True
        [mail] = s.outside.mails
        assert s.outside.notes == []

        s.env.clock.advance(16 * 60)
        assert await s.daemon._cycle() is True
        incident = (
            await s.client.get(f"/v1/incidents/{incident_id}", headers=s.auth("viewer", "vera"))
        ).json()
        assert await s.daemon._cycle() is False
        notes = len(s.outside.notes)

    subject, text = mail["message"]["subject"], mail["message"]["body"]["content"]
    assert subject == "Approval needed before 18:15 UTC: INC0010001: Checkout returns HTTP 500"
    assert "Requested action: github__" in text
    assert "https://gateway.acme.example/ui" in text
    assert incident["status"] == "triaged"
    assert notes == 1
    assert s.outside.subjects()[1:] == ["Incident report: INC0010001: Checkout returns HTTP 500"]


async def _plain_alert(s: Setup) -> None:
    resp = await s.client.post(
        "/v1/alerts",
        headers=s.auth("intake", "monitor"),
        json={
            "alert_id": "a1",
            "service": "payments-api",
            "severity": "sev2",
            "title": "Slow",
            "description": "Above two seconds",
        },
    )
    assert resp.status_code == 201, resp.text


async def test_failed_email_is_retried_and_giving_up_is_audited() -> None:
    async with _setup(_settings(CONNECTORS="email")) as s:
        await _plain_alert(s)
        s.outside.mail_status = 403
        await s.daemon._cycle()
        # Not due again yet.
        await s.connectors.send_messages(now=True)
        assert await s.rows() == [("email", "report", "pending", 1)]

        for _ in range(7):
            s.env.clock.advance(3 * 3600)
            await s.connectors.send_messages()
        assert await s.rows() == [("email", "report", "failed", 8)]
        events = (await s.client.get("/v1/audit/events", headers=s.auth("admin", "ada"))).json()

    [event] = [item for item in events if item["event_type"] == "notification_failed"]
    assert (
        event["payload_redacted"]["error"]
        == "Microsoft Graph answered HTTP 403 (ErrorAccessDenied)"
    )


async def test_email_recovers_after_an_outage() -> None:
    async with _setup(_settings(CONNECTORS="email")) as s:
        await _plain_alert(s)
        s.outside.mail_status = 503
        await s.daemon._cycle()
        s.outside.mail_status = 202
        s.env.clock.advance(61)
        await s.daemon._cycle()
        assert await s.rows() == [("email", "report", "sent", 2)]
    assert len(s.outside.mails) == 1


async def test_refused_token_is_replaced_once() -> None:
    async with _setup(_settings(CONNECTORS="email")) as s:
        await _plain_alert(s)
        s.outside.refuse_next_token = True
        await s.daemon._cycle()
    assert len(s.outside.mails) == 1
    assert len(s.outside.token_requests) == 2


async def test_outdated_approval_email_is_never_sent() -> None:
    async with _setup() as s:
        s.outside.mail_status = 503
        await s.add_servicenow_incident_that_wants_a_change()
        await s.daemon._cycle()
        assert await s.rows() == [("email", "approval", "pending", 1)]
        s.outside.mail_status = 202
        s.env.clock.advance(16 * 60)
        await s.connectors.send_messages()
        assert await s.rows() == [("email", "approval", "expired", 1)]
    assert s.outside.mails == []


async def test_people_are_told_when_the_worker_crashed_for_good() -> None:
    async with _setup() as s:
        await s.add_servicenow_incident_that_wants_a_change()
        async with s.env.session_factory() as session:
            job = await session.scalar(sa.select(AgentJob))
            assert job is not None
            job.status, job.attempts = "running", job.max_attempts
            job.lease_expires_at = s.env.clock.utc_now()
            await session.commit()
        await s.daemon._cycle()
        await s.connectors.send_messages(now=True)
    assert s.outside.subjects() == [
        "Incident needs a person: INC0010001: Checkout returns HTTP 500"
    ]
    [(_, note)] = s.outside.notes
    assert "could not finish" in note


async def test_a_servicenow_outage_does_not_stop_other_work() -> None:
    async with _setup() as s:
        await _plain_alert(s)
        s.outside.asleep = True
        assert await s.daemon._cycle() is True
    assert len(s.outside.mails) == 1


async def test_only_the_connector_role_can_use_the_new_endpoints() -> None:
    alert = {
        "alert_id": f"servicenow:{SYS_ID}",
        "service": "payments-api",
        "severity": "sev2",
        "title": "Slow",
        "description": "Above two seconds",
    }
    claim = {"worker_id": "wrk-1"}
    async with _setup() as s:
        for role in ("triage_agent", "intake", "approver", "viewer"):
            for path, body in (
                ("/v1/alerts/servicenow", alert),
                ("/v1/notifications/claim", claim),
                ("/v1/notifications/ntf_1/result", claim),
            ):
                resp = await s.client.post(path, json=body, headers=s.auth(role, "eve"))
                assert resp.status_code == 403, (role, path)
        connector = s.auth("connector", "worker")
        # Someone who may only send alerts must not be able to aim a report at a ServiceNow record.
        spoofed = await s.client.post("/v1/alerts", json=alert, headers=s.auth("intake", "eve"))
        malformed = await s.client.post(
            "/v1/alerts/servicenow", json={**alert, "alert_id": "x"}, headers=connector
        )
        unclaimed = await s.client.post(
            "/v1/notifications/ntf_1/result", json=claim, headers=connector
        )
    assert (spoofed.status_code, malformed.status_code, unclaimed.status_code) == (422, 422, 409)


async def test_nothing_is_queued_while_the_connectors_are_off() -> None:
    async with _setup() as s:
        pass
    cfg = _settings(CONNECTORS="")
    assert Connectors.from_settings(cfg, s.connectors._gateway, worker_id="w") is None
    async with build_gateway_test_env(settings_override=cfg) as env, env.http_client() as client:
        resp = await client.post(
            "/v1/alerts/servicenow",
            json={
                "alert_id": f"servicenow:{SYS_ID}",
                "service": "a",
                "severity": "sev2",
                "title": "b",
                "description": "c",
            },
            headers={"Authorization": f"Bearer {env.mint_jwt(role='connector', sub='w')}"},
        )
    assert resp.status_code == 404


def test_worker_gets_the_connector_role_only_when_needed() -> None:
    credentials = {"AGENT_CLIENT_ID": "agent-worker", "AGENT_CLIENT_SECRET": "s" * 40}
    on = load_workload_clients(_settings(**credentials))["agent-worker"]
    off = load_workload_clients(_settings(CONNECTORS="", **credentials))["agent-worker"]
    assert (list(on.roles), list(off.roles)) == (["triage_agent", "connector"], ["triage_agent"])


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"SERVICENOW_CLIENT_SECRET": ""}, "SERVICENOW_CLIENT_SECRET must be set"),
        ({"SERVICENOW_INSTANCE_URL": "http://acme.service-now.com"}, "HTTPS"),
        ({"SERVICENOW_QUERY": "active=true^NQpriority=1"}, "must not contain"),
        ({"SERVICENOW_SERVICES_JSON": "{"}, "SERVICENOW_SERVICES_JSON is not valid"),
        ({"GRAPH_TENANT_ID": "acme/../common"}, "GRAPH_TENANT_ID"),
        ({"GRAPH_SENDER": "nobody"}, "must be email addresses"),
        ({"EMAIL_RECIPIENTS": ""}, "EMAIL_RECIPIENTS must list"),
        ({"CONNECTORS": "servicenow,teams"}, "unknown names"),
    ],
)
async def test_setup_check_names_the_wrong_setting(
    change: dict[str, str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    transport = httpx.MockTransport(Outside())
    assert await check(_settings(**change), transport=transport) is False
    assert message.lower() in capsys.readouterr().out.lower()


async def test_setup_check_reports_success_and_failure_without_secrets(
    capsys: pytest.CaptureFixture[str],
) -> None:
    outside = Outside()
    assert await check(_settings(), transport=httpx.MockTransport(outside)) is True
    assert outside.subjects() == ["Test email from the incident assistant"]

    def _refuse(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "invalid_client"})

    assert await check(_settings(), transport=httpx.MockTransport(_refuse)) is False
    assert await check(_settings(CONNECTORS="")) is False
    printed = capsys.readouterr().out
    assert "ServiceNow refused the sign-in (HTTP 401)" in printed
    assert "Microsoft Graph refused the sign-in (HTTP 401)" in printed
    assert SERVICENOW_SECRET not in printed and GRAPH_SECRET not in printed


def test_connector_names_are_read_loosely() -> None:
    assert enabled_connectors(_settings(CONNECTORS=" Email, ,servicenow ")) == {
        "email",
        "servicenow",
    }
