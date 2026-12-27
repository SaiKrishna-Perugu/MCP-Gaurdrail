"""PagerDuty webhooks: only signed, newly triggered incidents start the agent, and only once."""

import copy
import hashlib
import hmac
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest

from apps.gateway.app import create_gateway_app
from apps.shared.config import GatewaySettings
from tests.conftest import TEST_JWT_SECRET, GatewayTestEnv, build_gateway_test_env

URL = "/v1/alerts/pagerduty"
SECRET = "pagerduty-signing-secret-for-tests"
SERVICES = json.dumps({"PF9KMXH": {"service": "payments-api", "repo": "acme/payments-api"}})

# Trimmed from the example in PagerDuty's V3 webhook documentation.
EVENT: dict[str, Any] = {
    "event": {
        "id": "5ac64822-4adc-4fda-ade0-410becf0de4f",
        "event_type": "incident.triggered",
        "resource_type": "incident",
        "occurred_at": "2020-10-02T18:45:22.169Z",
        "agent": None,
        "client": {"name": "PagerDuty"},
        "data": {
            "id": "PGR0VU2",
            "type": "incident",
            "html_url": "https://acme.pagerduty.com/incidents/PGR0VU2",
            "number": 2,
            "status": "triggered",
            "title": "A little bump in the road",
            "service": {"id": "PF9KMXH", "summary": "API Service", "type": "service_reference"},
            "priority": {"id": "PSO75BM", "summary": "P1", "type": "priority_reference"},
            "urgency": "high",
        },
    }
}


def _settings(**overrides: Any) -> GatewaySettings:
    values: dict[str, Any] = {
        "ENVIRONMENT": "test",
        "JWT_SECRET": TEST_JWT_SECRET,
        "PAGERDUTY_WEBHOOK_SECRET": SECRET,
        "PAGERDUTY_SERVICES_JSON": SERVICES,
        "MAX_REQUEST_BYTES": 8192,
    }
    return GatewaySettings(**{**values, **overrides})


@asynccontextmanager
async def _gateway(
    settings: GatewaySettings | None = None,
) -> AsyncIterator[tuple[GatewayTestEnv, httpx.AsyncClient]]:
    async with (
        build_gateway_test_env(settings_override=settings or _settings()) as env,
        env.http_client() as client,
    ):
        yield env, client


def _event(event_type: str = "incident.triggered", **data: Any) -> dict[str, Any]:
    event = copy.deepcopy(EVENT)
    event["event"]["event_type"] = event_type
    event["event"]["data"].update(data)
    return event


def _sign(raw: bytes, secret: str = SECRET) -> str:
    return "v1=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()


def _bytes(value: str | bytes) -> bytes:
    return value if isinstance(value, bytes) else value.encode()


async def _send(
    client: httpx.AsyncClient, event: dict[str, Any], signature: str | bytes | None = None
) -> httpx.Response:
    raw = json.dumps(event).encode()
    return await client.post(
        URL, content=raw, headers=[(b"X-PagerDuty-Signature", _bytes(signature or _sign(raw)))]
    )


async def _incidents(env: GatewayTestEnv, client: httpx.AsyncClient) -> list[dict[str, Any]]:
    token = env.mint_jwt(role="viewer", sub="vera")
    resp = await client.get("/v1/incidents", headers={"Authorization": f"Bearer {token}"})
    return list(resp.json())


async def test_triggered_incident_starts_the_agent_once() -> None:
    async with _gateway() as (env, client):
        first = await _send(client, _event())
        # PagerDuty may deliver the same event again.
        second = await _send(client, _event())
        incidents = await _incidents(env, client)

    assert (first.status_code, second.status_code) == (201, 200)
    body = first.json()
    assert body["incident"]["service"] == "payments-api"
    assert body["incident"]["severity"] == "sev1"
    assert body["incident"]["title"] == "A little bump in the road"
    assert "https://acme.pagerduty.com/incidents/PGR0VU2" in body["incident"]["description"]
    assert body["incident"]["created_by"] == "pagerduty"
    assert body["job"]["job_type"] == "triage"
    assert body["job"]["payload_json"]["repo"] == "acme/payments-api"
    assert body["job"]["payload_json"]["require_remediation_write"] is False
    assert second.json()["deduplicated"] is True
    assert len(incidents) == 1


async def test_unsigned_or_wrongly_signed_events_are_refused() -> None:
    raw = json.dumps(_event()).encode()
    async with _gateway() as (env, client):
        missing = await client.post(URL, content=raw)
        bad = [
            await _send(client, _event(), signature)
            for signature in (
                _sign(raw, "another-secret-for-the-signature"),
                _sign(raw).replace("v1=", "v0="),
                _sign(raw + b" "),
                "v1=",
                "v1=\u00e9".encode(),
            )
        ]
        incidents = await _incidents(env, client)
    assert missing.status_code == 401
    assert [resp.status_code for resp in bad] == [401] * 5
    assert incidents == []


async def test_either_signature_counts_while_the_secret_is_rotated() -> None:
    raw = json.dumps(_event()).encode()
    async with _gateway() as (env, client):
        resp = await _send(client, _event(), f"{_sign(raw, 'old-secret')}, {_sign(raw)}")
    assert resp.status_code == 201


@pytest.mark.parametrize(
    "event",
    [
        _event("incident.resolved"),
        _event("incident.acknowledged"),
        {"event": {"id": "1", "event_type": "pagey.ping", "resource_type": "pagey", "data": {}}},
        {"event": {"id": "1", "event_type": "service.updated", "data": None}},
    ],
)
async def test_other_events_are_accepted_but_start_nothing(event: dict[str, Any]) -> None:
    async with _gateway() as (env, client):
        resp = await _send(client, event)
        incidents = await _incidents(env, client)
    assert resp.status_code == 200
    assert resp.json() == {"status": "ignored", "event_type": event["event"]["event_type"]}
    assert incidents == []


@pytest.mark.parametrize(
    ("priority", "urgency", "severity"),
    [
        ({"summary": "P2"}, "low", "sev2"),
        ({"summary": "SEV-3"}, "high", "sev3"),
        ({"summary": "P5"}, "high", "sev4"),
        ({"summary": "Major"}, "high", "sev2"),
        (None, "high", "sev2"),
        (None, "low", "sev3"),
    ],
)
async def test_priority_then_urgency_sets_the_severity(
    priority: dict[str, str] | None, urgency: str, severity: str
) -> None:
    async with _gateway() as (env, client):
        resp = await _send(client, _event(priority=priority, urgency=urgency))
    assert resp.json()["incident"]["severity"] == severity


@pytest.mark.parametrize(
    ("name", "expected"),
    [("Checkout & Payments (EU)", "checkout-payments-eu"), ("\u652f\u6255\u3044", "PNEW123")],
)
async def test_unlisted_service_still_starts_the_agent(name: str, expected: str) -> None:
    event = _event(service={"id": "PNEW123", "summary": name}, title="\x00" + "x" * 5000)
    async with _gateway() as (env, client):
        resp = await _send(client, event)
    assert resp.status_code == 201
    assert resp.json()["incident"]["service"] == expected
    assert "\x00" not in resp.json()["incident"]["title"]
    assert resp.json()["job"]["payload_json"]["repo"] is None


async def test_malformed_and_oversized_events_are_refused() -> None:
    async with _gateway() as (env, client):
        broken = await _send(client, _event(service=None))
        not_json = await client.post(
            URL, content=b"[", headers={"X-PagerDuty-Signature": _sign(b"[")}
        )
        huge = await _send(client, _event(title="x" * 9000))

        async def chunks() -> Any:
            for _ in range(20):
                yield b"x" * 1000

        streamed = await client.post(
            URL, content=chunks(), headers={"X-PagerDuty-Signature": "v1=00"}
        )
    assert (broken.status_code, not_json.status_code) == (422, 422)
    assert (huge.status_code, streamed.status_code) == (413, 413)


async def test_receiver_is_off_without_a_secret() -> None:
    settings = _settings(PAGERDUTY_WEBHOOK_SECRET="")
    async with _gateway(settings) as (env, client):
        resp = await _send(client, _event())
    assert resp.status_code == 404


@pytest.mark.parametrize(
    "overrides",
    [
        {"PAGERDUTY_WEBHOOK_SECRET": "short"},
        {"PAGERDUTY_SERVICES_JSON": "[]"},
        {"PAGERDUTY_SERVICES_JSON": "{"},
        {"PAGERDUTY_SERVICES_JSON": '{"P1": {"service": "has spaces"}}'},
        {"PAGERDUTY_SERVICES_JSON": '{"P1": {"service": "api", "repo": "no-owner"}}'},
        {"PAGERDUTY_SERVICES_JSON": '{"P1": {"service": "api", "repoo": "acme/api"}}'},
    ],
)
def test_bad_settings_stop_startup(overrides: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="PAGERDUTY"):
        create_gateway_app(settings=_settings(**overrides))
