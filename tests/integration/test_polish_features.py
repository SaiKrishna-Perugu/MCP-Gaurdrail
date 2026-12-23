"""Integration tests for Step 5 polish: license, Control Plane UI, HITL demo, OTel & Compose."""

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

import apps.shared.telemetry as telemetry
from apps.agent_worker.mcp_client import McpGatewayClient
from apps.shared.telemetry import (
    _normalize_otlp_traces_endpoint,
    configure_tracing,
    extract_trace_context,
    inject_trace_headers,
    shutdown_tracing,
    trace_mcp_tool_call,
)
from scripts.hitl_demo import main, run_hitl_demo, validate_gateway_url
from tests.conftest import GatewayTestEnv

_REPO_ROOT = Path(__file__).resolve().parents[2]

_EXPECTED_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def test_apache_license_and_packaging_metadata() -> None:
    license_path = _REPO_ROOT / "LICENSE"
    assert license_path.exists()
    license_text = license_path.read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0, January 2004" in license_text

    pyproject_data = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    build_system = pyproject_data["build-system"]
    project = pyproject_data["project"]

    assert "hatchling>=1.27" in build_system["requires"]
    assert project["license"] == "Apache-2.0"
    assert project["license-files"] == ["LICENSE"]
    assert "opentelemetry-exporter-otlp-proto-http>=1.28.0" in project["dependencies"]

    dockerfile_text = (_REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"COPY\s+[^\n]*LICENSE\s+\./", dockerfile_text) is not None
    assert (
        "COPY --from=builder --chown=mcpuser:mcpuser /app/LICENSE /app/LICENSE" in dockerfile_text
    )


async def test_control_plane_ui_routes_security_headers_and_static_hygiene(
    gateway_env: GatewayTestEnv,
) -> None:
    async with gateway_env.http_client() as client:
        html_resp = await client.get("/ui")
        js_resp = await client.get("/ui/control_plane.js")
        css_resp = await client.get("/ui/control_plane.css")

    assert html_resp.status_code == 200
    assert html_resp.headers["content-type"] == "text/html; charset=utf-8"

    assert js_resp.status_code == 200
    assert js_resp.headers["content-type"] == "application/javascript; charset=utf-8"

    assert css_resp.status_code == 200
    assert css_resp.headers["content-type"] == "text/css; charset=utf-8"

    for resp in (html_resp, js_resp, css_resp):
        csp = resp.headers["content-security-policy"]
        assert csp == _EXPECTED_CSP
        assert "'unsafe-inline'" not in csp
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["referrer-policy"] == "no-referrer"
        assert resp.headers["cache-control"] == "no-store"

    html = html_resp.text
    assert 'href="/ui/control_plane.css"' in html
    assert 'src="/ui/control_plane.js"' in html
    assert "defer" in html
    assert 'id="jwt-input"' in html
    assert 'type="password"' in html
    assert 'autocomplete="off"' in html
    assert "<style" not in html.lower()
    assert re.search(r"<script(?![^>]*\bsrc=)", html, flags=re.IGNORECASE) is None
    assert re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE) is None

    js = js_resp.text
    assert '"use strict";' in js or "'use strict';" in js
    assert "let bearerToken = " in js
    for forbidden in (
        "localStorage",
        "sessionStorage",
        "document.cookie",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
    ):
        assert forbidden not in js


def test_hitl_demo_gateway_url_validation() -> None:
    assert validate_gateway_url("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
    assert validate_gateway_url("https://gateway.internal:8443") == "https://gateway.internal:8443"

    for bad in (
        "",
        "   ",
        "ftp://127.0.0.1:8000",
        "http://user:pass@127.0.0.1:8000",
        "http://user@127.0.0.1:8000",
        "http://127.0.0.1:8000\n",
        "http:///no-host",
    ):
        with pytest.raises(ValueError):
            validate_gateway_url(bad)


@pytest.mark.parametrize(
    ("choice", "expected_tamper", "expected_mutations"),
    [
        ("approve", None, 1),
        ("reject", None, 0),
        ("tamper", "APPROVAL_TAMPERED", 0),
    ],
)
async def test_run_hitl_demo_inprocess_all_decisions(
    tmp_path: Path,
    choice: str,
    expected_tamper: str | None,
    expected_mutations: int,
) -> None:
    ckpt_path = str(tmp_path / f"ckpt_{choice}.db")
    summary = await run_hitl_demo(
        mode="inprocess",
        auto=choice,
        checkpoint_sqlite_path=ckpt_path,
    )

    assert Path(ckpt_path).exists()
    assert summary["mode"] == "inprocess"
    assert summary["decision"] == choice
    assert summary["incident_id"].startswith("inc_")
    assert summary["thread_id"].startswith("hitl-demo-")
    assert summary["approval_id"].startswith("apr_")
    assert isinstance(summary["args_hash"], str) and len(summary["args_hash"]) == 64
    assert summary["tamper_error_code"] == expected_tamper
    assert summary["final_status"] == "completed"
    assert isinstance(summary["report"], dict)
    assert summary["audit_verify"]["valid"] is True
    assert summary["audit_verify"]["checked_count"] >= 4
    assert summary["mutations_count"] == expected_mutations


def test_hitl_demo_cli_smoke(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ckpt_path = str(tmp_path / "cli_smoke.db")
    monkeypatch.setattr(
        "sys.argv",
        [
            "hitl_demo.py",
            "--mode",
            "inprocess",
            "--auto",
            "tamper",
            "--checkpoint-sqlite-path",
            ckpt_path,
        ],
    )
    main()
    captured = capsys.readouterr()
    assert "APPROVAL_TAMPERED" in captured.out
    assert "Audit chain verified: valid=True" in captured.out


def test_normalize_otlp_traces_endpoint() -> None:
    assert _normalize_otlp_traces_endpoint("http://jaeger:4318") == "http://jaeger:4318/v1/traces"
    assert _normalize_otlp_traces_endpoint("http://jaeger:4318/") == "http://jaeger:4318/v1/traces"
    assert (
        _normalize_otlp_traces_endpoint("  https://otel.example.com/v1/traces/  ")
        == "https://otel.example.com/v1/traces"
    )

    for invalid in (
        "",
        "   ",
        "http://jaeger:4318\n",
        "http://jaeger:4318\x00",
        "http://jaeger:4318/v1/traces extra",
        "ftp://jaeger:4318",
        "http:///v1/traces",
        "http://user:pass@jaeger:4318",
        "http://user@jaeger:4318",
    ):
        with pytest.raises(ValueError):
            _normalize_otlp_traces_endpoint(invalid)


def test_configure_and_shutdown_tracing() -> None:
    shutdown_tracing()
    offline_provider: TracerProvider | None = None
    otlp_provider: TracerProvider | None = None
    try:
        offline_provider = configure_tracing(
            service_name="mcp-guardrail-offline",
            otlp_endpoint=None,
            set_global=False,
        )
        offline_processors = offline_provider._active_span_processor._span_processors
        assert offline_processors == ()
        assert telemetry._configured_provider is None

        otlp_provider = configure_tracing(
            service_name="mcp-guardrail-otlp",
            otlp_endpoint="http://127.0.0.1:4318",
            set_global=False,
        )
        otlp_processors = otlp_provider._active_span_processor._span_processors
        assert len(otlp_processors) == 1
        assert isinstance(otlp_processors[0], BatchSpanProcessor)
        assert isinstance(otlp_processors[0].span_exporter, OTLPSpanExporter)
        assert telemetry._configured_provider is otlp_provider

        shutdown_tracing()
        assert telemetry._configured_provider is None
        shutdown_tracing()
        assert telemetry._configured_provider is None
    finally:
        if offline_provider is not None:
            offline_provider.shutdown()
        shutdown_tracing()


async def test_gateway_emits_mcp_tool_span_and_records_exception(
    gateway_env: GatewayTestEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(
        "apps.shared.telemetry.get_tracer",
        lambda name="mcp-guardrail": provider.get_tracer(name),
    )

    try:
        intake_tok = gateway_env.mint_jwt(role="intake", sub="intake-otel-1")
        triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-otel-1")
        async with gateway_env.http_client() as client:
            inc_resp = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "OTel span test",
                    "description": "Verify MCP tool span attributes",
                },
            )
            assert inc_resp.status_code == 201
            incident_id = str(inc_resp.json()["id"])

        async with gateway_env.open_mcp(
            triage_tok, headers={"X-Incident-Id": incident_id}
        ) as session:
            result = await session.call_tool(
                "logs__query_logs",
                {"service": "payments-api", "level": "ERROR", "limit": 3},
            )
            assert not result.isError

        finished = exporter.get_finished_spans()
        tool_spans = [span for span in finished if span.name == "mcp.tool.logs__query_logs"]
        assert len(tool_spans) == 1
        attrs = dict(tool_spans[0].attributes or {})
        assert attrs["mcp.tool.name"] == "logs__query_logs"
        assert attrs["mcp.decision"] == "allow"
        assert attrs["tenant.id"] == "default"

        exporter.clear()
        with (
            pytest.raises(RuntimeError, match="downstream failure"),
            trace_mcp_tool_call("logs__query_logs", "allow", "default"),
        ):
            raise RuntimeError("downstream failure")

        err_spans = exporter.get_finished_spans()
        assert len(err_spans) == 1
        assert err_spans[0].status.status_code == StatusCode.ERROR
        assert any(event.name == "exception" for event in err_spans[0].events)
    finally:
        provider.shutdown()


async def test_w3c_traceparent_propagation_round_trip_and_gateway(
    gateway_env: GatewayTestEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(
        "apps.shared.telemetry.get_tracer",
        lambda name="mcp-guardrail": provider.get_tracer(name),
    )

    try:
        tracer = provider.get_tracer("test-worker")

        with tracer.start_as_current_span("worker.direct_roundtrip") as parent_span:
            parent_trace_id = parent_span.get_span_context().trace_id
            headers: dict[str, str] = {}
            inject_trace_headers(headers)
            assert "traceparent" in headers
            extracted_ctx = extract_trace_context(headers)
            extracted_sc = trace.get_current_span(extracted_ctx).get_span_context()
            assert extracted_sc.trace_id == parent_trace_id

        exporter.clear()
        intake_tok = gateway_env.mint_jwt(role="intake", sub="intake-trace-1")
        triage_tok = gateway_env.mint_jwt(role="triage_agent", sub="triage-trace-1")
        async with gateway_env.http_client() as client:
            inc_resp = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "Traceparent propagation test",
                    "description": "Verify W3C traceparent propagation",
                },
            )
            assert inc_resp.status_code == 201
            incident_id = str(inc_resp.json()["id"])

        mcp_client = McpGatewayClient(
            gateway_url="http://testserver/mcp",
            jwt_token=triage_tok,
            asgi_app=gateway_env.app,
        )

        with tracer.start_as_current_span("worker.triage_call") as worker_span:
            expected_trace_id = worker_span.get_span_context().trace_id
            resp = await mcp_client.call_tool(
                "logs__query_logs",
                {"service": "payments-api", "level": "ERROR", "limit": 2},
                incident_id=incident_id,
            )
            assert not resp.is_error

        gateway_spans = [
            span
            for span in exporter.get_finished_spans()
            if span.name == "mcp.tool.logs__query_logs"
        ]
        assert len(gateway_spans) == 1
        assert gateway_spans[0].context is not None
        assert gateway_spans[0].context.trace_id == expected_trace_id
    finally:
        provider.shutdown()


def test_docker_compose_jaeger_and_otel_isolation() -> None:
    compose: dict[str, Any] = yaml.safe_load(
        (_REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    )
    networks = compose["networks"]
    assert networks["south_net"]["internal"] is True

    services: dict[str, Any] = compose["services"]
    jaeger = services["jaeger"]
    assert jaeger["image"] == "jaegertracing/all-in-one:1.63.0"
    assert jaeger["environment"]["COLLECTOR_OTLP_ENABLED"] == "true"
    assert "16686:16686" in jaeger["ports"]
    assert jaeger["networks"] == ["north_net"]

    otel_services = {
        name
        for name, svc in services.items()
        if isinstance(svc.get("environment"), dict)
        and "OTEL_EXPORTER_OTLP_ENDPOINT" in svc["environment"]
    }
    assert otel_services == {"gateway", "agent-worker"}
