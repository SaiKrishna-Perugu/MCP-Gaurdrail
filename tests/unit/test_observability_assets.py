"""Unit tests validating Prometheus alert rules, Grafana provisioning, and dashboard metrics."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from apps.gateway.metrics import GatewayMetrics

_REPO_ROOT = Path(__file__).resolve().parents[2]
_METRIC_NAME_RE = re.compile(r"mcp_gateway_[a-z0-9_]+")

_EXPECTED_ALERTS = {
    "McpGatewayDown",
    "McpDownstreamCircuitBreakerOpen",
    "McpGatewayHighDownstreamErrorRate",
    "McpGatewayHighToolLatencyP99",
    "McpGatewayPromptInjectionSpike",
    "McpGatewayUnknownIdempotencyOutcome",
    "McpGatewayBudgetExhaustionSpike",
    "McpGatewayDeadLetterJobs",
    "McpGatewayCircuitBreakerRedisErrors",
}


def _emitted_metric_names() -> set[str]:
    metrics = GatewayMetrics()
    metrics.tool_calls_total.labels(tool_name="logs__query_logs", decision="allowed").inc()
    metrics.hitl_approvals_total.labels(status="pending", risk_level="medium").inc()
    metrics.redactions_total.labels(category="secret", direction="inbound").inc()
    metrics.injection_signals_total.labels(source="logs", pattern="ignore_previous").inc()
    metrics.circuit_breaker_state.labels(server="logs").set(0)
    metrics.circuit_breaker_backend_errors_total.labels(server="logs").inc()
    metrics.reaper_recovered_total.labels(kind="job_dead_letter").inc()
    metrics.tool_latency_seconds.labels(tool_name="logs__query_logs").observe(0.1)

    payload_bytes, _content_type = metrics.render_prometheus()
    text = payload_bytes.decode("utf-8")

    names: set[str] = set()
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        metric_token = line.split("{", 1)[0].split(" ", 1)[0].strip()
        if metric_token.startswith("mcp_gateway_"):
            names.add(metric_token)
    return names


def test_prometheus_config_and_alerts_yaml() -> None:
    prom_cfg = yaml.safe_load(
        (_REPO_ROOT / "infra" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8")
    )
    assert prom_cfg["rule_files"] == ["alerts.yml"]
    targets = prom_cfg["alerting"]["alertmanagers"][0]["static_configs"][0]["targets"]
    assert targets == ["alertmanager:9093"]

    alertmanager_cfg = yaml.safe_load(
        (_REPO_ROOT / "infra" / "prometheus" / "alertmanager.yml").read_text(encoding="utf-8")
    )
    receivers = {receiver["name"] for receiver in alertmanager_cfg["receivers"]}
    assert alertmanager_cfg["route"]["receiver"] in receivers

    compose = yaml.safe_load((_REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert "grafana" not in services
    assert "alertmanager" in services
    prom_volumes = services["prometheus"]["volumes"]
    assert "./infra/prometheus/alerts.yml:/etc/prometheus/alerts.yml:ro" in prom_volumes

    alerts_doc = yaml.safe_load(
        (_REPO_ROOT / "infra" / "prometheus" / "alerts.yml").read_text(encoding="utf-8")
    )
    groups = alerts_doc["groups"]
    assert len(groups) == 1
    assert groups[0]["name"] == "mcp-guardrail-gateway"

    rules = groups[0]["rules"]
    assert {rule["alert"] for rule in rules} == _EXPECTED_ALERTS

    emitted = _emitted_metric_names()
    for rule in rules:
        expr = str(rule["expr"])
        referenced = set(_METRIC_NAME_RE.findall(expr))
        assert referenced <= emitted, (
            f"Alert {rule['alert']} references unknown metrics: {referenced - emitted}"
        )


def test_grafana_provisioning_and_dashboard_metrics() -> None:
    ds_cfg = yaml.safe_load(
        (
            _REPO_ROOT / "infra" / "grafana" / "provisioning" / "datasources" / "prometheus.yml"
        ).read_text(encoding="utf-8")
    )
    assert ds_cfg["apiVersion"] == 1
    ds = ds_cfg["datasources"][0]
    assert ds["uid"] == "prometheus"
    assert ds["type"] == "prometheus"
    assert ds["access"] == "proxy"
    assert ds["url"] == "http://prometheus:9090"
    assert ds["isDefault"] is True

    dash_prov = yaml.safe_load(
        (
            _REPO_ROOT / "infra" / "grafana" / "provisioning" / "dashboards" / "default.yml"
        ).read_text(encoding="utf-8")
    )
    assert dash_prov["apiVersion"] == 1
    provider = dash_prov["providers"][0]
    assert provider["type"] == "file"
    assert provider["options"]["path"] == "/var/lib/grafana/dashboards"

    dashboard = json.loads(
        (_REPO_ROOT / "infra" / "grafana" / "dashboards" / "mcp-guardrail-overview.json").read_text(
            encoding="utf-8"
        )
    )
    assert dashboard["schemaVersion"] == 39
    assert dashboard["uid"] == "mcp-guardrail-overview"
    panels = dashboard["panels"]
    assert len(panels) == 6

    emitted = _emitted_metric_names()
    referenced_all: set[str] = set()
    for panel in panels:
        targets = panel["targets"]
        assert targets
        for target in targets:
            expr = str(target["expr"])
            referenced = set(_METRIC_NAME_RE.findall(expr))
            assert referenced, f"Panel {panel['title']!r} target missing mcp_gateway_* metric"
            assert referenced <= emitted, (
                f"Panel {panel['title']!r} references unknown metrics: {referenced - emitted}"
            )
            referenced_all.update(referenced)

    assert "mcp_gateway_tool_calls_total" in referenced_all
    assert "mcp_gateway_tool_latency_seconds_bucket" in referenced_all
    assert "mcp_gateway_circuit_breaker_state" in referenced_all
    assert "mcp_gateway_circuit_breaker_backend_errors_total" in referenced_all
    assert "mcp_gateway_hitl_approvals_total" in referenced_all
    assert "mcp_gateway_redactions_total" in referenced_all
    assert "mcp_gateway_injection_signals_total" in referenced_all
    assert "mcp_gateway_reaper_recovered_total" in referenced_all
