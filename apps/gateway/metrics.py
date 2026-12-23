"""Prometheus metrics registry and helpers for the MCP Guardrail gateway."""

from collections.abc import Set as AbstractSet

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)


def normalize_tool_name(tool_name: str, known_tools: AbstractSet[str]) -> str:
    """Return tool_name if registered on a downstream server, else 'unknown'."""
    return tool_name if tool_name in known_tools else "unknown"


class GatewayMetrics:
    """Isolated Prometheus metrics registry for deterministic multi-instance testing."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry if registry is not None else CollectorRegistry()

        self.tool_calls_total = Counter(
            "mcp_gateway_tool_calls_total",
            "Total MCP tool call attempts processed by the policy gateway.",
            labelnames=["tool_name", "decision"],
            registry=self.registry,
        )
        self.hitl_approvals_total = Counter(
            "mcp_gateway_hitl_approvals_total",
            "Total HITL approval lifecycle transitions.",
            labelnames=["status", "risk_level"],
            registry=self.registry,
        )
        self.redactions_total = Counter(
            "mcp_gateway_redactions_total",
            "Total PII/secret redactions applied on outbound writes and inbound responses.",
            labelnames=["category", "direction"],
            registry=self.registry,
        )
        self.injection_signals_total = Counter(
            "mcp_gateway_injection_signals_total",
            "Total indirect prompt-injection signals detected in untrusted tool outputs.",
            labelnames=["source", "pattern"],
            registry=self.registry,
        )
        self.circuit_breaker_state = Gauge(
            "mcp_gateway_circuit_breaker_state",
            "Downstream circuit breaker state (0=CLOSED, 1=HALF_OPEN, 2=OPEN).",
            labelnames=["server"],
            registry=self.registry,
        )
        self.circuit_breaker_backend_errors_total = Counter(
            "mcp_gateway_circuit_breaker_backend_errors_total",
            (
                "Total Redis circuit breaker backend errors triggering fallback "
                "or fail-closed rejection."
            ),
            labelnames=["server"],
            registry=self.registry,
        )
        self.reaper_recovered_total = Counter(
            "mcp_gateway_reaper_recovered_total",
            "Total stuck or expired records recovered or purged by the background reaper.",
            labelnames=["kind"],
            registry=self.registry,
        )
        self.audit_anchors_total = Counter(
            "mcp_gateway_audit_anchors_total",
            "Total audit chain-hash WORM anchor attempts.",
            labelnames=["status"],
            registry=self.registry,
        )
        self.tool_latency_seconds = Histogram(
            "mcp_gateway_tool_latency_seconds",
            "End-to-end latency of allowed downstream MCP tool calls in seconds.",
            labelnames=["tool_name"],
            registry=self.registry,
        )

    def render_prometheus(self) -> tuple[bytes, str]:
        """Serialize current metrics in Prometheus text exposition format."""
        return generate_latest(self.registry), CONTENT_TYPE_LATEST
