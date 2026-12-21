"""Structured JSON logging and OpenTelemetry GenAI/MCP tracing helpers."""

import logging
from collections.abc import Iterator, Mapping, MutableMapping
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any
from urllib.parse import urlparse

import structlog
from opentelemetry import propagate, trace
from opentelemetry.context import Context
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import Status, StatusCode, Tracer

correlation_id_var: ContextVar[str] = ContextVar("correlation_id", default="")
_configured_provider: TracerProvider | None = None

GEN_AI_SYSTEM = "gen_ai.system"
GEN_AI_REQUEST_MODEL = "gen_ai.request.model"
GEN_AI_USAGE_INPUT_TOKENS = "gen_ai.usage.input_tokens"
GEN_AI_USAGE_OUTPUT_TOKENS = "gen_ai.usage.output_tokens"
MCP_TOOL_NAME = "mcp.tool.name"
MCP_DECISION = "mcp.decision"


def _inject_correlation_id(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    cid = correlation_id_var.get()
    if cid:
        event_dict.setdefault("correlation_id", cid)
    return event_dict


def configure_logging(log_level: str = "INFO") -> None:
    """Configure structlog JSON logging and standard library log level."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(level=level, format="%(message)s")
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            _inject_correlation_id,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def _normalize_otlp_traces_endpoint(endpoint: str) -> str:
    """Validate and normalize an OTLP/HTTP traces endpoint URL."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in endpoint):
        raise ValueError("OTLP endpoint must not contain control characters")
    cleaned = endpoint.strip()
    if not cleaned:
        raise ValueError("OTLP endpoint must not be empty")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("OTLP endpoint must not contain whitespace")

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"OTLP endpoint must use 'http' or 'https' scheme, got {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("OTLP endpoint must include a valid hostname")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("OTLP endpoint must not contain embedded credentials or userinfo")

    normalized = cleaned.rstrip("/")
    if not normalized.endswith("/v1/traces"):
        normalized = f"{normalized}/v1/traces"
    return normalized


def configure_tracing(
    service_name: str = "mcp-guardrail",
    otlp_endpoint: str | None = None,
    *,
    set_global: bool = True,
) -> TracerProvider:
    """Configure OpenTelemetry TracerProvider with optional OTLP/HTTP trace export."""
    global _configured_provider
    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    cleaned_endpoint = otlp_endpoint.strip() if otlp_endpoint else ""
    if cleaned_endpoint:
        exporter = OTLPSpanExporter(endpoint=_normalize_otlp_traces_endpoint(cleaned_endpoint))
        provider.add_span_processor(BatchSpanProcessor(exporter))
    if set_global and not isinstance(trace.get_tracer_provider(), TracerProvider):
        trace.set_tracer_provider(provider)
    if cleaned_endpoint or set_global:
        _configured_provider = provider
    return provider


def shutdown_tracing() -> None:
    """Flush and shut down the configured TracerProvider if one was registered."""
    global _configured_provider
    provider = _configured_provider
    _configured_provider = None
    if provider is None:
        return
    try:
        provider.force_flush()
    finally:
        provider.shutdown()


def inject_trace_headers(headers: dict[str, str]) -> dict[str, str]:
    """Inject W3C tracecontext propagation headers into an outgoing header dict."""
    propagate.inject(headers)
    return headers


def extract_trace_context(headers: Mapping[str, str]) -> Context:
    """Extract W3C tracecontext from an incoming HTTP header mapping."""
    return propagate.extract(headers)


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """Return a structured logger bound with component name."""
    logger: structlog.stdlib.BoundLogger = structlog.get_logger(component=name)
    return logger


def get_tracer(name: str = "mcp-guardrail") -> Tracer:
    """Return an OpenTelemetry tracer."""
    return trace.get_tracer(name)


@contextmanager
def trace_mcp_tool_call(
    tool_name: str,
    decision: str,
    tenant_id: str,
) -> Iterator[trace.Span]:
    """Context manager creating a span annotated with MCP semantic attributes."""
    tracer = get_tracer()
    with tracer.start_as_current_span(f"mcp.tool.{tool_name}") as span:
        span.set_attribute(MCP_TOOL_NAME, tool_name)
        span.set_attribute(MCP_DECISION, decision)
        span.set_attribute("tenant.id", tenant_id)
        cid = correlation_id_var.get()
        if cid:
            span.set_attribute("correlation.id", cid)
        try:
            yield span
        except Exception as exc:
            span.record_exception(exc)
            span.set_status(Status(StatusCode.ERROR, str(exc)))
            raise


@contextmanager
def trace_llm_call(
    system: str,
    model: str,
) -> Iterator[trace.Span]:
    """Context manager creating a span annotated with GenAI semantic conventions."""
    tracer = get_tracer()
    with tracer.start_as_current_span("gen_ai.chat") as span:
        span.set_attribute(GEN_AI_SYSTEM, system)
        span.set_attribute(GEN_AI_REQUEST_MODEL, model)
        yield span
