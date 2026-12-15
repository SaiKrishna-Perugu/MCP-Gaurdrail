"""Structured JSON logging and OpenTelemetry GenAI/MCP tracing helpers."""

import logging
from collections.abc import Iterator, MutableMapping
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

import structlog
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.trace import Tracer

correlation_id_var: ContextVar[str] = ContextVar("correlation_id", default="")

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


def configure_tracing(service_name: str = "mcp-guardrail") -> TracerProvider:
    """Configure global OpenTelemetry TracerProvider with service resource."""
    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    trace.set_tracer_provider(provider)
    return provider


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
        yield span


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
