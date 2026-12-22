"""Typed configuration and tool registry entries for downstream MCP servers."""

from typing import Any

from mcp import types
from pydantic import BaseModel, ConfigDict
from starlette.types import ASGIApp


class DownstreamServerConfig(BaseModel):
    """Connection and resilience configuration for a single south-facing MCP server."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    name: str
    url: str
    service_token: str
    timeout_seconds: float = 15.0
    use_gcp_id_token: bool = False
    asgi_app: ASGIApp | None = None
    failure_threshold: int = 5
    recovery_timeout_seconds: float = 30.0


class DownstreamToolEntry(BaseModel):
    """Discovered downstream tool bound to its server, raw name, and schema hash."""

    qualified_name: str
    server_name: str
    raw_name: str
    tool: types.Tool
    input_schema: dict[str, Any]
    schema_hash: str
