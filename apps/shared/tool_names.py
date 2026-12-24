"""Classification of namespaced MCP tool names shared by the gateway and the agent worker."""

_READ_TOOL_PREFIXES: tuple[str, ...] = (
    "logs__",
    "github__get_",
    "github__list_",
    "runbooks__",
)


def is_read_tool(tool_name: str) -> bool:
    """Return True for known read-only tools; unknown names are treated as writes."""
    return tool_name.startswith(_READ_TOOL_PREFIXES)
