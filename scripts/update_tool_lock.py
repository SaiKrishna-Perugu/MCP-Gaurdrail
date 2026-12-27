"""Write policies/tool_lock.json from the tools in this repository.

Run this after changing a tool's name, description, or inputs, and review the change:

    python -m scripts.update_tool_lock
"""

import asyncio
import json
import secrets
from contextlib import AsyncExitStack
from pathlib import Path

from apps.gateway.downstream.client import DownstreamClientManager
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.gateway.downstream.tool_lock import compute_tool_hash
from apps.mcp_servers.github_server import GitHubStore
from apps.mcp_servers.github_server import create_app as create_github_app
from apps.mcp_servers.logs_server import LogsStore
from apps.mcp_servers.logs_server import create_app as create_logs_app
from apps.mcp_servers.runbooks_server import create_app as create_runbooks_app
from apps.shared.db.engine import create_async_db_engine, create_session_factory

LOCK_PATH = Path(__file__).resolve().parents[1] / "policies" / "tool_lock.json"
_LOCAL_TOKEN = secrets.token_urlsafe(32)


async def build_tool_lock() -> dict[str, str]:
    """Start the three tool servers in this process and hash each tool they offer."""
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    apps = {
        "github": create_github_app(store=GitHubStore(), service_token=_LOCAL_TOKEN),
        "logs": create_logs_app(store=LogsStore(), service_token=_LOCAL_TOKEN),
        "runbooks": create_runbooks_app(
            session_factory=create_session_factory(engine),
            service_token=_LOCAL_TOKEN,
            auto_seed=False,
        ),
    }
    try:
        async with AsyncExitStack() as stack:
            for app in apps.values():
                await stack.enter_async_context(app.router.lifespan_context(app))
            manager = DownstreamClientManager(
                [
                    DownstreamServerConfig(
                        name=name,
                        url="http://testserver/mcp",
                        service_token=_LOCAL_TOKEN,
                        asgi_app=app,
                    )
                    for name, app in apps.items()
                ]
            )
            tools = await manager.discover_tools(fail_fast=True)
            await manager.aclose()
    finally:
        await engine.dispose()
    return {name: compute_tool_hash(tools[name].tool) for name in sorted(tools)}


def main() -> None:
    """Regenerate the lock file."""
    lock = asyncio.run(build_tool_lock())
    LOCK_PATH.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {len(lock)} tools to {LOCK_PATH}")


if __name__ == "__main__":
    main()
