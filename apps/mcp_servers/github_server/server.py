"""Stateful FastMCP server exposing GitHub PR, diff, commit, issue, and branch tools."""

import json
import os
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from apps.mcp_servers.auth_middleware import (
    build_tool_server_app,
    default_transport_security_settings,
    resolve_service_token,
)
from apps.mcp_servers.github_server.backends import (
    GitHubBackend,
    GitHubStore,
    MockGitHubBackend,
    build_github_backend,
)
from apps.shared.config import get_settings


def create_app(
    store: GitHubStore | None = None,
    service_token: str | None = None,
    *,
    backend: GitHubBackend | None = None,
) -> Starlette:
    """Create the authenticated Starlette + FastMCP GitHub server application."""
    if store is not None and backend is not None:
        raise ValueError("Pass either 'store' or 'backend', not both")

    settings = get_settings()
    owns_backend = backend is None and store is None
    if backend is not None:
        active_backend: GitHubBackend = backend
    elif store is not None:
        active_backend = MockGitHubBackend(store=store)
    else:
        active_backend = build_github_backend(settings)

    resolved_token = resolve_service_token(
        explicit_token=service_token,
        env_var="MCP_GITHUB_SERVICE_TOKEN",
        settings_token=settings.MCP_GITHUB_SERVICE_TOKEN,
        environment=settings.ENVIRONMENT,
    )

    mcp = FastMCP(
        name="github-server",
        instructions="GitHub repository, PR, issue, and branch-protection MCP tool server.",
        stateless_http=True,
        json_response=True,
        streamable_http_path="/",
        transport_security=default_transport_security_settings(),
    )

    @mcp.tool()
    async def get_pr(repo: str, pr_number: int) -> dict[str, Any]:
        """Fetch pull request metadata for a repository."""
        return await active_backend.get_pr(repo=repo, pr_number=pr_number)

    @mcp.tool()
    async def get_pr_diff(repo: str, pr_number: int) -> dict[str, Any]:
        """Fetch unified diff and changed file paths for a pull request."""
        return await active_backend.get_pr_diff(repo=repo, pr_number=pr_number)

    @mcp.tool()
    async def list_recent_commits(repo: str, limit: int = 10) -> dict[str, Any]:
        """List recent commits on the default branch of a repository."""
        return await active_backend.list_recent_commits(repo=repo, limit=limit)

    @mcp.tool()
    async def list_pr_comments(repo: str, pr_number: int) -> dict[str, Any]:
        """List review and discussion comments on a pull request."""
        return await active_backend.list_pr_comments(repo=repo, pr_number=pr_number)

    @mcp.tool()
    async def post_pr_comment(repo: str, pr_number: int, body: str) -> dict[str, Any]:
        """Post a comment on a pull request."""
        return await active_backend.post_pr_comment(repo=repo, pr_number=pr_number, body=body)

    @mcp.tool()
    async def create_issue(
        repo: str,
        title: str,
        body: str,
        labels: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create a tracking issue in a repository."""
        return await active_backend.create_issue(repo=repo, title=title, body=body, labels=labels)

    @mcp.tool()
    async def merge_pr(
        repo: str,
        pr_number: int,
        head_sha: str,
        merge_method: str = "squash",
    ) -> dict[str, Any]:
        """Merge an open pull request pinned to head_sha using the specified merge method."""
        return await active_backend.merge_pr(
            repo=repo, pr_number=pr_number, head_sha=head_sha, merge_method=merge_method
        )

    @mcp.tool()
    async def update_branch_protection(
        repo: str,
        branch: str,
        enforce_admins: bool = False,
    ) -> dict[str, Any]:
        """Update branch protection enforcement settings on a repository branch."""
        return await active_backend.update_branch_protection(
            repo=repo,
            branch=branch,
            enforce_admins=enforce_admins,
        )

    async def internal_reconcile(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except (ValueError, json.JSONDecodeError):
            return JSONResponse({"error": "Invalid JSON body"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "Expected JSON object"}, status_code=400)
        action = body.get("action")
        repo = body.get("repo")
        if not isinstance(action, str) or not isinstance(repo, str):
            return JSONResponse({"error": "action and repo are required strings"}, status_code=400)
        try:
            result = await active_backend.reconcile_write(
                action=action,
                repo=repo,
                dedupe_marker=body.get("dedupe_marker"),
                pr_number=body.get("pr_number"),
                head_sha=body.get("head_sha"),
                branch=body.get("branch"),
                enforce_admins=body.get("enforce_admins"),
                since=body.get("since"),
            )
            return JSONResponse(result, status_code=200)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except RuntimeError as exc:
            return JSONResponse({"error": str(exc)}, status_code=502)

    async def _shutdown_backend() -> None:
        if owns_backend:
            await active_backend.aclose()

    app = build_tool_server_app(
        mcp=mcp,
        service_token=resolved_token,
        service_name="github-server",
        shutdown_hook=_shutdown_backend,
        extra_routes=[
            Route("/internal/reconcile", endpoint=internal_reconcile, methods=["POST"]),
        ],
    )
    app.state.backend = active_backend
    app.state.store = (
        active_backend.store if isinstance(active_backend, MockGitHubBackend) else None
    )
    return app


__all__ = ["GitHubStore", "create_app"]


if __name__ == "__main__":
    host = os.getenv("MCP_SERVER_HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8002"))
    uvicorn.run(create_app(), host=host, port=port)
