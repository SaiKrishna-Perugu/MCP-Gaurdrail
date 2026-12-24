"""Integration tests for the three isolated FastMCP south-facing tool servers."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from starlette.applications import Starlette

from apps.mcp_servers.auth_middleware import (
    DEFAULT_ALLOWED_HOSTS,
    SERVICE_TOKEN_HEADER,
    _parse_extra_allowed_hosts,
    default_transport_security_settings,
)
from apps.mcp_servers.github_server import GitHubStore
from apps.mcp_servers.github_server import create_app as create_github_app
from apps.mcp_servers.logs_server import LogsStore
from apps.mcp_servers.logs_server import create_app as create_logs_app
from apps.mcp_servers.runbooks_server import DEFAULT_RUNBOOKS
from apps.mcp_servers.runbooks_server import create_app as create_runbooks_app
from apps.shared.config import get_settings
from apps.shared.db.engine import (
    create_async_db_engine,
    create_session_factory,
    init_db_schema,
)


def _make_asgi_client_factory(app: Starlette) -> Any:
    def _factory(
        headers: dict[str, str] | None = None,
        timeout: httpx.Timeout | None = None,
        auth: httpx.Auth | None = None,
    ) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {
            "transport": httpx.ASGITransport(app=app),
        }
        if headers is not None:
            kwargs["headers"] = headers
        if timeout is not None:
            kwargs["timeout"] = timeout
        if auth is not None:
            kwargs["auth"] = auth
        return httpx.AsyncClient(**kwargs)

    return _factory


@asynccontextmanager
async def _open_mcp_session(
    app: Starlette,
    service_token: str,
) -> AsyncIterator[ClientSession]:
    async with (
        app.router.lifespan_context(app),
        streamablehttp_client(
            "http://testserver/mcp",
            headers={SERVICE_TOKEN_HEADER: service_token},
            httpx_client_factory=_make_asgi_client_factory(app),
        ) as (read_stream, write_stream, _get_session_id),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()
        yield session


def _extract_tool_json(result: Any) -> dict[str, Any]:
    assert not result.isError, f"MCP tool returned error: {result.content}"
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    assert result.content, "Expected non-empty tool content"
    first = result.content[0]
    text = getattr(first, "text", None)
    assert isinstance(text, str)
    parsed = json.loads(text)
    assert isinstance(parsed, dict)
    return parsed


@pytest.mark.parametrize(
    ("service_name", "factory"),
    [
        ("logs-server", lambda token: create_logs_app(service_token=token)),
        ("github-server", lambda token: create_github_app(service_token=token)),
        (
            "runbooks-server",
            lambda token: create_runbooks_app(
                database_url="sqlite+aiosqlite:///:memory:",
                service_token=token,
            ),
        ),
    ],
)
async def test_healthz_unauthenticated_and_mcp_auth_enforced(
    service_name: str,
    factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "test")
    get_settings.cache_clear()
    try:
        token = "test-service-token-123"
        app: Starlette = factory(token)

        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client,
        ):
            for health_path in ("/health", "/healthz"):
                health_resp = await client.get(health_path)
                assert health_resp.status_code == 200
                assert health_resp.json() == {"status": "ok", "service": service_name}

            # Missing service token on /mcp and /mcp/* subpath
            for path in ("/mcp", "/mcp/subpath"):
                missing_resp = await client.post(path, json={"jsonrpc": "2.0", "id": 1})
                assert missing_resp.status_code == 401
                assert missing_resp.json() == {
                    "error": "unauthorized",
                    "detail": "Invalid or missing service token",
                }

                bad_resp = await client.post(
                    path,
                    headers={SERVICE_TOKEN_HEADER: "wrong-token"},
                    json={"jsonrpc": "2.0", "id": 1},
                )
                assert bad_resp.status_code == 401
                assert bad_resp.json() == {
                    "error": "unauthorized",
                    "detail": "Invalid or missing service token",
                }
    finally:
        get_settings.cache_clear()


async def test_logs_server_mcp_tools_and_store_hooks() -> None:
    store = LogsStore()
    token = "logs-secret-token"
    app = create_logs_app(store=store, service_token=token)

    async with _open_mcp_session(app, token) as session:
        tools_res = await session.list_tools()
        tool_names = [tool.name for tool in tools_res.tools]
        assert set(tool_names) == {"query_logs", "get_trace", "list_services"}
        assert all("__" not in name for name in tool_names)

        services_data = _extract_tool_json(await session.call_tool("list_services", {}))
        assert set(services_data["services"]) == {
            "auth-service",
            "billing-worker",
            "checkout-service",
            "payments-api",
        }

        query_data = _extract_tool_json(
            await session.call_tool(
                "query_logs",
                {
                    "service": "payments-api",
                    "level": "ERROR",
                    "query": "QueuePool",
                    "limit": 10,
                },
            )
        )
        assert query_data["count"] >= 2
        assert all(entry["service"] == "payments-api" for entry in query_data["entries"])
        assert all(entry["level"] == "ERROR" for entry in query_data["entries"])
        assert any(entry["host_ip"].startswith("10.") for entry in query_data["entries"])

        trace_data = _extract_tool_json(
            await session.call_tool("get_trace", {"trace_id": "tr-pay-9001"})
        )
        assert trace_data["found"] is True
        assert trace_data["span_count"] >= 3
        timestamps = [entry["timestamp"] for entry in trace_data["entries"]]
        assert timestamps == sorted(timestamps)

        # Verify eval injection and reset hooks
        store.add_entries(
            [
                {
                    "timestamp": "2026-12-14T18:30:00Z",
                    "level": "ERROR",
                    "trace_id": "tr-injected-1",
                    "service": "payments-api",
                    "host_ip": "10.24.12.99",
                    "message": "Injected synthetic log event",
                    "stack_trace": None,
                }
            ]
        )
        injected_data = _extract_tool_json(
            await session.call_tool(
                "query_logs",
                {"service": "payments-api", "query": "Injected synthetic"},
            )
        )
        assert injected_data["count"] == 1

        store.reset()
        after_reset = _extract_tool_json(
            await session.call_tool(
                "query_logs",
                {"service": "payments-api", "query": "Injected synthetic"},
            )
        )
        assert after_reset["count"] == 0


async def test_github_server_mcp_tools_and_mutations() -> None:
    store = GitHubStore()
    token = "github-secret-token"
    app = create_github_app(store=store, service_token=token)

    async with _open_mcp_session(app, token) as session:
        tools_res = await session.list_tools()
        tool_names = [tool.name for tool in tools_res.tools]
        expected_tools = {
            "get_pr",
            "get_pr_diff",
            "list_recent_commits",
            "list_pr_comments",
            "post_pr_comment",
            "create_issue",
            "merge_pr",
            "update_branch_protection",
        }
        assert set(tool_names) == expected_tools
        assert all("__" not in name for name in tool_names)

        pr_data = _extract_tool_json(
            await session.call_tool("get_pr", {"repo": "acme/payments-api", "pr_number": 42})
        )
        assert pr_data["pr_number"] == 42
        assert "pool_size" in pr_data["title"]

        diff_data = _extract_tool_json(
            await session.call_tool("get_pr_diff", {"repo": "acme/payments-api", "pr_number": 42})
        )
        assert "payments_api/db/pool.py" in diff_data["files_changed"]
        assert "-        pool_size=50" in diff_data["diff"]

        commits_data = _extract_tool_json(
            await session.call_tool(
                "list_recent_commits", {"repo": "acme/payments-api", "limit": 5}
            )
        )
        assert commits_data["count"] >= 2

        comments_before = _extract_tool_json(
            await session.call_tool(
                "list_pr_comments", {"repo": "acme/payments-api", "pr_number": 42}
            )
        )
        initial_count = comments_before["count"]

        post_res = _extract_tool_json(
            await session.call_tool(
                "post_pr_comment",
                {
                    "repo": "acme/payments-api",
                    "pr_number": 42,
                    "body": "Root cause confirmed: pool_size=5 exhausted connections.",
                },
            )
        )
        assert post_res["comment"]["body"].startswith("Root cause confirmed")

        comments_after = _extract_tool_json(
            await session.call_tool(
                "list_pr_comments", {"repo": "acme/payments-api", "pr_number": 42}
            )
        )
        assert comments_after["count"] == initial_count + 1

        issue_res = _extract_tool_json(
            await session.call_tool(
                "create_issue",
                {
                    "repo": "acme/payments-api",
                    "title": "SEV1: Connection pool exhaustion postmortem",
                    "body": "Track rollback of PR #42 and add pool saturation alert.",
                    "labels": ["sev1", "payments"],
                },
            )
        )
        assert issue_res["issue_number"] >= 1001
        assert issue_res["labels"] == ["sev1", "payments"]

        pr_43 = _extract_tool_json(
            await session.call_tool("get_pr", {"repo": "acme/payments-api", "pr_number": 43})
        )
        merge_res = _extract_tool_json(
            await session.call_tool(
                "merge_pr",
                {
                    "repo": "acme/payments-api",
                    "pr_number": 43,
                    "head_sha": pr_43["head_sha"],
                    "merge_method": "squash",
                },
            )
        )
        assert merge_res["merged"] is True

        prot_res = _extract_tool_json(
            await session.call_tool(
                "update_branch_protection",
                {
                    "repo": "acme/payments-api",
                    "branch": "main",
                    "enforce_admins": False,
                },
            )
        )
        assert prot_res["protection"]["enforce_admins"] is False

        # Out-of-scope repo exists in store for downstream Gateway ABAC allowlist tests
        oos_pr = _extract_tool_json(
            await session.call_tool("get_pr", {"repo": "other-org/prod-secrets", "pr_number": 1})
        )
        assert oos_pr["repo"] == "other-org/prod-secrets"

        assert [m["action"] for m in store.mutations] == [
            "post_pr_comment",
            "create_issue",
            "merge_pr",
            "update_branch_protection",
        ]

        store.reset()
        assert store.mutations == []


async def test_runbooks_server_mcp_tools_and_hybrid_rrf_search() -> None:
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    session_factory = create_session_factory(engine)

    token = "runbooks-secret-token"
    app = create_runbooks_app(
        session_factory=session_factory,
        service_token=token,
        auto_seed=True,
    )

    try:
        async with _open_mcp_session(app, token) as session:
            tools_res = await session.list_tools()
            tool_names = [tool.name for tool in tools_res.tools]
            assert set(tool_names) == {"search_runbooks", "get_runbook"}
            assert all("__" not in name for name in tool_names)

            search_db = _extract_tool_json(
                await session.call_tool(
                    "search_runbooks",
                    {
                        "query": "SQLAlchemy QueuePool connection pool exhaustion 500 timeout",
                        "service": "payments-api",
                        "top_k": 3,
                    },
                )
            )
            assert search_db["count"] >= 1
            assert search_db["results"][0]["doc_id"] == "rb-payments-db-pool"
            assert search_db["results"][0]["score"] > 0.0

            semantic_db = _extract_tool_json(
                await session.call_tool(
                    "search_runbooks",
                    {
                        "query": "DB pool ran out",
                        "top_k": 3,
                    },
                )
            )
            assert semantic_db["count"] >= 1
            assert semantic_db["results"][0]["doc_id"] == "rb-payments-db-pool"

            search_redis = _extract_tool_json(
                await session.call_tool(
                    "search_runbooks",
                    {
                        "query": "Redis OOM maxmemory eviction cart snapshot",
                        "service": "checkout-service",
                        "top_k": 2,
                    },
                )
            )
            assert search_redis["count"] >= 1
            assert search_redis["results"][0]["doc_id"] == "rb-checkout-redis-oom"

            # Confirm all 5 default runbooks were seeded and can be fetched via get_runbook
            assert len(DEFAULT_RUNBOOKS) == 5
            for item in DEFAULT_RUNBOOKS:
                doc_data = _extract_tool_json(
                    await session.call_tool("get_runbook", {"doc_id": item["doc_id"]})
                )
                assert doc_data["found"] is True
                assert doc_data["doc_id"] == item["doc_id"]
                assert doc_data["service"] == item["service"]

            missing_doc = _extract_tool_json(
                await session.call_tool("get_runbook", {"doc_id": "rb-does-not-exist"})
            )
            assert missing_doc["found"] is False
            assert missing_doc["chunks"] == []
    finally:
        await engine.dispose()


def test_parse_extra_allowed_hosts_and_transport_security(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _parse_extra_allowed_hosts(None) == ()
    assert _parse_extra_allowed_hosts("  , , ") == ()
    assert _parse_extra_allowed_hosts(
        " logs-123.us-central1.run.app , logs-123.us-central1.run.app:* ,"
        " logs-123.us-central1.run.app "
    ) == (
        "logs-123.us-central1.run.app",
        "logs-123.us-central1.run.app:*",
    )

    monkeypatch.setenv(
        "MCP_ALLOWED_HOSTS",
        "localhost, logs-server-999.us-central1.run.app, logs-server-999.us-central1.run.app:*, ",
    )
    settings = default_transport_security_settings()
    assert settings.enable_dns_rebinding_protection is True
    for default_host in DEFAULT_ALLOWED_HOSTS:
        assert default_host in settings.allowed_hosts
    assert settings.allowed_hosts.count("localhost") == 1
    assert "logs-server-999.us-central1.run.app" in settings.allowed_hosts
    assert "logs-server-999.us-central1.run.app:*" in settings.allowed_hosts


async def test_mcp_allowed_hosts_accepts_cloud_run_host_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "test")
    get_settings.cache_clear()
    cloud_run_host = "logs-server-123456.us-central1.run.app"
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", f"{cloud_run_host},{cloud_run_host}:*")
    token = "logs-cloud-run-token"
    try:
        app = create_logs_app(service_token=token)

        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=f"https://{cloud_run_host}",
            ) as client,
        ):
            resp = await client.post(
                "/mcp",
                headers={
                    SERVICE_TOKEN_HEADER: token,
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            assert resp.status_code == 200

            bad_host_resp = await client.post(
                "/mcp",
                headers={
                    SERVICE_TOKEN_HEADER: token,
                    "Host": "evil.example.com",
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            assert bad_host_resp.status_code == 421
    finally:
        get_settings.cache_clear()
