"""Deterministic integration & security tests for pluggable south backend connectors."""

import json
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from apps.gateway.app import create_gateway_app
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.mcp_servers.github_server import LiveGitHubBackend, build_github_backend
from apps.mcp_servers.github_server import create_app as create_github_app
from apps.mcp_servers.github_server.backends import (
    validate_branch,
    validate_pr_number,
    validate_repo,
)
from apps.mcp_servers.http_utils import read_bounded_bytes, validate_base_url
from apps.mcp_servers.logs_server import (
    DatadogLogsBackend,
    OpenSearchLogsBackend,
    build_logs_backend,
)
from apps.mcp_servers.logs_server import create_app as create_logs_app
from apps.mcp_servers.logs_server.backends import (
    escape_datadog_phrase,
    sanitize_free_text_query,
    validate_log_level,
    validate_opensearch_index,
    validate_service_name,
    validate_trace_id,
)
from apps.mcp_servers.runbooks_server import create_app as create_runbooks_app
from apps.shared.config import GatewaySettings, get_settings
from apps.shared.db.engine import (
    create_async_db_engine,
    create_session_factory,
    init_db_schema,
)
from tests.conftest import (
    TEST_GITHUB_TOKEN,
    TEST_JWT_SECRET,
    TEST_LOGS_TOKEN,
    TEST_RUNBOOKS_TOKEN,
    MutableClock,
    make_asgi_client_factory,
    mint_jwt,
)


def _extract_mcp_payload(result: Any) -> dict[str, Any]:
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    assert result.content
    text = getattr(result.content[0], "text", None)
    assert isinstance(text, str)
    parsed = json.loads(text)
    assert isinstance(parsed, dict)
    return parsed


# ---------------------------------------------------------------------------
# 1. Shared HTTP Security Utilities
# ---------------------------------------------------------------------------


def test_validate_base_url_ssrf_and_normalization() -> None:
    assert validate_base_url("https://api.github.com/") == "https://api.github.com"
    assert (
        validate_base_url("https://ghes.internal.corp/api/v3/", allow_http=False)
        == "https://ghes.internal.corp/api/v3"
    )
    # RFC-1918 private IPs allowed for internal GHES / VPC OpenSearch
    assert validate_base_url("https://10.20.30.40:9200/") == "https://10.20.30.40:9200"
    assert validate_base_url("https://172.16.4.5:9200") == "https://172.16.4.5:9200"
    assert (
        validate_base_url("http://192.168.1.50:9200/", allow_http=True)
        == "http://192.168.1.50:9200"
    )

    # HTTP rejected in production
    with pytest.raises(ValueError, match="Unsupported URL scheme"):
        validate_base_url("http://10.20.30.40:9200", allow_http=False)

    # Blocked schemes, embedded creds, query, fragment, IMDS, link-local, unspecified, multicast
    bad_urls = [
        "",
        "   ",
        "ftp://api.github.com",
        "https://",
        "https://user:pass@api.github.com",
        "https://api.github.com?token=abc",
        "https://api.github.com#frag",
        "https://169.254.169.254/latest/meta-data",
        "https://169.254.170.2/v2/credentials",
        "https://[fd00:ec2::254]/latest/meta-data",
        "https://metadata.google.internal/computeMetadata/v1",
        "https://metadata./computeMetadata/v1",
        "https://169.254.10.20",
        "https://[fe80::1]",
        "https://0.0.0.0:8080",
        "https://[::]:8080",
        "https://224.0.0.1",
        "https://[::ffff:169.254.169.254]",
    ]
    for url in bad_urls:
        with pytest.raises(ValueError):
            validate_base_url(url, allow_http=True)


async def test_read_bounded_bytes_limits_and_truncation() -> None:
    # Content-Length rejects immediately when truncate=False
    cl_resp = httpx.Response(
        200,
        headers={"Content-Length": "2048"},
        content=b"a" * 2048,
    )
    with pytest.raises(RuntimeError, match="Content-Length"):
        await read_bounded_bytes(cl_resp, 1024, truncate=False)

    # Streaming chunked body exceeds cap when truncate=False
    class _ChunkedByteStream(httpx.AsyncByteStream):
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = chunks

        async def __aiter__(self) -> AsyncIterator[bytes]:
            for chunk in self._chunks:
                yield chunk

    stream_resp = httpx.Response(200, stream=_ChunkedByteStream([b"a" * 60, b"b" * 60]))
    with pytest.raises(RuntimeError, match="max_bytes limit"):
        await read_bounded_bytes(stream_resp, 100, truncate=False)

    # Truncation mode caps cleanly at max_bytes and flags truncated=True
    trunc_resp = httpx.Response(200, stream=_ChunkedByteStream([b"a" * 60, b"b" * 60]))
    data, truncated = await read_bounded_bytes(trunc_resp, 100, truncate=True)
    assert truncated is True
    assert len(data) == 100
    assert data == (b"a" * 60) + (b"b" * 40)

    # Within limit returns truncated=False
    ok_resp = httpx.Response(200, content=b"hello")
    ok_data, ok_truncated = await read_bounded_bytes(ok_resp, 10, truncate=True)
    assert ok_data == b"hello"
    assert ok_truncated is False


# ---------------------------------------------------------------------------
# 2. LiveGitHubBackend
# ---------------------------------------------------------------------------


def test_github_input_validators() -> None:
    assert validate_repo("acme/payments-api") == "acme/payments-api"
    assert validate_repo("acme.org/service_v2") == "acme.org/service_v2"
    for bad_repo in (
        "acme",
        "acme/a/b",
        "../secret",
        "acme/..",
        "acme/foo..bar",
        "acme/payments api",
        "acme/payments?x=1",
    ):
        with pytest.raises(ValueError):
            validate_repo(bad_repo)

    assert validate_pr_number(42) == 42
    for bad_pr in (True, False, 0, -5, "42"):
        with pytest.raises(ValueError):
            validate_pr_number(bad_pr)  # type: ignore[arg-type]

    assert validate_branch("main") == "main"
    assert validate_branch("feature/fix-db-pool") == "feature%2Ffix-db-pool"
    for bad_branch in (
        "",
        "hot fix",
        "feat\nmain",
        "feat\\main",
        "feat..main",
        "main?x=1",
        "main#frag",
        "main%20x",
        "/main",
        "main/",
        ".hidden",
        "main.lock",
    ):
        with pytest.raises(ValueError):
            validate_branch(bad_branch)


async def test_live_github_backend_all_endpoints_and_ghes() -> None:
    recorded: list[httpx.Request] = []
    sample_diff = (
        "diff --git a/payments_api/pool.py b/payments_api/pool.py\n"
        "--- a/payments_api/pool.py\n"
        "+++ b/payments_api/pool.py\n"
        "@@ -1 +1 @@\n-pool=5\n+pool=50\n"
        "diff --git a/legacy.py b/dev/null\n"
        "deleted file mode 100644\n"
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        path = request.url.path
        if request.method == "GET" and path == "/api/v3/repos/acme/payments-api/pulls/43":
            if request.headers.get("accept") == "application/vnd.github.v3.diff":
                return httpx.Response(200, text=sample_diff)
            return httpx.Response(
                200,
                json={
                    "number": 43,
                    "title": "Restore DB pool",
                    "user": {"login": "oncall-sre"},
                    "state": "open",
                    "merged": False,
                    "base": {"ref": "main"},
                    "head": {"ref": "hotfix/pool", "sha": "4" * 40},
                    "body": "Restores pool_size=50",
                    "created_at": "2026-12-21T10:00:00Z",
                    "merged_at": None,
                },
            )
        if request.method == "GET" and path == "/api/v3/repos/acme/payments-api/commits":
            return httpx.Response(
                200,
                headers={"X-RateLimit-Remaining": "5"},
                json=[
                    {
                        "sha": "abc123",
                        "commit": {
                            "message": "Fix pool",
                            "author": {"name": "Alice", "date": "2026-12-21T09:00:00Z"},
                        },
                        "author": {"login": "alice-eng"},
                    }
                ],
            )
        if request.method == "GET" and path == "/api/v3/repos/acme/payments-api/issues/43/comments":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 901,
                        "user": {"login": "bob"},
                        "body": "LGTM",
                        "created_at": "2026-12-21T10:05:00Z",
                    }
                ],
            )
        if (
            request.method == "POST"
            and path == "/api/v3/repos/acme/payments-api/issues/43/comments"
        ):
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                201,
                json={
                    "id": 902,
                    "user": {"login": "guardrail-bot"},
                    "body": payload["body"],
                    "created_at": "2026-12-21T10:10:00Z",
                },
            )
        if request.method == "POST" and path == "/api/v3/repos/acme/payments-api/issues":
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                201,
                json={
                    "number": 701,
                    "title": payload["title"],
                    "body": payload["body"],
                    "labels": [{"name": lbl} for lbl in payload["labels"]],
                    "state": "open",
                    "created_at": "2026-12-21T10:15:00Z",
                },
            )
        if request.method == "PUT" and path == "/api/v3/repos/acme/payments-api/pulls/43/merge":
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"merged": True, "sha": "deadbeef", "message": f"Merged ({payload})"},
            )
        if (
            request.method == "PUT"
            and request.url.raw_path
            == b"/api/v3/repos/acme/payments-api/branches/release%2Fv1/protection"
        ):
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200, json={"enforce_admins": {"enabled": payload["enforce_admins"]}}
            )
        return httpx.Response(404, json={"message": "Not Found"})

    backend = LiveGitHubBackend(
        token="test-github-connector-token",
        base_url="https://ghes.internal.example/api/v3",
        transport=httpx.MockTransport(_handler),
    )
    try:
        pr = await backend.get_pr("acme/payments-api", 43)
        assert pr["pr_number"] == 43
        assert pr["author"] == "oncall-sre"

        diff = await backend.get_pr_diff("acme/payments-api", 43)
        assert diff["truncated"] is False
        assert diff["files_changed"] == ["payments_api/pool.py", "legacy.py"]
        assert "/dev/null" not in diff["files_changed"]

        # limit <= 0 short-circuits without HTTP call
        empty_commits = await backend.list_recent_commits("acme/payments-api", limit=0)
        assert empty_commits == {"repo": "acme/payments-api", "count": 0, "commits": []}

        commits = await backend.list_recent_commits("acme/payments-api", limit=5)
        assert commits["count"] == 1
        assert commits["commits"][0]["sha"] == "abc123"

        comments = await backend.list_pr_comments("acme/payments-api", 43)
        assert comments["count"] == 1
        assert comments["comments"][0]["id"] == "901"

        posted = await backend.post_pr_comment("acme/payments-api", 43, "Triage complete")
        assert posted["comment"]["body"] == "Triage complete"

        issue = await backend.create_issue(
            "acme/payments-api", "DB Pool Alert", "Details", labels=["sev1"]
        )
        assert issue["issue_number"] == 701
        assert issue["labels"] == ["sev1"]

        merged = await backend.merge_pr(
            "acme/payments-api", 43, head_sha="4" * 40, merge_method="squash"
        )
        assert merged["merged"] is True

        prot = await backend.update_branch_protection(
            "acme/payments-api", "release/v1", enforce_admins=True
        )
        assert prot["branch"] == "release/v1"

        with pytest.raises(ValueError, match="Invalid merge_method"):
            await backend.merge_pr(
                "acme/payments-api", 43, head_sha="4" * 40, merge_method="fast-forward"
            )

        # Verify standard GitHub headers sent on requests
        first_req = recorded[0]
        assert first_req.headers["authorization"] == "Bearer test-github-connector-token"
        assert first_req.headers["x-github-api-version"] == "2022-11-28"
        assert first_req.headers["user-agent"] == "mcp-guardrail-github-server/0.1"
    finally:
        await backend.aclose()
    assert backend.is_closed is True


async def test_live_github_backend_errors_truncation_redirects_and_lifespan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "test")
    get_settings.cache_clear()
    secret_tok = "test-github-connector-token-secret"

    def _error_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/pulls/1"):
            return httpx.Response(
                401,
                text=f"Bad credentials Bearer {secret_tok} email=ops@acme.example",
            )
        if path.endswith("/pulls/2"):
            return httpx.Response(
                403,
                headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1766330000"},
                text="API rate limit exceeded",
            )
        if path.endswith("/pulls/3"):
            return httpx.Response(403, headers={"X-RateLimit-Remaining": "50"}, text="Forbidden")
        if path.endswith("/pulls/4"):
            return httpx.Response(404, text="Not Found")
        if path.endswith("/pulls/5"):
            return httpx.Response(429, headers={"Retry-After": "60"}, text="Slow down")
        if path.endswith("/pulls/6"):
            return httpx.Response(
                500,
                json={"message": f"Internal failure Bearer {secret_tok}", "token": secret_tok},
            )
        if path.endswith("/pulls/7"):
            return httpx.Response(302, headers={"Location": "https://169.254.169.254/latest"})
        if path.endswith("/pulls/8"):
            raise httpx.ReadTimeout("upstream timed out", request=request)
        if path.endswith("/pulls/9"):
            return httpx.Response(
                200,
                text="diff --git a/big.py b/big.py\n" + ("+x = 1\n" * 50),
            )
        return httpx.Response(200, json={})

    backend = LiveGitHubBackend(
        token=secret_tok,
        max_diff_bytes=64,
        transport=httpx.MockTransport(_error_handler),
    )
    try:
        with pytest.raises(RuntimeError, match="HTTP 401") as exc_401:
            await backend.get_pr("acme/payments-api", 1)
        assert secret_tok not in str(exc_401.value)

        with pytest.raises(RuntimeError, match="rate limit exceeded.*1766330000"):
            await backend.get_pr("acme/payments-api", 2)

        with pytest.raises(RuntimeError, match="HTTP 403"):
            await backend.get_pr("acme/payments-api", 3)

        with pytest.raises(ValueError, match="resource not found"):
            await backend.get_pr("acme/payments-api", 4)

        with pytest.raises(RuntimeError, match="rate limit exceeded.*retry_after=60"):
            await backend.get_pr("acme/payments-api", 5)

        with pytest.raises(RuntimeError, match="HTTP 500") as exc_500:
            await backend.get_pr("acme/payments-api", 6)
        assert secret_tok not in str(exc_500.value)

        with pytest.raises(RuntimeError, match="redirect blocked"):
            await backend.get_pr("acme/payments-api", 7)

        with pytest.raises(RuntimeError, match="Timeout"):
            await backend.get_pr("acme/payments-api", 8)

        diff = await backend.get_pr_diff("acme/payments-api", 9)
        assert diff["truncated"] is True
        assert len(diff["diff"].encode("utf-8")) <= 64
    finally:
        await backend.aclose()

    # Missing token fails fast
    with pytest.raises(ValueError, match="GITHUB_TOKEN"):
        LiveGitHubBackend(token="")

    # Starlette lifespan closes owned backend on shutdown
    try:
        app = create_github_app(
            service_token=TEST_GITHUB_TOKEN,
        )
        assert app.state.store is not None
        with pytest.raises(ValueError, match="not both"):
            create_github_app(
                store=app.state.store, backend=backend, service_token=TEST_GITHUB_TOKEN
            )
    finally:
        get_settings.cache_clear()


async def test_build_github_backend_env_override_and_lifespan_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("GITHUB_BACKEND", "live")
    monkeypatch.setenv("GITHUB_TOKEN", "test-env-github-token")
    monkeypatch.setenv("GITHUB_API_BASE_URL", "http://10.10.0.5:8080/api/v3/")

    built = build_github_backend(GatewaySettings(GITHUB_BACKEND="mock"))
    assert isinstance(built, LiveGitHubBackend)
    await built.aclose()

    # Lifespan shutdown closes owned LiveGitHubBackend automatically
    app = create_github_app(service_token=TEST_GITHUB_TOKEN)
    assert isinstance(app.state.backend, LiveGitHubBackend)
    assert app.state.store is None
    assert app.state.backend.is_closed is False
    async with app.router.lifespan_context(app):
        assert app.state.backend.is_closed is False
    assert app.state.backend.is_closed is True


# ---------------------------------------------------------------------------
# 3. DatadogLogsBackend
# ---------------------------------------------------------------------------


def test_logs_validators_and_escapers() -> None:
    assert validate_service_name("payments-api") == "payments-api"
    with pytest.raises(ValueError):
        validate_service_name("payments api; DROP")

    assert validate_trace_id("tr-pay-9001") == "tr-pay-9001"
    with pytest.raises(ValueError):
        validate_trace_id("tr/../../etc")

    assert validate_log_level(" warn ") == "WARN"
    with pytest.raises(ValueError):
        validate_log_level("VERBOSE")

    sanitized = sanitize_free_text_query("timeout\x00\r\nAND status:ok")
    assert "\x00" not in sanitized
    assert "\r" not in sanitized
    assert "\n" not in sanitized
    assert len(sanitize_free_text_query("a" * 800)) == 512

    assert escape_datadog_phrase('foo"bar\\baz') == '"foo\\"bar\\\\baz"'

    assert validate_opensearch_index("logs-*") == "logs-*"
    for bad_idx in ("", "../secrets", "Logs-*", "logs/.."):
        with pytest.raises(ValueError):
            validate_opensearch_index(bad_idx)


async def test_datadog_logs_backend_endpoints_security_and_lifecycle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests_seen: list[tuple[httpx.Request, dict[str, Any]]] = []
    dd_api_secret = "test-dd-api-key-value"
    dd_app_secret = "test-dd-app-key-value"

    def _dd_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        requests_seen.append((request, body))
        if request.url.path == "/api/v2/logs/events/search":
            query_str = body["filter"]["query"]
            if "service:err-500" in query_str:
                return httpx.Response(
                    500,
                    json={
                        "errors": [f"upstream err Bearer {dd_api_secret}"],
                        "api_key": dd_api_secret,
                    },
                )
            if "service:redirect-svc" in query_str:
                return httpx.Response(302, headers={"Location": "https://169.254.169.254/"})
            if "service:oversized-svc" in query_str:
                return httpx.Response(200, headers={"Content-Length": "2097152"}, content=b"{}")
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "ev-1",
                            "attributes": {
                                "timestamp": "2026-12-21T10:00:00Z",
                                "status": "error",
                                "service": "payments-api",
                                "host": "10.24.12.8",
                                "message": "Pool exhausted",
                                "attributes": {
                                    "trace_id": "tr-dd-1",
                                    "error": {"stack": "Traceback..."},
                                },
                            },
                        }
                    ]
                },
            )
        if request.url.path == "/api/v2/logs/analytics/aggregate":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "buckets": [
                            {"by": {"service": "payments-api"}, "computes": {"c0": 42}},
                            {"by": {"service": "auth-service"}, "computes": {"c0": 11}},
                        ]
                    }
                },
            )
        return httpx.Response(404, text="Not Found")

    # Site resolution builds https://api.<site>
    dd_eu = DatadogLogsBackend(
        api_key=dd_api_secret,
        app_key=dd_app_secret,
        site="datadoghq.eu",
        transport=httpx.MockTransport(_dd_handler),
    )
    try:
        assert str(dd_eu._client.base_url).rstrip("/") == "https://api.datadoghq.eu"

        logs = await dd_eu.query_logs(
            "payments-api",
            level="error",
            query='pool "limit"\nOR *',
            limit=10,
        )
        assert len(logs) == 1
        assert set(logs[0].keys()) == {
            "timestamp",
            "level",
            "trace_id",
            "service",
            "host_ip",
            "message",
            "stack_trace",
        }
        assert logs[0]["level"] == "ERROR"
        assert logs[0]["trace_id"] == "tr-dd-1"

        sent_req, sent_body = requests_seen[0]
        assert sent_req.headers["dd-api-key"] == dd_api_secret
        assert sent_req.headers["dd-application-key"] == dd_app_secret
        assert (
            sent_body["filter"]["query"]
            == 'service:payments-api status:error "pool \\"limit\\" OR *"'
        )

        trace = await dd_eu.get_trace("tr-dd-1")
        assert len(trace) == 1
        assert requests_seen[1][1]["filter"]["query"] == "@trace_id:tr-dd-1 OR @dd.trace_id:tr-dd-1"

        services = await dd_eu.list_services()
        assert [s["service"] for s in services] == ["auth-service", "payments-api"]
        assert services[1]["entry_count"] == 42

        assert await dd_eu.query_logs("payments-api", limit=0) == []

        with pytest.raises(RuntimeError, match="HTTP 500") as exc_500:
            await dd_eu.query_logs("err-500")
        assert dd_api_secret not in str(exc_500.value)

        with pytest.raises(RuntimeError, match="redirect blocked"):
            await dd_eu.query_logs("redirect-svc")

        with pytest.raises(RuntimeError, match="Content-Length"):
            await dd_eu.query_logs("oversized-svc")
    finally:
        await dd_eu.aclose()
    assert dd_eu.is_closed is True

    with pytest.raises(ValueError, match="DATADOG_API_KEY"):
        DatadogLogsBackend(api_key="", app_key="app")
    with pytest.raises(ValueError, match="DATADOG_APP_KEY"):
        DatadogLogsBackend(api_key="api", app_key="")

    # Explicit DATADOG_API_BASE_URL via build_logs_backend + Starlette lifespan close
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("LOGS_BACKEND", "datadog")
    monkeypatch.setenv("DATADOG_API_KEY", dd_api_secret)
    monkeypatch.setenv("DATADOG_APP_KEY", dd_app_secret)
    monkeypatch.setenv("DATADOG_API_BASE_URL", "http://10.0.0.8:8080")
    built = build_logs_backend(GatewaySettings(LOGS_BACKEND="mock"))
    assert isinstance(built, DatadogLogsBackend)
    await built.aclose()

    app = create_logs_app(service_token=TEST_LOGS_TOKEN)
    assert isinstance(app.state.backend, DatadogLogsBackend)
    async with app.router.lifespan_context(app):
        assert app.state.backend.is_closed is False
    assert app.state.backend.is_closed is True


# ---------------------------------------------------------------------------
# 4. OpenSearchLogsBackend
# ---------------------------------------------------------------------------


async def test_opensearch_logs_backend_dsl_auth_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests_seen: list[tuple[httpx.Request, dict[str, Any]]] = []
    os_password = "test-opensearch-password-value"

    def _os_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        requests_seen.append((request, body))
        assert "query_string" not in json.dumps(body)
        if request.url.path != "/logs-*/_search":
            return httpx.Response(404, text="index missing")
        raw_body = json.dumps(body)
        if "err-svc" in raw_body:
            return httpx.Response(
                502,
                json={"error": f"bad gateway Bearer {os_password}", "password": os_password},
            )
        if "redirect-svc" in raw_body:
            return httpx.Response(302, headers={"Location": "https://metadata.google.internal/"})
        if "oversized-svc" in raw_body:
            return httpx.Response(200, headers={"Content-Length": "9999999"}, content=b"{}")
        if "aggs" in body:
            return httpx.Response(
                200,
                json={
                    "aggregations": {
                        "services": {
                            "buckets": [
                                {
                                    "key": "checkout-service",
                                    "doc_count": 15,
                                    "errors": {"doc_count": 3},
                                    "warns": {"doc_count": 2},
                                    "latest_timestamp": {"value_as_string": "2026-12-21T11:00:00Z"},
                                }
                            ]
                        }
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "hits": {
                    "hits": [
                        {
                            "_source": {
                                "@timestamp": "2026-12-21T11:00:00Z",
                                "level": "warn",
                                "trace_id": "tr-os-77",
                                "service": "checkout-service",
                                "host_ip": "10.24.10.21",
                                "message": "Redis near OOM",
                                "stack_trace": None,
                            }
                        }
                    ]
                }
            },
        )

    backend = OpenSearchLogsBackend(
        url="https://10.40.20.10:9200",
        index="logs-*",
        username="os-reader",
        password=os_password,
        transport=httpx.MockTransport(_os_handler),
    )
    try:
        entries = await backend.query_logs(
            "checkout-service", level="warn", query="Redis OOM", limit=10
        )
        assert len(entries) == 1
        assert set(entries[0].keys()) == {
            "timestamp",
            "level",
            "trace_id",
            "service",
            "host_ip",
            "message",
            "stack_trace",
        }
        assert entries[0]["level"] == "WARN"
        assert entries[0]["timestamp"] == "2026-12-21T11:00:00Z"

        req0, body0 = requests_seen[0]
        assert req0.headers["authorization"].startswith("Basic ")
        assert body0["query"]["bool"]["filter"] == [
            {"term": {"service.keyword": "checkout-service"}},
            {"term": {"level.keyword": "WARN"}},
        ]
        assert body0["query"]["bool"]["must"][0]["multi_match"]["query"] == "Redis OOM"

        trace = await backend.get_trace("tr-os-77")
        assert len(trace) == 1
        assert requests_seen[1][1]["query"]["bool"]["filter"] == [
            {"term": {"trace_id.keyword": "tr-os-77"}}
        ]

        svcs = await backend.list_services()
        assert svcs == [
            {
                "service": "checkout-service",
                "entry_count": 15,
                "error_count": 3,
                "warn_count": 2,
                "latest_timestamp": "2026-12-21T11:00:00Z",
            }
        ]

        with pytest.raises(RuntimeError, match="HTTP 502") as exc_502:
            await backend.query_logs("err-svc")
        assert os_password not in str(exc_502.value)

        with pytest.raises(RuntimeError, match="redirect blocked"):
            await backend.query_logs("redirect-svc")

        with pytest.raises(RuntimeError, match="Content-Length"):
            await backend.query_logs("oversized-svc")
    finally:
        await backend.aclose()
    assert backend.is_closed is True

    # Partial credentials rejected; production without creds rejected
    with pytest.raises(ValueError, match="both be set"):
        OpenSearchLogsBackend(
            url="https://10.40.20.10:9200", username="os-reader", password=None, allow_http=True
        )
    with pytest.raises(ValueError, match="required in production"):
        OpenSearchLogsBackend(url="https://10.40.20.10:9200", allow_http=False)

    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("LOGS_BACKEND", "opensearch")
    monkeypatch.setenv("OPENSEARCH_URL", "http://192.168.10.10:9200")
    monkeypatch.setenv("OPENSEARCH_INDEX", "app-logs-*")
    built = build_logs_backend(GatewaySettings(LOGS_BACKEND="mock"))
    assert isinstance(built, OpenSearchLogsBackend)
    await built.aclose()


# ---------------------------------------------------------------------------
# 5. Full Gateway /mcp E2E with Live Connectors on MockTransport
# ---------------------------------------------------------------------------


@asynccontextmanager
async def _open_gateway_mcp(
    app: Any,
    token: str,
    *,
    headers: dict[str, str] | None = None,
) -> AsyncIterator[ClientSession]:
    req_headers = {"Authorization": f"Bearer {token}"}
    if headers:
        req_headers.update(headers)
    async with (
        streamablehttp_client(
            "http://testserver/mcp",
            headers=req_headers,
            httpx_client_factory=make_asgi_client_factory(app),
        ) as (read_stream, write_stream, _get_session_id),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()
        yield session


@pytest.mark.parametrize("logs_variant", ["datadog", "opensearch"])
async def test_gateway_e2e_with_live_connectors(logs_variant: str) -> None:
    clock = MutableClock()
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    session_factory: async_sessionmaker[AsyncSession] = create_session_factory(engine)

    github_calls: list[httpx.Request] = []

    def _gh_handler(request: httpx.Request) -> httpx.Response:
        github_calls.append(request)
        if (
            request.method == "POST"
            and request.url.path == "/repos/acme/payments-api/issues/43/comments"
        ):
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                201,
                json={
                    "id": 801,
                    "user": {"login": "mcp-guardrail-bot"},
                    "body": payload["body"],
                    "created_at": "2026-12-21T12:00:00Z",
                },
            )
        return httpx.Response(404, json={"message": "Not Found"})

    def _dd_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "id": "dd-1",
                        "attributes": {
                            "timestamp": "2026-12-21T12:00:00Z",
                            "status": "error",
                            "service": "payments-api",
                            "host": "10.24.12.8",
                            "message": (
                                "Failure with header Bearer synthetic-live-bearer-token-9999 "
                                "contact oncall-sre@acme.example"
                            ),
                            "attributes": {"trace_id": "tr-live-1"},
                        },
                    }
                ]
            },
        )

    def _os_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "hits": {
                    "hits": [
                        {
                            "_source": {
                                "@timestamp": "2026-12-21T12:00:00Z",
                                "level": "ERROR",
                                "trace_id": "tr-live-1",
                                "service": "payments-api",
                                "host_ip": "10.24.12.8",
                                "message": (
                                    "Failure with header Bearer synthetic-live-bearer-token-9999 "
                                    "contact oncall-sre@acme.example"
                                ),
                                "stack_trace": None,
                            }
                        }
                    ]
                }
            },
        )

    live_gh = LiveGitHubBackend(
        token="test-e2e-github-token",
        transport=httpx.MockTransport(_gh_handler),
    )
    if logs_variant == "datadog":
        live_logs: DatadogLogsBackend | OpenSearchLogsBackend = DatadogLogsBackend(
            api_key="test-e2e-dd-api",
            app_key="test-e2e-dd-app",
            transport=httpx.MockTransport(_dd_handler),
        )
    else:
        live_logs = OpenSearchLogsBackend(
            url="https://10.40.20.10:9200",
            username="os-reader",
            password="test-e2e-os-password",
            transport=httpx.MockTransport(_os_handler),
        )

    settings = GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        REAPER_ENABLED=False,
        DOWNSTREAM_REDISCOVERY_INTERVAL_SECONDS=0.0,
    )
    async with AsyncExitStack() as stack:
        logs_app = create_logs_app(backend=live_logs, service_token=TEST_LOGS_TOKEN)
        github_app = create_github_app(backend=live_gh, service_token=TEST_GITHUB_TOKEN)
        runbooks_app = create_runbooks_app(
            session_factory=session_factory,
            service_token=TEST_RUNBOOKS_TOKEN,
            auto_seed=True,
        )
        await stack.enter_async_context(logs_app.router.lifespan_context(logs_app))
        await stack.enter_async_context(github_app.router.lifespan_context(github_app))
        await stack.enter_async_context(runbooks_app.router.lifespan_context(runbooks_app))

        configs = [
            DownstreamServerConfig(
                name="logs",
                url="http://testserver/mcp",
                service_token=TEST_LOGS_TOKEN,
                asgi_app=logs_app,
            ),
            DownstreamServerConfig(
                name="github",
                url="http://testserver/mcp",
                service_token=TEST_GITHUB_TOKEN,
                asgi_app=github_app,
            ),
            DownstreamServerConfig(
                name="runbooks",
                url="http://testserver/mcp",
                service_token=TEST_RUNBOOKS_TOKEN,
                asgi_app=runbooks_app,
            ),
        ]
        gateway_app = create_gateway_app(
            settings=settings,
            session_factory=session_factory,
            downstream_configs=configs,
            utc_clock=clock.utc_now,
            monotonic_clock=clock.monotonic_now,
        )
        await stack.enter_async_context(gateway_app.router.lifespan_context(gateway_app))

        intake_tok = mint_jwt(role="intake", sub="intake-1")
        triage_tok = mint_jwt(role="triage_agent", sub="triage-1")
        approver_tok = mint_jwt(role="approver", sub="approver-1")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway_app),
            base_url="http://testserver",
        ) as http_client:
            inc_resp = await http_client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "Live connector E2E",
                    "description": "Test live connector routing with incident tracking",
                },
            )
            assert inc_resp.status_code == 201
            incident_id = str(inc_resp.json()["id"])

        # 1. Live log query returns untrusted provenance & inbound-redacted secrets
        async with _open_gateway_mcp(
            gateway_app, triage_tok, headers={"X-Incident-Id": incident_id}
        ) as session:
            res = await session.call_tool("logs__query_logs", {"service": "payments-api"})
            data = _extract_mcp_payload(res)
            assert data["_provenance"]["untrusted"] is True
            msg = data["entries"][0]["message"]
            assert "synthetic-live-bearer-token-9999" not in msg
            assert "oncall-sre@acme.example" not in msg
            assert "[REDACTED:BEARER_TOKEN]" in msg
            assert "[REDACTED:EMAIL]" in msg
            # RFC-1918 IP preserved for SRE triage
            assert data["entries"][0]["host_ip"] == "10.24.12.8"

            # 2. ABAC denial & RBAC merge_pr denial never reach GitHub MockTransport
            abac_res = await session.call_tool(
                "github__get_pr", {"repo": "other-org/prod-secrets", "pr_number": 1}
            )
            assert abac_res.isError
            abac_denied = _extract_mcp_payload(abac_res)
            assert abac_denied["code"] == "POLICY_DENIED"

            rbac_res = await session.call_tool(
                "github__merge_pr",
                {"repo": "acme/payments-api", "pr_number": 43, "head_sha": "4" * 40},
            )
            assert rbac_res.isError
            rbac_denied = _extract_mcp_payload(rbac_res)
            assert rbac_denied["code"] == "POLICY_DENIED"
            assert len(github_calls) == 0

        # 3. HITL write with outbound secret redaction
        async with _open_gateway_mcp(
            gateway_app,
            triage_tok,
            headers={"Idempotency-Key": "idem-live-gh-1", "X-Incident-Id": incident_id},
        ) as session:
            pending_res = await session.call_tool(
                "github__post_pr_comment",
                {
                    "repo": "acme/payments-api",
                    "pr_number": 43,
                    "body": (
                        "Root cause found; notify owner@acme.example with "
                        "Bearer outbound-secret-token-42"
                    ),
                },
            )
            assert pending_res.isError
            pending = _extract_mcp_payload(pending_res)
            assert pending["code"] == "APPROVAL_REQUIRED"
            approval_id = pending["details"]["approval_id"]
            assert len(github_calls) == 0

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway_app),
            base_url="http://testserver",
        ) as http_client:
            approve_resp = await http_client.post(
                f"/v1/approvals/{approval_id}/approve",
                headers={"Authorization": f"Bearer {approver_tok}"},
                json={"reason": "Approved live PR comment"},
            )
            assert approve_resp.status_code == 200

        async with _open_gateway_mcp(
            gateway_app,
            triage_tok,
            headers={
                "X-Approval-Id": approval_id,
                "Idempotency-Key": "idem-live-gh-1",
                "X-Incident-Id": incident_id,
            },
        ) as session:
            approved_res = _extract_mcp_payload(
                await session.call_tool(
                    "github__post_pr_comment",
                    {
                        "repo": "acme/payments-api",
                        "pr_number": 43,
                        "body": (
                            "Root cause found; notify owner@acme.example with "
                            "Bearer outbound-secret-token-42"
                        ),
                    },
                )
            )
            assert approved_res["pr_number"] == 43
            assert len(github_calls) == 1
            sent_body = json.loads(github_calls[0].content.decode("utf-8"))["body"]
            assert "owner@acme.example" not in sent_body
            assert "outbound-secret-token-42" not in sent_body
            assert "[REDACTED:EMAIL]" in sent_body
            assert "[REDACTED:BEARER_TOKEN]" in sent_body
            assert "<!-- mcp-guardrail-idempotency:idem_" in sent_body

    await live_gh.aclose()
    await live_logs.aclose()
    await engine.dispose()


# ---------------------------------------------------------------------------
# 6. Static Compose Connector Secret Isolation
# ---------------------------------------------------------------------------


def test_compose_connector_secret_isolation() -> None:
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

    assert compose["networks"]["south_net"]["internal"] is True

    services = compose["services"]
    for isolated_service in ("gateway", "agent-worker", "runbooks-server"):
        env_keys = set(services[isolated_service].get("environment", {}).keys())
        for key in env_keys:
            assert not key.startswith("GITHUB_"), f"{isolated_service} must not receive {key}"
            assert not key.startswith("DATADOG_"), f"{isolated_service} must not receive {key}"
            assert not key.startswith("OPENSEARCH_"), f"{isolated_service} must not receive {key}"
            assert key != "LOGS_BACKEND", f"{isolated_service} must not receive {key}"

    gh_env = set(services["github-server"]["environment"].keys())
    assert "GITHUB_BACKEND" in gh_env
    assert "GITHUB_TOKEN" in gh_env
    assert not any(k.startswith(("DATADOG_", "OPENSEARCH_", "LOGS_")) for k in gh_env)

    logs_env = set(services["logs-server"]["environment"].keys())
    assert "LOGS_BACKEND" in logs_env
    assert "DATADOG_API_KEY" in logs_env
    assert "OPENSEARCH_URL" in logs_env
    assert not any(k.startswith("GITHUB_") for k in logs_env)
