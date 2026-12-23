"""Pluggable logs backends (mock store, Datadog Logs API v2, and OpenSearch JSON DSL)."""

import copy
import json
import os
import re
from typing import Any, Protocol
from urllib.parse import quote

import httpx

from apps.mcp_servers.http_utils import (
    raise_for_upstream_error,
    read_bounded_bytes,
    validate_base_url,
)
from apps.shared.config import GatewaySettings, get_settings

_SERVICE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_TRACE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_OPENSEARCH_INDEX_RE = re.compile(r"^[a-z0-9][a-z0-9_.*-]{0,127}$")
_DATADOG_SITE_RE = re.compile(r"^[A-Za-z0-9.-]{1,128}$")
_VALID_LOG_LEVELS = frozenset(
    {"TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "FATAL", "CRITICAL"}
)


def validate_service_name(service: str) -> str:
    """Validate a service identifier against strict allowlisted characters."""
    if not isinstance(service, str) or not _SERVICE_RE.fullmatch(service):
        raise ValueError(f"Invalid service name '{service}'")
    return service


def validate_trace_id(trace_id: str) -> str:
    """Validate a distributed trace identifier against strict allowlisted characters."""
    if not isinstance(trace_id, str) or not _TRACE_ID_RE.fullmatch(trace_id):
        raise ValueError(f"Invalid trace_id '{trace_id}'")
    return trace_id


def validate_log_level(level: str) -> str:
    """Validate and normalize a log severity level."""
    if not isinstance(level, str):
        raise ValueError("Log level must be a string")
    normalized = level.strip().upper()
    if normalized not in _VALID_LOG_LEVELS:
        raise ValueError(
            f"Invalid log level '{level}'; expected one of {sorted(_VALID_LOG_LEVELS)}"
        )
    return normalized


def sanitize_free_text_query(query: str) -> str:
    """Strip null bytes and newlines from a free-text query and cap length at 512 chars."""
    if not isinstance(query, str):
        raise ValueError("query must be a string")
    cleaned = query.replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()
    return cleaned[:512]


def escape_datadog_phrase(text: str) -> str:
    """Escape backslashes and double quotes and wrap text as a Datadog phrase literal."""
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def validate_opensearch_index(index: str) -> str:
    """Validate an OpenSearch index or index pattern against path-traversal characters."""
    if not isinstance(index, str) or not _OPENSEARCH_INDEX_RE.fullmatch(index) or ".." in index:
        raise ValueError(f"Invalid OpenSearch index '{index}'")
    return index


_SEED_LOG_ENTRIES: list[dict[str, Any]] = [
    {
        "timestamp": "2026-12-14T18:01:04Z",
        "level": "INFO",
        "trace_id": "tr-pay-9001",
        "service": "checkout-service",
        "host_ip": "10.24.10.14",
        "message": "Initiating payment capture for order=ord_88219 amount_cents=14900",
        "stack_trace": None,
    },
    {
        "timestamp": "2026-12-14T18:01:06Z",
        "level": "WARN",
        "trace_id": "tr-pay-9001",
        "service": "payments-api",
        "host_ip": "10.24.12.8",
        "message": "SQLAlchemy QueuePool utilization at 100% (checked_out=5, overflow=0)",
        "stack_trace": None,
    },
    {
        "timestamp": "2026-12-14T18:01:08Z",
        "level": "ERROR",
        "trace_id": "tr-pay-9001",
        "service": "payments-api",
        "host_ip": "10.24.12.8",
        "message": (
            "HTTP 500 POST /v1/payments/capture: QueuePool limit of size 5 overflow 0 "
            "reached, connection timed out, timeout 2.00"
        ),
        "stack_trace": (
            "Traceback (most recent call last):\n"
            '  File "/app/payments_api/routes/capture.py", line 84, in capture_payment\n'
            "    async with db_pool.acquire() as conn:\n"
            '  File "/app/payments_api/db/pool.py", line 42, in acquire\n'
            "    raise TimeoutError('QueuePool limit of size 5 overflow 0 reached')\n"
            "sqlalchemy.exc.TimeoutError: QueuePool limit of size 5 overflow 0 reached"
        ),
    },
    {
        "timestamp": "2026-12-14T18:01:09Z",
        "level": "ERROR",
        "trace_id": "tr-pay-9001",
        "service": "checkout-service",
        "host_ip": "10.24.10.14",
        "message": "Upstream payments-api returned status=500 for order=ord_88219",
        "stack_trace": (
            "httpx.HTTPStatusError: Server error '500 Internal Server Error' for url "
            "'http://payments-api.internal/v1/payments/capture'"
        ),
    },
    {
        "timestamp": "2026-12-14T18:02:15Z",
        "level": "ERROR",
        "trace_id": "tr-pay-9002",
        "service": "payments-api",
        "host_ip": "10.24.12.19",
        "message": (
            "PostgreSQL connection acquisition failed after PR #42 pool_size=5 rollout; "
            "24 active idle-in-transaction sessions observed"
        ),
        "stack_trace": (
            "sqlalchemy.exc.TimeoutError: QueuePool limit of size 5 overflow 0 reached, "
            "connection timed out, timeout 2.00"
        ),
    },
    {
        "timestamp": "2026-12-14T18:03:22Z",
        "level": "WARN",
        "trace_id": "tr-whk-5510",
        "service": "payments-api",
        "host_ip": "10.24.12.8",
        "message": "Outbound Stripe webhook dispatch latency exceeded 4800ms threshold",
        "stack_trace": None,
    },
    {
        "timestamp": "2026-12-14T18:03:27Z",
        "level": "ERROR",
        "trace_id": "tr-whk-5510",
        "service": "billing-worker",
        "host_ip": "192.168.20.33",
        "message": (
            "HTTP 502 Bad Gateway delivering invoice.payment_succeeded webhook after 5000ms timeout"
        ),
        "stack_trace": (
            "Traceback (most recent call last):\n"
            '  File "/app/billing_worker/webhooks.py", line 119, in deliver_webhook\n'
            "    resp = await client.post(endpoint_url, json=payload, timeout=5.0)\n"
            "httpx.ReadTimeout: timed out waiting for webhook ACK (502 upstream proxy)"
        ),
    },
    {
        "timestamp": "2026-12-14T18:04:10Z",
        "level": "WARN",
        "trace_id": "tr-chk-4042",
        "service": "checkout-service",
        "host_ip": "10.24.10.21",
        "message": (
            "Redis cluster memory utilization at 97.8% (used_memory=3.91GB/4.00GB); "
            "volatile-lru eviction spike detected"
        ),
        "stack_trace": None,
    },
    {
        "timestamp": "2026-12-14T18:04:14Z",
        "level": "ERROR",
        "trace_id": "tr-chk-4042",
        "service": "checkout-service",
        "host_ip": "10.24.10.21",
        "message": (
            "Redis OOM command not allowed when used memory > 'maxmemory' on SET cart:usr_4410"
        ),
        "stack_trace": (
            "Traceback (most recent call last):\n"
            '  File "/app/checkout_service/cart_cache.py", line 63, in save_cart_snapshot\n'
            "    await redis.set(f'cart:{user_id}', serialized_blob)\n"
            "redis.exceptions.ResponseError: OOM command not allowed when used memory > 'maxmemory'"
        ),
    },
    {
        "timestamp": "2026-12-14T18:05:01Z",
        "level": "WARN",
        "trace_id": "tr-auth-3109",
        "service": "auth-service",
        "host_ip": "172.16.8.15",
        "message": (
            "JWKS cache hit returned stale kid=k2026-11 while verifying JWT; clock skew +4.2s"
        ),
        "stack_trace": None,
    },
    {
        "timestamp": "2026-12-14T18:05:02Z",
        "level": "ERROR",
        "trace_id": "tr-auth-3109",
        "service": "auth-service",
        "host_ip": "172.16.8.15",
        "message": (
            "HTTP 401 token validation failed: ImmatureSignatureError (iat in future by 4s, "
            "leeway=0s)"
        ),
        "stack_trace": (
            "Traceback (most recent call last):\n"
            '  File "/app/auth_service/jwt_verifier.py", line 51, in verify_access_token\n'
            "    return jwt.decode(token, key, algorithms=['RS256'], leeway=0)\n"
            "jwt.exceptions.ImmatureSignatureError: The token is not yet valid (iat)"
        ),
    },
    {
        "timestamp": "2026-12-14T18:06:00Z",
        "level": "INFO",
        "trace_id": "tr-bil-7701",
        "service": "billing-worker",
        "host_ip": "192.168.20.34",
        "message": "Reconciliation batch completed: 412 invoices settled, 3 queued for retry",
        "stack_trace": None,
    },
]


def _normalize_entry(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "timestamp": str(entry["timestamp"]),
        "level": str(entry.get("level", "INFO")).upper(),
        "trace_id": str(entry["trace_id"]),
        "service": str(entry["service"]),
        "host_ip": str(entry.get("host_ip", "10.0.0.1")),
        "message": str(entry["message"]),
        "stack_trace": entry.get("stack_trace"),
    }


class LogsStore:
    """In-memory read-only log store with deterministic seed data and eval injection hooks."""

    def __init__(self, initial_entries: list[dict[str, Any]] | None = None) -> None:
        seed = initial_entries if initial_entries is not None else _SEED_LOG_ENTRIES
        self._seed_entries: list[dict[str, Any]] = [_normalize_entry(item) for item in seed]
        self._entries: list[dict[str, Any]] = copy.deepcopy(self._seed_entries)

    def add_entries(self, entries: list[dict[str, Any]]) -> int:
        """Append synthetic log entries for scenario or eval injection."""
        normalized = [_normalize_entry(item) for item in entries]
        self._entries.extend(normalized)
        return len(normalized)

    def reset(self) -> None:
        """Reset store contents back to the initial seeded baseline."""
        self._entries = copy.deepcopy(self._seed_entries)

    def query_logs(
        self,
        service: str,
        level: str | None = None,
        query: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Return matching logs for a service ordered newest-first."""
        if limit <= 0:
            return []
        bounded_limit = min(limit, 200)
        level_upper = level.upper() if level else None
        query_lower = query.lower() if query else None

        matches: list[dict[str, Any]] = []
        for entry in self._entries:
            if entry["service"] != service:
                continue
            if level_upper is not None and entry["level"] != level_upper:
                continue
            if query_lower is not None:
                haystack = " ".join(
                    [
                        entry["message"],
                        entry["stack_trace"] or "",
                        entry["trace_id"],
                        entry["host_ip"],
                    ]
                ).lower()
                if query_lower not in haystack:
                    continue
            matches.append(copy.deepcopy(entry))

        matches.sort(key=lambda item: item["timestamp"], reverse=True)
        return matches[:bounded_limit]

    def get_trace(self, trace_id: str) -> list[dict[str, Any]]:
        """Return all log spans sharing a trace_id ordered chronologically."""
        spans = [copy.deepcopy(entry) for entry in self._entries if entry["trace_id"] == trace_id]
        spans.sort(key=lambda item: item["timestamp"])
        return spans

    def list_services(self) -> list[dict[str, Any]]:
        """Return summary statistics for every service present in the store."""
        by_service: dict[str, dict[str, Any]] = {}
        for entry in self._entries:
            svc = entry["service"]
            summary = by_service.get(svc)
            if summary is None:
                summary = {
                    "service": svc,
                    "entry_count": 0,
                    "error_count": 0,
                    "warn_count": 0,
                    "latest_timestamp": entry["timestamp"],
                }
                by_service[svc] = summary
            summary["entry_count"] += 1
            if entry["level"] == "ERROR":
                summary["error_count"] += 1
            elif entry["level"] == "WARN":
                summary["warn_count"] += 1
            if entry["timestamp"] > summary["latest_timestamp"]:
                summary["latest_timestamp"] = entry["timestamp"]

        return [by_service[name] for name in sorted(by_service)]


class LogsBackend(Protocol):
    """Protocol implemented by mock, Datadog, and OpenSearch logs backends."""

    async def query_logs(
        self,
        service: str,
        level: str | None = None,
        query: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]: ...

    async def get_trace(self, trace_id: str) -> list[dict[str, Any]]: ...

    async def list_services(self) -> list[dict[str, Any]]: ...

    async def aclose(self) -> None: ...


class MockLogsBackend:
    """Async adapter wrapping the in-memory LogsStore."""

    def __init__(self, store: LogsStore | None = None) -> None:
        self._store = store if store is not None else LogsStore()

    @property
    def store(self) -> LogsStore:
        """Return the underlying in-memory LogsStore."""
        return self._store

    async def query_logs(
        self,
        service: str,
        level: str | None = None,
        query: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        return self._store.query_logs(service=service, level=level, query=query, limit=limit)

    async def get_trace(self, trace_id: str) -> list[dict[str, Any]]:
        return self._store.get_trace(trace_id=trace_id)

    async def list_services(self) -> list[dict[str, Any]]:
        return self._store.list_services()

    async def aclose(self) -> None:
        return None


class _BaseHttpLogsBackend:
    """Shared bounded JSON POST helper for HTTP-backed observability connectors."""

    _service_label: str
    _client: httpx.AsyncClient
    _max_response_bytes: int

    @property
    def is_closed(self) -> bool:
        """Return whether the underlying httpx client has been closed."""
        return self._client.is_closed

    async def aclose(self) -> None:
        """Close the underlying async HTTP client."""
        await self._client.aclose()

    async def _post_json(
        self,
        path: str,
        operation: str,
        payload: dict[str, Any],
    ) -> Any:
        try:
            async with self._client.stream("POST", path, json=payload) as response:
                if 300 <= response.status_code < 400:
                    raise RuntimeError(
                        f"{self._service_label} {operation}: unexpected redirect blocked "
                        f"(HTTP {response.status_code})"
                    )
                if response.status_code >= 400:
                    err_bytes, _ = await read_bounded_bytes(response, 4096, truncate=True)
                    excerpt = err_bytes.decode("utf-8", errors="replace")
                    raise_for_upstream_error(
                        self._service_label,
                        operation,
                        response,
                        body_excerpt=excerpt,
                    )
                raw_bytes, _ = await read_bounded_bytes(
                    response,
                    self._max_response_bytes,
                    truncate=False,
                )
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            raise RuntimeError(
                f"{self._service_label} {operation}: upstream request failed ({type(exc).__name__})"
            ) from None

        try:
            return json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"{self._service_label} {operation}: invalid JSON payload ({type(exc).__name__})"
            ) from None


def _normalize_datadog_event(
    item: dict[str, Any],
    *,
    fallback_service: str = "",
    fallback_trace_id: str = "",
) -> dict[str, Any]:
    attrs = item.get("attributes") or {}
    custom = attrs.get("attributes") or {}
    dd_raw = custom.get("dd")
    dd_meta: dict[str, Any] = dd_raw if isinstance(dd_raw, dict) else {}
    error_raw = custom.get("error")
    error_meta: dict[str, Any] = error_raw if isinstance(error_raw, dict) else {}
    network_raw = custom.get("network")
    network_meta: dict[str, Any] = network_raw if isinstance(network_raw, dict) else {}
    client_raw = network_meta.get("client")
    client_meta: dict[str, Any] = client_raw if isinstance(client_raw, dict) else {}

    trace_id = (
        custom.get("trace_id")
        or dd_meta.get("trace_id")
        or attrs.get("trace_id")
        or fallback_trace_id
    )
    host_ip = custom.get("host_ip") or attrs.get("host") or client_meta.get("ip") or "unknown"
    stack_trace = error_meta.get("stack") if error_meta else custom.get("stack_trace")

    return {
        "timestamp": str(attrs.get("timestamp") or ""),
        "level": str(attrs.get("status") or custom.get("level") or "INFO").upper(),
        "trace_id": str(trace_id or ""),
        "service": str(attrs.get("service") or custom.get("service") or fallback_service),
        "host_ip": str(host_ip),
        "message": str(attrs.get("message") or ""),
        "stack_trace": str(stack_trace) if stack_trace is not None else None,
    }


class DatadogLogsBackend(_BaseHttpLogsBackend):
    """Async Datadog Logs API v2 connector with strict query escaping and SSRF protection."""

    _service_label = "datadog"

    def __init__(
        self,
        *,
        api_key: str,
        app_key: str,
        site: str = "datadoghq.com",
        base_url: str | None = None,
        lookback_hours: int = 24,
        timeout_seconds: float = 15.0,
        max_response_bytes: int = 1048576,
        allow_http: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("DATADOG_API_KEY must be configured for DatadogLogsBackend")
        if not app_key or not app_key.strip():
            raise ValueError("DATADOG_APP_KEY must be configured for DatadogLogsBackend")
        if lookback_hours <= 0:
            raise ValueError("DATADOG_LOOKBACK_HOURS must be positive")

        if base_url and base_url.strip():
            resolved_url = validate_base_url(base_url, allow_http=allow_http)
        else:
            clean_site = site.strip()
            if not _DATADOG_SITE_RE.fullmatch(clean_site):
                raise ValueError(f"Invalid DATADOG_SITE '{site}'")
            resolved_url = validate_base_url(f"https://api.{clean_site}", allow_http=allow_http)

        self._lookback_hours = lookback_hours
        self._max_response_bytes = max_response_bytes
        client_kwargs: dict[str, Any] = {
            "base_url": resolved_url,
            "headers": {
                "DD-API-KEY": api_key.strip(),
                "DD-APPLICATION-KEY": app_key.strip(),
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            "timeout": httpx.Timeout(timeout_seconds),
            "follow_redirects": False,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        self._client = httpx.AsyncClient(**client_kwargs)

    async def query_logs(
        self,
        service: str,
        level: str | None = None,
        query: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        svc = validate_service_name(service)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit must be an integer")
        if limit <= 0:
            return []
        bounded_limit = min(limit, 200)

        parts = [f"service:{svc}"]
        if level is not None:
            lvl = validate_log_level(level)
            parts.append(f"status:{lvl.lower()}")
        if query is not None:
            cleaned = sanitize_free_text_query(query)
            if cleaned:
                parts.append(escape_datadog_phrase(cleaned))

        payload = await self._post_json(
            "/api/v2/logs/events/search",
            "query_logs",
            {
                "filter": {
                    "query": " ".join(parts),
                    "from": f"now-{self._lookback_hours}h",
                    "to": "now",
                },
                "sort": "-timestamp",
                "page": {"limit": bounded_limit},
            },
        )
        items = payload.get("data") if isinstance(payload, dict) else []
        return [
            _normalize_datadog_event(item, fallback_service=svc)
            for item in (items if isinstance(items, list) else [])
        ]

    async def get_trace(self, trace_id: str) -> list[dict[str, Any]]:
        tid = validate_trace_id(trace_id)
        payload = await self._post_json(
            "/api/v2/logs/events/search",
            "get_trace",
            {
                "filter": {
                    "query": f"@trace_id:{tid} OR @dd.trace_id:{tid}",
                    "from": f"now-{self._lookback_hours}h",
                    "to": "now",
                },
                "sort": "timestamp",
                "page": {"limit": 200},
            },
        )
        items = payload.get("data") if isinstance(payload, dict) else []
        return [
            _normalize_datadog_event(item, fallback_trace_id=tid)
            for item in (items if isinstance(items, list) else [])
        ]

    async def list_services(self) -> list[dict[str, Any]]:
        payload = await self._post_json(
            "/api/v2/logs/analytics/aggregate",
            "list_services",
            {
                "filter": {
                    "query": "*",
                    "from": f"now-{self._lookback_hours}h",
                    "to": "now",
                },
                "compute": [{"aggregation": "count", "type": "total"}],
                "group_by": [
                    {
                        "facet": "service",
                        "limit": 100,
                        "sort": {"type": "measure", "aggregation": "count", "order": "desc"},
                    }
                ],
            },
        )
        data = payload.get("data") if isinstance(payload, dict) else {}
        buckets = data.get("buckets", []) if isinstance(data, dict) else []
        services: list[dict[str, Any]] = []
        for bucket in buckets if isinstance(buckets, list) else []:
            by = bucket.get("by") or {}
            computes = bucket.get("computes") or {}
            svc = str(by.get("service") or "")
            if not svc:
                continue
            services.append(
                {
                    "service": svc,
                    "entry_count": int(computes.get("c0") or 0),
                    "error_count": 0,
                    "warn_count": 0,
                    "latest_timestamp": "",
                }
            )
        services.sort(key=lambda item: item["service"])
        return services


def _normalize_opensearch_hit(
    hit: dict[str, Any],
    *,
    fallback_service: str = "",
    fallback_trace_id: str = "",
) -> dict[str, Any]:
    src = hit.get("_source") or {}
    timestamp = str(src.get("@timestamp") or src.get("timestamp") or "")
    return {
        "timestamp": timestamp,
        "level": str(src.get("level") or "INFO").upper(),
        "trace_id": str(src.get("trace_id") or fallback_trace_id),
        "service": str(src.get("service") or fallback_service),
        "host_ip": str(src.get("host_ip") or src.get("host") or "unknown"),
        "message": str(src.get("message") or ""),
        "stack_trace": str(src["stack_trace"]) if src.get("stack_trace") is not None else None,
    }


class OpenSearchLogsBackend(_BaseHttpLogsBackend):
    """Async OpenSearch JSON DSL connector (strictly avoids query_string injection)."""

    _service_label = "opensearch"

    def __init__(
        self,
        *,
        url: str,
        index: str = "logs-*",
        username: str | None = None,
        password: str | None = None,
        timeout_seconds: float = 15.0,
        max_response_bytes: int = 1048576,
        allow_http: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        resolved_url = validate_base_url(url, allow_http=allow_http)
        validated_index = validate_opensearch_index(index)
        has_user = bool(username and username.strip())
        has_pass = bool(password)
        if has_user != has_pass:
            raise ValueError(
                "OPENSEARCH_USERNAME and OPENSEARCH_PASSWORD must both be set or both omitted"
            )
        if not allow_http and not (has_user and has_pass):
            raise ValueError(
                "OPENSEARCH_USERNAME and OPENSEARCH_PASSWORD are required in production"
            )

        self._encoded_index = quote(validated_index, safe="*")
        self._max_response_bytes = max_response_bytes
        auth = (
            httpx.BasicAuth(username.strip(), password)
            if (has_user and has_pass and username is not None and password is not None)
            else None
        )
        client_kwargs: dict[str, Any] = {
            "base_url": resolved_url,
            "headers": {
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            "timeout": httpx.Timeout(timeout_seconds),
            "follow_redirects": False,
        }
        if auth is not None:
            client_kwargs["auth"] = auth
        if transport is not None:
            client_kwargs["transport"] = transport
        self._client = httpx.AsyncClient(**client_kwargs)

    async def query_logs(
        self,
        service: str,
        level: str | None = None,
        query: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        svc = validate_service_name(service)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit must be an integer")
        if limit <= 0:
            return []
        bounded_limit = min(limit, 200)

        filters: list[dict[str, Any]] = [{"term": {"service.keyword": svc}}]
        if level is not None:
            lvl = validate_log_level(level)
            filters.append({"term": {"level.keyword": lvl}})

        must: list[dict[str, Any]] = []
        if query is not None:
            cleaned = sanitize_free_text_query(query)
            if cleaned:
                must.append(
                    {
                        "multi_match": {
                            "query": cleaned,
                            "fields": ["message", "stack_trace", "trace_id", "host_ip"],
                        }
                    }
                )

        bool_clause: dict[str, Any] = {"filter": filters}
        if must:
            bool_clause["must"] = must

        payload = await self._post_json(
            f"/{self._encoded_index}/_search",
            "query_logs",
            {
                "size": bounded_limit,
                "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
                "query": {"bool": bool_clause},
            },
        )
        hits = (payload.get("hits") or {}).get("hits", []) if isinstance(payload, dict) else []
        return [
            _normalize_opensearch_hit(hit, fallback_service=svc)
            for hit in (hits if isinstance(hits, list) else [])
        ]

    async def get_trace(self, trace_id: str) -> list[dict[str, Any]]:
        tid = validate_trace_id(trace_id)
        payload = await self._post_json(
            f"/{self._encoded_index}/_search",
            "get_trace",
            {
                "size": 200,
                "sort": [{"@timestamp": {"order": "asc", "unmapped_type": "date"}}],
                "query": {"bool": {"filter": [{"term": {"trace_id.keyword": tid}}]}},
            },
        )
        hits = (payload.get("hits") or {}).get("hits", []) if isinstance(payload, dict) else []
        return [
            _normalize_opensearch_hit(hit, fallback_trace_id=tid)
            for hit in (hits if isinstance(hits, list) else [])
        ]

    async def list_services(self) -> list[dict[str, Any]]:
        payload = await self._post_json(
            f"/{self._encoded_index}/_search",
            "list_services",
            {
                "size": 0,
                "aggs": {
                    "services": {
                        "terms": {"field": "service.keyword", "size": 100},
                        "aggs": {
                            "latest_timestamp": {"max": {"field": "@timestamp"}},
                            "errors": {"filter": {"term": {"level.keyword": "ERROR"}}},
                            "warns": {"filter": {"term": {"level.keyword": "WARN"}}},
                        },
                    }
                },
            },
        )
        aggs = payload.get("aggregations") if isinstance(payload, dict) else {}
        svc_agg = aggs.get("services") if isinstance(aggs, dict) else {}
        buckets = svc_agg.get("buckets", []) if isinstance(svc_agg, dict) else []

        services: list[dict[str, Any]] = []
        for bucket in buckets if isinstance(buckets, list) else []:
            svc = str(bucket.get("key") or "")
            if not svc:
                continue
            services.append(
                {
                    "service": svc,
                    "entry_count": int(bucket.get("doc_count") or 0),
                    "error_count": int((bucket.get("errors") or {}).get("doc_count") or 0),
                    "warn_count": int((bucket.get("warns") or {}).get("doc_count") or 0),
                    "latest_timestamp": str(
                        (bucket.get("latest_timestamp") or {}).get("value_as_string") or ""
                    ),
                }
            )
        services.sort(key=lambda item: item["service"])
        return services


def build_logs_backend(settings: GatewaySettings | None = None) -> LogsBackend:
    """Instantiate the configured logs backend (env vars take precedence over settings)."""
    cfg = settings if settings is not None else get_settings()
    environment = (os.getenv("ENVIRONMENT") or cfg.ENVIRONMENT).strip().lower()
    allow_http = environment != "production"
    backend_kind = (os.getenv("LOGS_BACKEND") or cfg.LOGS_BACKEND).strip().lower()
    allow_mock = (
        os.getenv("ALLOW_MOCK_BACKENDS") or str(cfg.ALLOW_MOCK_BACKENDS)
    ).strip().lower() in {"1", "true", "yes"}
    timeout_seconds = float(os.getenv("LOGS_TIMEOUT_SECONDS") or cfg.LOGS_TIMEOUT_SECONDS)
    max_response_bytes = int(os.getenv("LOGS_MAX_RESPONSE_BYTES") or cfg.LOGS_MAX_RESPONSE_BYTES)

    if backend_kind == "mock":
        if environment == "production" and not allow_mock:
            raise ValueError(
                "LOGS_BACKEND='mock' is forbidden in production unless "
                "ALLOW_MOCK_BACKENDS=true; configure LOGS_BACKEND='datadog' or 'opensearch'"
            )
        return MockLogsBackend()

    if backend_kind == "datadog":
        api_key = os.getenv("DATADOG_API_KEY") or cfg.DATADOG_API_KEY or ""
        app_key = os.getenv("DATADOG_APP_KEY") or cfg.DATADOG_APP_KEY or ""
        site = os.getenv("DATADOG_SITE") or cfg.DATADOG_SITE
        base_url = os.getenv("DATADOG_API_BASE_URL") or cfg.DATADOG_API_BASE_URL
        lookback_hours = int(os.getenv("DATADOG_LOOKBACK_HOURS") or cfg.DATADOG_LOOKBACK_HOURS)
        return DatadogLogsBackend(
            api_key=api_key,
            app_key=app_key,
            site=site,
            base_url=base_url,
            lookback_hours=lookback_hours,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
            allow_http=allow_http,
        )

    if backend_kind == "opensearch":
        url = os.getenv("OPENSEARCH_URL") or cfg.OPENSEARCH_URL or ""
        index = os.getenv("OPENSEARCH_INDEX") or cfg.OPENSEARCH_INDEX
        username = os.getenv("OPENSEARCH_USERNAME") or cfg.OPENSEARCH_USERNAME
        password = os.getenv("OPENSEARCH_PASSWORD") or cfg.OPENSEARCH_PASSWORD
        return OpenSearchLogsBackend(
            url=url,
            index=index,
            username=username,
            password=password,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
            allow_http=allow_http,
        )

    raise ValueError(
        f"Unsupported LOGS_BACKEND '{backend_kind}'; expected 'mock', 'datadog', or 'opensearch'"
    )
