"""Read-only FastMCP server exposing incident observability logs."""

import copy
import os
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette

from apps.mcp_servers.auth_middleware import (
    build_tool_server_app,
    default_transport_security_settings,
    resolve_service_token,
)
from apps.shared.config import get_settings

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


def create_app(
    store: LogsStore | None = None,
    service_token: str | None = None,
) -> Starlette:
    """Create the authenticated Starlette + FastMCP logs server application."""
    settings = get_settings()
    active_store = store if store is not None else LogsStore()
    resolved_token = resolve_service_token(
        explicit_token=service_token,
        env_var="MCP_LOGS_SERVICE_TOKEN",
        settings_token=settings.MCP_LOGS_SERVICE_TOKEN,
        environment=settings.ENVIRONMENT,
    )

    mcp = FastMCP(
        name="logs-server",
        instructions="Read-only observability logs and distributed trace lookup server.",
        stateless_http=True,
        json_response=True,
        streamable_http_path="/",
        transport_security=default_transport_security_settings(),
    )

    @mcp.tool()
    def query_logs(
        service: str,
        level: str | None = None,
        query: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Query incident logs for a target service with optional level and text filters."""
        entries = active_store.query_logs(
            service=service,
            level=level,
            query=query,
            limit=limit,
        )
        return {
            "service": service,
            "count": len(entries),
            "entries": entries,
        }

    @mcp.tool()
    def get_trace(trace_id: str) -> dict[str, Any]:
        """Retrieve all log spans associated with a distributed trace ID."""
        entries = active_store.get_trace(trace_id)
        return {
            "trace_id": trace_id,
            "found": len(entries) > 0,
            "span_count": len(entries),
            "entries": entries,
        }

    @mcp.tool()
    def list_services() -> dict[str, Any]:
        """List all monitored services and their current log/error counts."""
        details = active_store.list_services()
        return {
            "services": [item["service"] for item in details],
            "details": details,
        }

    app = build_tool_server_app(
        mcp=mcp,
        service_token=resolved_token,
        service_name="logs-server",
    )
    app.state.store = active_store
    return app


if __name__ == "__main__":
    host = os.getenv("MCP_SERVER_HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8001"))
    uvicorn.run(create_app(), host=host, port=port)
