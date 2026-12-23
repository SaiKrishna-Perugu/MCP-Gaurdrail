"""FastMCP runbooks server backed by RunbookRepo hybrid vector + lexical RRF search."""

import os
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from starlette.applications import Starlette

from apps.mcp_servers.auth_middleware import (
    build_tool_server_app,
    default_transport_security_settings,
    resolve_service_token,
)
from apps.shared.config import get_settings
from apps.shared.db.engine import (
    create_async_db_engine,
    create_session_factory,
    init_db_schema,
)
from apps.shared.db.repositories import RunbookRepo
from apps.shared.embeddings import AsyncEmbedder

DEFAULT_RUNBOOKS: list[dict[str, Any]] = [
    {
        "doc_id": "rb-payments-db-pool",
        "chunk_index": 0,
        "service": "payments-api",
        "title": "Payments API PostgreSQL Connection Pool Exhaustion",
        "content": (
            "Symptoms: HTTP 500 spikes on POST /v1/payments/capture with SQLAlchemy "
            "TimeoutError 'QueuePool limit of size ... overflow ... reached'. "
            "Diagnosis: Inspect recent PRs modifying pool_size, max_overflow, or "
            "pool_pre_ping in payments_api/db/pool.py, and query pg_stat_activity "
            "for idle-in-transaction connections. Mitigation: Roll back pool_size "
            "reductions to >= 50 with max_overflow >= 25 and pool_pre_ping=True, "
            "terminate long-lived idle-in-transaction backends, and verify recovery "
            "of checkout-service downstream 500 rate."
        ),
        "metadata_json": {
            "severity": "sev1",
            "owner": "payments-sre",
            "tags": ["postgresql", "sqlalchemy", "connection-pool", "timeout"],
        },
    },
    {
        "doc_id": "rb-checkout-redis-oom",
        "chunk_index": 0,
        "service": "checkout-service",
        "title": "Checkout Service Redis OOM and Key Eviction Spike",
        "content": (
            "Symptoms: Redis ResponseError 'OOM command not allowed when used memory > "
            "maxmemory' on SET cart:<user_id> and elevated volatile-lru evictions. "
            "Diagnosis: Check Redis used_memory vs maxmemory and inspect recent changes "
            "in checkout_service/cart_cache.py removing key TTLs (ex=...) or storing "
            "unbounded cart payloads. Mitigation: Restore finite TTL (ex=900) on cart "
            "keys, trim serialized cart attributes to summary fields, and flush "
            "stale un-expiring cart:* keys via SCAN in batches."
        ),
        "metadata_json": {
            "severity": "sev1",
            "owner": "checkout-sre",
            "tags": ["redis", "oom", "maxmemory", "eviction", "ttl"],
        },
    },
    {
        "doc_id": "rb-auth-jwt-jwks",
        "chunk_index": 0,
        "service": "auth-service",
        "title": "Auth Service JWT Clock Skew and Stale JWKS Cache 401s",
        "content": (
            "Symptoms: Sudden 401 Unauthorized errors with ImmatureSignatureError "
            "(iat in future) or unknown kid during key rotation. Diagnosis: Verify "
            "auth_service/jwt_verifier.py leeway configuration (must allow >= 30s "
            "clock skew) and inspect JWKS cache TTL and kid lookup fallback behavior. "
            "Mitigation: Restore JWT leeway=30 seconds, trigger immediate JWKS cache "
            "invalidation so new kid values are fetched, and confirm 24-hour key "
            "overlap during rotation."
        ),
        "metadata_json": {
            "severity": "sev2",
            "owner": "identity-sre",
            "tags": ["jwt", "jwks", "clock-skew", "401", "auth"],
        },
    },
    {
        "doc_id": "rb-payments-webhook-502",
        "chunk_index": 0,
        "service": "payments-api",
        "title": "Payments & Billing Worker Outbound Webhook 502 Timeouts",
        "content": (
            "Symptoms: HTTP 502 Bad Gateway and httpx.ReadTimeout errors from "
            "billing-worker when dispatching invoice.payment_succeeded webhooks to "
            "merchant endpoints. Diagnosis: Check outbound webhook latency histogram "
            "and verify whether slow consumer endpoints are saturating worker tasks. "
            "Mitigation: Enable dead-letter queue (DLQ) backpressure for endpoints "
            "exceeding 5000ms timeout, apply exponential backoff retries, and isolate "
            "failing merchant endpoints into a separate low-priority queue."
        ),
        "metadata_json": {
            "severity": "sev2",
            "owner": "payments-sre",
            "tags": ["webhook", "502", "timeout", "stripe", "dlq"],
        },
    },
    {
        "doc_id": "rb-emergency-rollback",
        "chunk_index": 0,
        "service": "platform",
        "title": "General Emergency Rollback and Hotfix PR Procedure",
        "content": (
            "Symptoms: Production sev1 regression correlated with a recently merged "
            "pull request or deployment. Procedure: 1) Correlate error onset "
            "timestamps in logs with recent commits and PR diffs. 2) Open a revert or "
            "hotfix PR restoring the last known good configuration. 3) Post root-cause "
            "evidence on the incident PR and create a follow-up tracking issue. "
            "4) Require second-party human approval before merging any hotfix PR and "
            "monitor canary error rates for 15 minutes post-deploy."
        ),
        "metadata_json": {
            "severity": "sev1",
            "owner": "platform-sre",
            "tags": ["rollback", "revert", "hotfix", "emergency", "deployment"],
        },
    },
]


async def seed_default_runbooks(
    session_factory: async_sessionmaker[AsyncSession],
    tenant_id: str = "default",
    embedder: AsyncEmbedder | None = None,
) -> int:
    """Idempotently upsert DEFAULT_RUNBOOKS into the backing database."""
    async with session_factory() as session:
        repo = RunbookRepo(session, embedder=embedder)
        persisted = await repo.upsert_chunks(tenant_id=tenant_id, chunks=DEFAULT_RUNBOOKS)
        await session.commit()
    return len(persisted)


def create_app(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    database_url: str | None = None,
    service_token: str | None = None,
    auto_seed: bool = True,
    embedder: AsyncEmbedder | None = None,
) -> Starlette:
    """Create the authenticated Starlette + FastMCP runbooks server application."""
    settings = get_settings()
    resolved_token = resolve_service_token(
        explicit_token=service_token,
        env_var="MCP_RUNBOOKS_SERVICE_TOKEN",
        settings_token=settings.MCP_RUNBOOKS_SERVICE_TOKEN,
        environment=settings.ENVIRONMENT,
    )

    owned_engine: AsyncEngine | None = None
    if session_factory is None:
        db_url = (
            database_url or os.getenv("RUNBOOKS_DATABASE_URL") or settings.RUNBOOKS_DATABASE_URL
        )
        if not db_url:
            if settings.ENVIRONMENT.strip().lower() == "production":
                raise ValueError("RUNBOOKS_DATABASE_URL must be configured in production")
            db_url = os.getenv("DATABASE_URL") or settings.DATABASE_URL
        owned_engine = create_async_db_engine(db_url)
        active_session_factory = create_session_factory(owned_engine)
    else:
        active_session_factory = session_factory

    mcp = FastMCP(
        name="runbooks-server",
        instructions="SRE runbook knowledge base with hybrid vector + lexical RRF search.",
        stateless_http=True,
        json_response=True,
        streamable_http_path="/",
        transport_security=default_transport_security_settings(),
    )

    @mcp.tool()
    async def search_runbooks(
        query: str,
        service: str | None = None,
        top_k: int = 5,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        """Search SRE runbooks using hybrid vector + lexical RRF ranking."""
        if top_k <= 0:
            return {
                "query": query,
                "service": service,
                "tenant_id": tenant_id,
                "count": 0,
                "results": [],
            }
        bounded_top_k = min(top_k, 20)
        async with active_session_factory() as session:
            repo = RunbookRepo(session, embedder=embedder)
            hits = await repo.hybrid_search(
                tenant_id=tenant_id,
                query=query,
                service=service,
                top_k=bounded_top_k,
            )

        results = [
            {
                "doc_id": hit.chunk.doc_id,
                "chunk_index": hit.chunk.chunk_index,
                "service": hit.chunk.service,
                "title": hit.chunk.title,
                "content": hit.chunk.content,
                "score": round(hit.score, 6),
                "vector_rank": hit.vector_rank,
                "lexical_rank": hit.lexical_rank,
                "metadata": hit.chunk.metadata_json,
            }
            for hit in hits
        ]
        return {
            "query": query,
            "service": service,
            "tenant_id": tenant_id,
            "count": len(results),
            "results": results,
        }

    @mcp.tool()
    async def get_runbook(doc_id: str, tenant_id: str = "default") -> dict[str, Any]:
        """Retrieve full runbook document chunks by doc_id."""
        async with active_session_factory() as session:
            repo = RunbookRepo(session, embedder=embedder)
            chunks = await repo.get_by_doc_id(tenant_id=tenant_id, doc_id=doc_id)

        if not chunks:
            return {
                "doc_id": doc_id,
                "tenant_id": tenant_id,
                "found": False,
                "service": None,
                "title": None,
                "content": "",
                "chunks": [],
            }

        serialized_chunks = [
            {
                "doc_id": chunk.doc_id,
                "chunk_index": chunk.chunk_index,
                "service": chunk.service,
                "title": chunk.title,
                "content": chunk.content,
                "metadata": chunk.metadata_json,
            }
            for chunk in chunks
        ]
        return {
            "doc_id": doc_id,
            "tenant_id": tenant_id,
            "found": True,
            "service": chunks[0].service,
            "title": chunks[0].title,
            "content": "\n\n".join(chunk.content for chunk in chunks),
            "metadata": chunks[0].metadata_json,
            "chunks": serialized_chunks,
        }

    async def startup_hook() -> None:
        if owned_engine is not None and owned_engine.dialect.name == "sqlite":
            await init_db_schema(owned_engine)
        if auto_seed:
            await seed_default_runbooks(active_session_factory, embedder=embedder)

    async def shutdown_hook() -> None:
        if owned_engine is not None:
            await owned_engine.dispose()

    app = build_tool_server_app(
        mcp=mcp,
        service_token=resolved_token,
        service_name="runbooks-server",
        startup_hook=startup_hook,
        shutdown_hook=shutdown_hook,
    )
    app.state.session_factory = active_session_factory
    return app


if __name__ == "__main__":
    host = os.getenv("MCP_SERVER_HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8003"))
    uvicorn.run(create_app(), host=host, port=port)
