"""Persistent LangGraph checkpointer factory (memory, SQLite, and PostgreSQL)."""

import asyncio
import re
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit, urlunsplit

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from psycopg import AsyncConnection
from psycopg.rows import DictRow, dict_row
from psycopg_pool import AsyncConnectionPool

from apps.shared.config import GatewaySettings, get_settings
from apps.shared.telemetry import get_logger

logger = get_logger(__name__)

_POSTGRES_SCHEMES: frozenset[str] = frozenset(
    {
        "postgresql",
        "postgres",
        "postgresql+asyncpg",
        "postgresql+psycopg",
    }
)
_URL_CREDENTIALS_RE = re.compile(r"://[^/@]+@")


def normalize_postgres_checkpoint_url(url: str) -> str:
    """Normalize a PostgreSQL DSN to a libpq-compatible ``postgresql://`` URI."""
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("Checkpoint PostgreSQL URL must not be empty")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _POSTGRES_SCHEMES:
        raise ValueError(
            f"Unsupported PostgreSQL checkpoint URL scheme {parsed.scheme!r}; "
            "expected postgresql://, postgres://, postgresql+psycopg://, or postgresql+asyncpg://"
        )
    if not parsed.hostname:
        raise ValueError("Checkpoint PostgreSQL URL must include a hostname")

    return urlunsplit(("postgresql", parsed.netloc, parsed.path, parsed.query, parsed.fragment))


def _sanitize_checkpoint_target(backend: str, target: str) -> str:
    """Strip credentials (username:password@) from PostgreSQL targets before logging."""
    if backend != "postgres":
        return target
    try:
        parsed = urlsplit(target)
        if "@" in parsed.netloc:
            safe_netloc = parsed.netloc.rsplit("@", 1)[-1]
            return urlunsplit(
                (parsed.scheme, safe_netloc, parsed.path, parsed.query, parsed.fragment)
            )
        return target
    except ValueError:
        return _URL_CREDENTIALS_RE.sub("://", target)


@asynccontextmanager
async def open_checkpointer(
    settings: GatewaySettings | None = None,
    *,
    backend: str | None = None,
    postgres_url: str | None = None,
    sqlite_path: str | None = None,
    pool_min_size: int | None = None,
    pool_max_size: int | None = None,
) -> AsyncIterator[BaseCheckpointSaver[Any]]:
    """Open and initialize a LangGraph checkpointer for memory, SQLite, or PostgreSQL."""
    active_settings = settings if settings is not None else get_settings()
    resolved_backend = (
        (backend if backend is not None else active_settings.CHECKPOINT_BACKEND).strip().lower()
    )

    if resolved_backend == "memory":
        logger.info("checkpointer_opened", backend="memory", target=":memory:")
        yield MemorySaver()
        return

    if resolved_backend == "sqlite":
        raw_path = (
            sqlite_path if sqlite_path is not None else active_settings.CHECKPOINT_SQLITE_PATH
        )
        resolved_path = raw_path.strip()
        if not resolved_path:
            raise ValueError(
                "CHECKPOINT_SQLITE_PATH must not be empty when CHECKPOINT_BACKEND='sqlite'"
            )
        is_in_memory = resolved_path == ":memory:" or resolved_path.startswith("file::memory:")
        if not is_in_memory and not resolved_path.startswith("file:"):
            Path(resolved_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        logger.info(
            "checkpointer_opened",
            backend="sqlite",
            target=_sanitize_checkpoint_target("sqlite", resolved_path),
        )
        async with AsyncSqliteSaver.from_conn_string(resolved_path) as sqlite_saver:
            await sqlite_saver.setup()
            yield sqlite_saver
        return

    if resolved_backend == "postgres":
        raw_url = (
            postgres_url if postgres_url is not None else active_settings.CHECKPOINT_DATABASE_URL
        )
        if not raw_url or not raw_url.strip():
            raise ValueError(
                "CHECKPOINT_DATABASE_URL must be configured when CHECKPOINT_BACKEND='postgres'"
            )
        normalized_url = normalize_postgres_checkpoint_url(raw_url)

        if sys.platform == "win32":
            proactor_cls: Any = getattr(asyncio, "ProactorEventLoop", None)
            if proactor_cls is not None and isinstance(asyncio.get_running_loop(), proactor_cls):
                raise RuntimeError(
                    "AsyncPostgresSaver / psycopg AsyncConnectionPool cannot run on Windows "
                    "ProactorEventLoop; use asyncio.SelectorEventLoop or "
                    "asyncio.WindowsSelectorEventLoopPolicy()."
                )

        resolved_min_size = (
            pool_min_size if pool_min_size is not None else active_settings.CHECKPOINT_POOL_MIN_SIZE
        )
        resolved_max_size = (
            pool_max_size if pool_max_size is not None else active_settings.CHECKPOINT_POOL_MAX_SIZE
        )
        if resolved_min_size < 1:
            raise ValueError("CHECKPOINT_POOL_MIN_SIZE must be >= 1")
        if resolved_max_size < resolved_min_size:
            raise ValueError("CHECKPOINT_POOL_MAX_SIZE must be >= CHECKPOINT_POOL_MIN_SIZE")

        sanitized_target = _sanitize_checkpoint_target("postgres", normalized_url)
        logger.info(
            "checkpointer_opening",
            backend="postgres",
            target=sanitized_target,
            pool_min_size=resolved_min_size,
            pool_max_size=resolved_max_size,
        )
        pool = cast(
            AsyncConnectionPool[AsyncConnection[DictRow]],
            AsyncConnectionPool(
                conninfo=normalized_url,
                min_size=resolved_min_size,
                max_size=resolved_max_size,
                open=False,
                kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},
            ),
        )
        async with pool:
            await pool.wait()
            pg_saver = AsyncPostgresSaver(pool)
            await pg_saver.setup()
            logger.info("checkpointer_opened", backend="postgres", target=sanitized_target)
            yield pg_saver
        return

    raise ValueError(
        f"Unsupported CHECKPOINT_BACKEND {resolved_backend!r}; "
        "expected 'memory', 'sqlite', or 'postgres'"
    )
