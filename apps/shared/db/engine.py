"""Async SQLAlchemy engine and session factory helpers."""

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from apps.shared.db.models import Base


def create_async_db_engine(database_url: str, echo: bool = False) -> AsyncEngine:
    """Create a dialect-aware async SQLAlchemy engine."""
    if database_url.startswith("sqlite"):
        return create_async_engine(
            database_url,
            echo=echo,
            connect_args={"check_same_thread": False},
        )
    return create_async_engine(
        database_url,
        echo=echo,
        pool_pre_ping=True,
    )


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create an async session factory bound to the given engine."""
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def init_db_schema(engine: AsyncEngine) -> None:
    """Create all ORM tables (intended for SQLite local dev and unit tests)."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
