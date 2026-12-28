"""Least-privilege PostgreSQL role management and post-migration grant automation."""

from __future__ import annotations

import argparse
import asyncio
import re
import sys
from collections.abc import Sequence

import sqlalchemy as sa
from psycopg import sql as psycopg_sql
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from apps.shared.config import get_settings

_SQL_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]*$")

GATEWAY_RW_TABLES: tuple[str, ...] = (
    "incidents",
    "approvals",
    "idempotency_ledger",
    "budget_usage",
    "daily_budget_usage",
    "agent_jobs",
    "revoked_tokens",
    "audit_chain_heads",
    "notifications",
)
GATEWAY_APPEND_ONLY_TABLES: tuple[str, ...] = (
    "audit_events",
    "audit_anchors",
)
GATEWAY_RO_TABLES: tuple[str, ...] = ("runbook_chunks",)
RUNBOOKS_RWU_TABLES: tuple[str, ...] = ("runbook_chunks",)
ALL_MANAGED_TABLES: tuple[str, ...] = (
    *GATEWAY_RW_TABLES,
    *GATEWAY_APPEND_ONLY_TABLES,
    *GATEWAY_RO_TABLES,
    "alembic_version",
)


def validate_sql_identifier(value: str, label: str = "identifier") -> str:
    """Validate that a SQL identifier matches ^[a-z_][a-z0-9_]*$ strictly."""
    cleaned = value.strip()
    if not cleaned or not _SQL_IDENT_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid SQL identifier for {label}: {value!r}")
    return cleaned


def build_init_roles_statements(
    *,
    migrate_role: str = "mcp_migrate",
    gateway_role: str = "mcp_gateway",
    runbooks_role: str = "mcp_runbooks",
    database_name: str = "mcp_guardrail",
) -> list[str]:
    """Build SQL statements initializing least-privilege PostgreSQL roles and schema ownership."""
    mig = validate_sql_identifier(migrate_role, "migrate_role")
    gw = validate_sql_identifier(gateway_role, "gateway_role")
    rb = validate_sql_identifier(runbooks_role, "runbooks_role")
    db = validate_sql_identifier(database_name, "database_name")

    stmts: list[str] = ["CREATE EXTENSION IF NOT EXISTS vector;"]
    for role in (mig, gw, rb):
        stmts.append(
            psycopg_sql.SQL(
                "DO $$ BEGIN "
                "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {role_lit}) THEN "
                "CREATE ROLE {role_id} LOGIN; "
                "END IF; "
                "END $$;"
            )
            .format(role_lit=psycopg_sql.Literal(role), role_id=psycopg_sql.Identifier(role))
            .as_string(None)
        )

    stmts.extend(
        [
            psycopg_sql.SQL("ALTER DATABASE {db} OWNER TO {mig};")
            .format(db=psycopg_sql.Identifier(db), mig=psycopg_sql.Identifier(mig))
            .as_string(None),
            psycopg_sql.SQL("ALTER SCHEMA public OWNER TO {mig};")
            .format(mig=psycopg_sql.Identifier(mig))
            .as_string(None),
            psycopg_sql.SQL("REVOKE ALL ON DATABASE {db} FROM PUBLIC;")
            .format(db=psycopg_sql.Identifier(db))
            .as_string(None),
            "REVOKE ALL ON SCHEMA public FROM PUBLIC;",
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
            psycopg_sql.SQL("GRANT CONNECT ON DATABASE {db} TO {mig}, {gw}, {rb};")
            .format(
                db=psycopg_sql.Identifier(db),
                mig=psycopg_sql.Identifier(mig),
                gw=psycopg_sql.Identifier(gw),
                rb=psycopg_sql.Identifier(rb),
            )
            .as_string(None),
            psycopg_sql.SQL("GRANT ALL ON SCHEMA public TO {mig};")
            .format(mig=psycopg_sql.Identifier(mig))
            .as_string(None),
        ]
    )
    return stmts


def render_init_roles_sql(
    *,
    migrate_role: str = "mcp_migrate",
    gateway_role: str = "mcp_gateway",
    runbooks_role: str = "mcp_runbooks",
    database_name: str = "mcp_guardrail",
) -> str:
    """Render PostgreSQL role initialization SQL script."""
    return "\n".join(
        build_init_roles_statements(
            migrate_role=migrate_role,
            gateway_role=gateway_role,
            runbooks_role=runbooks_role,
            database_name=database_name,
        )
    )


def build_post_migration_grant_statements(
    *,
    migrate_role: str = "mcp_migrate",
    gateway_role: str = "mcp_gateway",
    runbooks_role: str = "mcp_runbooks",
    database_name: str = "mcp_guardrail",
    checkpoint_role: str = "mcp_checkpoint",
    include_checkpoint_revoke: bool = True,
    transfer_ownership: bool = True,
    include_migrate_grants: bool = True,
    include_gateway_grants: bool = True,
    include_runbooks_grants: bool = True,
) -> list[str]:
    """Build parameterized-identifier SQL statements for post-migration least-privilege grants."""
    mig = validate_sql_identifier(migrate_role, "migrate_role")
    gw = validate_sql_identifier(gateway_role, "gateway_role")
    rb = validate_sql_identifier(runbooks_role, "runbooks_role")
    db = validate_sql_identifier(database_name, "database_name")
    cp = validate_sql_identifier(checkpoint_role, "checkpoint_role")

    stmts: list[str] = [
        psycopg_sql.SQL("REVOKE ALL ON DATABASE {db} FROM PUBLIC;")
        .format(db=psycopg_sql.Identifier(db))
        .as_string(None),
    ]
    if include_checkpoint_revoke:
        stmts.append(
            psycopg_sql.SQL("REVOKE ALL ON DATABASE {db} FROM {cp};")
            .format(db=psycopg_sql.Identifier(db), cp=psycopg_sql.Identifier(cp))
            .as_string(None)
        )

    stmts.extend(
        [
            "REVOKE ALL ON SCHEMA public FROM PUBLIC;",
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
            "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;",
        ]
    )

    if include_migrate_grants:
        stmts.extend(
            [
                psycopg_sql.SQL("GRANT CONNECT ON DATABASE {db} TO {mig};")
                .format(db=psycopg_sql.Identifier(db), mig=psycopg_sql.Identifier(mig))
                .as_string(None),
                psycopg_sql.SQL("GRANT ALL ON SCHEMA public TO {mig};")
                .format(mig=psycopg_sql.Identifier(mig))
                .as_string(None),
                psycopg_sql.SQL("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO {mig};")
                .format(mig=psycopg_sql.Identifier(mig))
                .as_string(None),
                psycopg_sql.SQL("GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO {mig};")
                .format(mig=psycopg_sql.Identifier(mig))
                .as_string(None),
            ]
        )
        if transfer_ownership:
            for tbl in ALL_MANAGED_TABLES:
                validate_sql_identifier(tbl, "table_name")
                stmts.append(
                    psycopg_sql.SQL("ALTER TABLE IF EXISTS {tbl} OWNER TO {mig};")
                    .format(tbl=psycopg_sql.Identifier(tbl), mig=psycopg_sql.Identifier(mig))
                    .as_string(None)
                )

    if include_gateway_grants:
        stmts.extend(
            [
                psycopg_sql.SQL("GRANT CONNECT ON DATABASE {db} TO {gw};")
                .format(db=psycopg_sql.Identifier(db), gw=psycopg_sql.Identifier(gw))
                .as_string(None),
                psycopg_sql.SQL("GRANT USAGE ON SCHEMA public TO {gw};")
                .format(gw=psycopg_sql.Identifier(gw))
                .as_string(None),
                psycopg_sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {gw};")
                .format(gw=psycopg_sql.Identifier(gw))
                .as_string(None),
                psycopg_sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tables} TO {gw};")
                .format(
                    tables=psycopg_sql.SQL(", ").join(
                        psycopg_sql.Identifier(validate_sql_identifier(t, "gateway_rw_table"))
                        for t in GATEWAY_RW_TABLES
                    ),
                    gw=psycopg_sql.Identifier(gw),
                )
                .as_string(None),
                psycopg_sql.SQL("GRANT SELECT, INSERT ON TABLE {tables} TO {gw};")
                .format(
                    tables=psycopg_sql.SQL(", ").join(
                        psycopg_sql.Identifier(validate_sql_identifier(t, "gateway_ao_table"))
                        for t in GATEWAY_APPEND_ONLY_TABLES
                    ),
                    gw=psycopg_sql.Identifier(gw),
                )
                .as_string(None),
                psycopg_sql.SQL("GRANT SELECT ON TABLE {tables} TO {gw};")
                .format(
                    tables=psycopg_sql.SQL(", ").join(
                        psycopg_sql.Identifier(validate_sql_identifier(t, "gateway_ro_table"))
                        for t in GATEWAY_RO_TABLES
                    ),
                    gw=psycopg_sql.Identifier(gw),
                )
                .as_string(None),
            ]
        )

    if include_runbooks_grants:
        stmts.extend(
            [
                psycopg_sql.SQL("GRANT CONNECT ON DATABASE {db} TO {rb};")
                .format(db=psycopg_sql.Identifier(db), rb=psycopg_sql.Identifier(rb))
                .as_string(None),
                psycopg_sql.SQL("GRANT USAGE ON SCHEMA public TO {rb};")
                .format(rb=psycopg_sql.Identifier(rb))
                .as_string(None),
                psycopg_sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {rb};")
                .format(rb=psycopg_sql.Identifier(rb))
                .as_string(None),
                psycopg_sql.SQL("GRANT SELECT, INSERT, UPDATE ON TABLE {tables} TO {rb};")
                .format(
                    tables=psycopg_sql.SQL(", ").join(
                        psycopg_sql.Identifier(validate_sql_identifier(t, "runbooks_rwu_table"))
                        for t in RUNBOOKS_RWU_TABLES
                    ),
                    rb=psycopg_sql.Identifier(rb),
                )
                .as_string(None),
            ]
        )

    return stmts


def render_post_migration_grants_sql(
    *,
    migrate_role: str = "mcp_migrate",
    gateway_role: str = "mcp_gateway",
    runbooks_role: str = "mcp_runbooks",
    database_name: str = "mcp_guardrail",
    checkpoint_role: str = "mcp_checkpoint",
) -> str:
    """Render post-migration least-privilege PostgreSQL grants SQL."""
    return "\n".join(
        build_post_migration_grant_statements(
            migrate_role=migrate_role,
            gateway_role=gateway_role,
            runbooks_role=runbooks_role,
            database_name=database_name,
            checkpoint_role=checkpoint_role,
            transfer_ownership=False,
        )
    )


async def apply_post_migration_grants(
    database_url: str,
    *,
    migrate_role: str = "mcp_migrate",
    gateway_role: str = "mcp_gateway",
    runbooks_role: str = "mcp_runbooks",
    database_name: str | None = None,
    checkpoint_role: str = "mcp_checkpoint",
    transfer_ownership: bool = False,
) -> int:
    """Apply least-privilege PostgreSQL grants idempotently (no-op on SQLite)."""
    parsed_url = make_url(database_url)
    if parsed_url.get_backend_name() == "sqlite":
        return 0

    resolved_db = validate_sql_identifier(
        database_name or parsed_url.database or "mcp_guardrail",
        "database_name",
    )
    mig = validate_sql_identifier(migrate_role, "migrate_role")
    gw = validate_sql_identifier(gateway_role, "gateway_role")
    rb = validate_sql_identifier(runbooks_role, "runbooks_role")
    cp = validate_sql_identifier(checkpoint_role, "checkpoint_role")

    engine = create_async_engine(database_url, poolclass=NullPool)
    applied = 0
    try:
        async with engine.begin() as conn:
            if conn.dialect.name != "postgresql":
                return 0
            role_stmt = sa.text("SELECT rolname FROM pg_roles WHERE rolname IN :roles").bindparams(
                sa.bindparam("roles", expanding=True)
            )
            existing_roles = set(
                (await conn.execute(role_stmt, {"roles": [mig, gw, rb, cp]})).scalars().all()
            )
            statements = build_post_migration_grant_statements(
                migrate_role=mig,
                gateway_role=gw,
                runbooks_role=rb,
                database_name=resolved_db,
                checkpoint_role=cp,
                include_checkpoint_revoke=(cp in existing_roles),
                transfer_ownership=transfer_ownership and (mig in existing_roles),
                include_migrate_grants=(mig in existing_roles),
                include_gateway_grants=(gw in existing_roles),
                include_runbooks_grants=(rb in existing_roles),
            )
            for stmt_sql in statements:
                await conn.exec_driver_sql(stmt_sql)
                applied += 1
    finally:
        await engine.dispose()
    return applied


def build_checkpoint_grant_statements(
    *, checkpoint_database: str = "mcp_checkpoint", checkpoint_role: str = "mcp_checkpoint"
) -> list[str]:
    """Build the grants the agent worker needs to own its checkpoint tables, and nothing more."""
    db = psycopg_sql.Identifier(validate_sql_identifier(checkpoint_database, "checkpoint_database"))
    cp = psycopg_sql.Identifier(validate_sql_identifier(checkpoint_role, "checkpoint_role"))
    return [
        psycopg_sql.SQL(stmt).format(db=db, cp=cp).as_string(None)
        for stmt in (
            "REVOKE ALL ON DATABASE {db} FROM PUBLIC;",
            "GRANT CONNECT ON DATABASE {db} TO {cp};",
            "GRANT USAGE, CREATE ON SCHEMA public TO {cp};",
        )
    ]


async def apply_checkpoint_grants(
    database_url: str,
    *,
    checkpoint_database: str = "mcp_checkpoint",
    checkpoint_role: str = "mcp_checkpoint",
) -> int:
    """Grant checkpoint access when that database shares this server and we administer it."""
    parsed_url = make_url(database_url)
    if parsed_url.get_backend_name() == "sqlite":
        return 0
    statements = build_checkpoint_grant_statements(
        checkpoint_database=checkpoint_database, checkpoint_role=checkpoint_role
    )

    engine = create_async_engine(database_url, poolclass=NullPool)
    try:
        async with engine.connect() as conn:
            administered = await conn.scalar(
                sa.text(
                    "SELECT pg_has_role(d.datdba, 'USAGE') FROM pg_database d, pg_roles r "
                    "WHERE d.datname = :db AND r.rolname = :role"
                ),
                {"db": checkpoint_database, "role": checkpoint_role},
            )
    finally:
        await engine.dispose()
    if not administered:
        return 0

    checkpoint_engine = create_async_engine(
        parsed_url.set(database=checkpoint_database), poolclass=NullPool
    )
    try:
        async with checkpoint_engine.begin() as conn:
            for stmt_sql in statements:
                await conn.exec_driver_sql(stmt_sql)
    finally:
        await checkpoint_engine.dispose()
    return len(statements)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for applying or printing least-privilege PostgreSQL grants."""
    parser = argparse.ArgumentParser(
        description="Apply or render least-privilege PostgreSQL role grants."
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply post-migration grants to MIGRATE_DATABASE_URL or DATABASE_URL.",
    )
    parser.add_argument("--migrate-role", default="mcp_migrate")
    parser.add_argument("--gateway-role", default="mcp_gateway")
    parser.add_argument("--runbooks-role", default="mcp_runbooks")
    parser.add_argument("--checkpoint-role", default="mcp_checkpoint")
    parser.add_argument("--database-name", default=None)
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.apply:
        print(
            render_post_migration_grants_sql(
                migrate_role=args.migrate_role,
                gateway_role=args.gateway_role,
                runbooks_role=args.runbooks_role,
                database_name=args.database_name or "mcp_guardrail",
                checkpoint_role=args.checkpoint_role,
            )
        )
        return 0

    settings = get_settings()
    db_url = (
        settings.MIGRATE_DATABASE_URL.strip()
        if settings.MIGRATE_DATABASE_URL and settings.MIGRATE_DATABASE_URL.strip()
        else settings.DATABASE_URL
    )
    applied = asyncio.run(
        apply_post_migration_grants(
            db_url,
            migrate_role=args.migrate_role,
            gateway_role=args.gateway_role,
            runbooks_role=args.runbooks_role,
            database_name=args.database_name,
            checkpoint_role=args.checkpoint_role,
        )
    )
    applied += asyncio.run(apply_checkpoint_grants(db_url, checkpoint_role=args.checkpoint_role))
    print(f"Applied {applied} least-privilege grant statements.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
