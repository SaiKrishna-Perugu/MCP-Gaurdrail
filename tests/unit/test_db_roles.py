"""Unit tests for least-privilege PostgreSQL roles, renderers, and runbooks DB wiring."""

from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path

import pytest
import yaml

from apps.mcp_servers.runbooks_server.server import create_app as create_runbooks_app
from apps.shared.config import get_settings
from apps.shared.db.roles import (
    apply_post_migration_grants,
    render_init_roles_sql,
    render_post_migration_grants_sql,
    validate_sql_identifier,
)
from scripts.render_db_roles_sql import main as render_roles_main

_REPO_ROOT = Path(__file__).resolve().parents[2]


def test_validate_sql_identifier_rejects_unsafe_inputs() -> None:
    assert validate_sql_identifier("mcp_gateway") == "mcp_gateway"
    assert validate_sql_identifier("  mcp_runbooks_1 ") == "mcp_runbooks_1"

    for bad in (
        "",
        "   ",
        "MCP_GATEWAY",
        "1bad",
        "mcp-gateway",
        "mcp_gateway; DROP TABLE audit_events;",
        "mcp_gateway--comment",
        'mcp_"gateway"',
        "public.incidents",
    ):
        with pytest.raises(ValueError, match="Invalid SQL identifier"):
            validate_sql_identifier(bad)


def test_render_init_and_post_migration_grants_sql() -> None:
    init_sql = render_init_roles_sql()
    assert "CREATE EXTENSION IF NOT EXISTS vector;" in init_sql
    assert "mcp_migrate" in init_sql
    assert "mcp_gateway" in init_sql
    assert "mcp_runbooks" in init_sql
    assert "REVOKE ALL ON SCHEMA public FROM PUBLIC;" in init_sql
    assert "REVOKE CREATE ON SCHEMA public FROM PUBLIC;" in init_sql

    grants_sql = render_post_migration_grants_sql()
    assert 'REVOKE ALL ON DATABASE "mcp_guardrail" FROM PUBLIC;' in grants_sql
    assert 'REVOKE ALL ON DATABASE "mcp_guardrail" FROM "mcp_checkpoint";' in grants_sql
    assert "REVOKE ALL ON SCHEMA public FROM PUBLIC;" in grants_sql
    assert "REVOKE CREATE ON SCHEMA public FROM PUBLIC;" in grants_sql

    # Gateway: RW operational, SELECT+INSERT on audit_events/audit_anchors, SELECT on runbook_chunks
    assert (
        'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "incidents", "approvals", '
        '"idempotency_ledger", "budget_usage", "daily_budget_usage", "agent_jobs", '
        '"revoked_tokens", "audit_chain_heads", "notifications" TO "mcp_gateway";' in grants_sql
    )
    assert (
        'GRANT SELECT, INSERT ON TABLE "audit_events", "audit_anchors" TO "mcp_gateway";'
        in grants_sql
    )
    assert 'GRANT SELECT ON TABLE "runbook_chunks" TO "mcp_gateway";' in grants_sql

    # Runbooks gets SELECT, INSERT, UPDATE ONLY on runbook_chunks
    assert 'GRANT SELECT, INSERT, UPDATE ON TABLE "runbook_chunks" TO "mcp_runbooks";' in grants_sql
    assert 'ON TABLE "incidents"' not in grants_sql.split("mcp_runbooks")[1]


def test_render_db_roles_cli(capsys: pytest.CaptureFixture[str]) -> None:
    rc = render_roles_main([])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Role initialization" in out
    assert "Post-migration grants" in out
    assert "mcp_migrate" in out
    assert "mcp_gateway" in out
    assert "mcp_runbooks" in out


async def test_apply_post_migration_grants_noop_on_sqlite() -> None:
    applied = await apply_post_migration_grants("sqlite+aiosqlite:///:memory:")
    assert applied == 0


def test_runbooks_server_fail_closed_in_production_without_runbooks_database_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("MCP_RUNBOOKS_SERVICE_TOKEN", "prod-runbooks-token-1234567890")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://mcp_gateway:pw@db:5432/mcp_guardrail")
    monkeypatch.delenv("RUNBOOKS_DATABASE_URL", raising=False)
    get_settings.cache_clear()
    try:
        with pytest.raises(
            ValueError, match="RUNBOOKS_DATABASE_URL must be configured in production"
        ):
            create_runbooks_app()
    finally:
        get_settings.cache_clear()


def test_runbooks_server_accepts_runbooks_database_url_in_production(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "rb_prod.db"
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("MCP_RUNBOOKS_SERVICE_TOKEN", "prod-runbooks-token-1234567890")
    monkeypatch.setenv("RUNBOOKS_DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    get_settings.cache_clear()
    try:
        app = create_runbooks_app(auto_seed=False)
        assert app is not None
    finally:
        get_settings.cache_clear()


def test_alembic_get_database_url_prefers_migrate_database_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib
    import sys

    from alembic import context as alembic_context
    from alembic.config import Config as AlembicConfig

    dummy_cfg = AlembicConfig()
    dummy_cfg.config_file_name = None
    monkeypatch.setattr(alembic_context, "config", dummy_cfg, raising=False)
    monkeypatch.setattr(alembic_context, "is_offline_mode", lambda: True, raising=False)
    monkeypatch.setattr(alembic_context, "configure", lambda **_kw: None, raising=False)
    monkeypatch.setattr(
        alembic_context,
        "begin_transaction",
        nullcontext,
        raising=False,
    )
    monkeypatch.setattr(alembic_context, "run_migrations", lambda: None, raising=False)

    monkeypatch.setenv(
        "MIGRATE_DATABASE_URL",
        "postgresql+asyncpg://mcp_migrate:pw@db:5432/mcp_guardrail",
    )
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+asyncpg://mcp_gateway:pw@db:5432/mcp_guardrail",
    )
    get_settings.cache_clear()
    try:
        sys.modules.pop("apps.shared.db.migrations.env", None)
        env_mod = importlib.import_module("apps.shared.db.migrations.env")
        assert env_mod.get_database_url().startswith("postgresql+asyncpg://mcp_migrate:")
        monkeypatch.delenv("MIGRATE_DATABASE_URL")
        get_settings.cache_clear()
        assert env_mod.get_database_url().startswith("postgresql+asyncpg://mcp_gateway:")
    finally:
        sys.modules.pop("apps.shared.db.migrations.env", None)
        get_settings.cache_clear()


def test_docker_compose_db_role_isolation() -> None:
    compose = yaml.safe_load((_REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]

    pg_vols = "\n".join(services["postgres"]["volumes"])
    assert "init-roles.sh" in pg_vols
    assert "init-roles.sql" in pg_vols

    migrate_svc = services["migrate"]
    assert "MIGRATE_DATABASE_URL" in migrate_svc["environment"]
    assert "mcp_migrate" in migrate_svc["environment"]["MIGRATE_DATABASE_URL"]
    assert "DATABASE_URL" not in migrate_svc["environment"]
    assert "alembic upgrade head && python -m apps.shared.db.roles --apply" in " ".join(
        migrate_svc["command"]
    )

    gw_env = services["gateway"]["environment"]
    assert "DATABASE_URL" in gw_env
    assert "mcp_gateway" in gw_env["DATABASE_URL"]

    rb_env = services["runbooks-server"]["environment"]
    assert "RUNBOOKS_DATABASE_URL" in rb_env
    assert "mcp_runbooks" in rb_env["RUNBOOKS_DATABASE_URL"]
    assert "DATABASE_URL" not in rb_env
