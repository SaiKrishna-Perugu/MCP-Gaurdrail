"""Unit tests for scripts/gcp_bootstrap_secrets.py."""

from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from scripts.gcp_bootstrap_secrets import (
    bootstrap_secrets,
    build_checkpoint_database_url,
    build_gateway_database_url,
    build_migrate_database_url,
    build_runbooks_database_url,
    build_sql_hardening_statements,
    generate_secret_payloads,
    main,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_database_url_builders_enforce_distinct_ssl_query_params() -> None:
    mig_url = build_migrate_database_url(
        user="mcp_migrate",
        password="secret-pw-0",
        host="10.41.0.3",
    )
    gw_url = build_gateway_database_url(
        user="mcp_gateway",
        password="secret-pw-1",
        host="10.41.0.3",
    )
    rb_url = build_runbooks_database_url(
        user="mcp_runbooks",
        password="secret-pw-3",
        host="10.41.0.3",
    )
    cp_url = build_checkpoint_database_url(
        user="mcp_checkpoint",
        password="secret-pw-2",
        host="10.41.0.4",
    )

    for label, url, expected_user in (
        ("migrate", mig_url, "mcp_migrate"),
        ("gateway", gw_url, "mcp_gateway"),
        ("runbooks", rb_url, "mcp_runbooks"),
    ):
        parsed = urlsplit(url)
        assert parsed.scheme == "postgresql+asyncpg", label
        assert parsed.username == expected_user, label
        assert parsed.hostname == "10.41.0.3", label
        assert parsed.path == "/mcp_guardrail", label
        assert parse_qs(parsed.query) == {"ssl": ["require"]}, label

    cp_parsed = urlsplit(cp_url)
    assert cp_parsed.scheme == "postgresql"
    assert cp_parsed.hostname == "10.41.0.4"
    assert cp_parsed.path == "/mcp_checkpoint"
    assert parse_qs(cp_parsed.query) == {"sslmode": ["require"]}


def test_generate_secret_payloads_creates_client_credentials_and_csprng_tokens() -> None:
    payloads = generate_secret_payloads(
        prefix="mcp-guardrail-prod",
        gateway_db_host="10.41.0.3",
        checkpoint_db_host="10.41.0.3",
        environ={},
    )

    expected_keys = {
        "mcp-guardrail-prod-jwt-secret",
        "mcp-guardrail-prod-agent-client-id",
        "mcp-guardrail-prod-agent-client-secret",
        "mcp-guardrail-prod-metrics-auth-token",
        "mcp-guardrail-prod-logs-service-token",
        "mcp-guardrail-prod-github-service-token",
        "mcp-guardrail-prod-runbooks-service-token",
        "mcp-guardrail-prod-migrate-database-url",
        "mcp-guardrail-prod-gateway-database-url",
        "mcp-guardrail-prod-runbooks-database-url",
        "mcp-guardrail-prod-checkpoint-database-url",
    }
    assert set(payloads.keys()) == expected_keys
    assert len({v for v in payloads.values()}) == len(expected_keys)
    assert payloads["mcp-guardrail-prod-agent-client-id"] == "agent-worker"
    assert len(payloads["mcp-guardrail-prod-agent-client-secret"]) >= 32
    assert all("eyJ" not in val for val in payloads.values())

    assert "?ssl=require" in payloads["mcp-guardrail-prod-migrate-database-url"]
    assert "?ssl=require" in payloads["mcp-guardrail-prod-gateway-database-url"]
    assert "?ssl=require" in payloads["mcp-guardrail-prod-runbooks-database-url"]
    assert "?sslmode=require" in payloads["mcp-guardrail-prod-checkpoint-database-url"]


def test_bootstrap_secrets_dry_run_emits_no_secret_values(
    capsys: pytest.CaptureFixture[str],
) -> None:
    pushed: list[tuple[str, str, str]] = []

    updated = bootstrap_secrets(
        project_id="demo-project",
        prefix="mcp-guardrail-prod",
        gateway_db_host="10.41.0.3",
        checkpoint_db_host="10.41.0.3",
        dry_run=True,
        environ={},
        push_fn=lambda name, val, proj: pushed.append((name, val, proj)),
    )

    captured = capsys.readouterr()
    assert pushed == []
    assert len(updated) == 11
    assert "mcp-guardrail-prod-jwt-secret" in captured.out
    assert "mcp-guardrail-prod-migrate-database-url" in captured.out
    assert "mcp-guardrail-prod-runbooks-database-url" in captured.out
    assert "mcp-guardrail-prod-agent-client-id" in captured.out
    assert "mcp-guardrail-prod-agent-client-secret" in captured.out
    assert "postgresql+asyncpg://" not in captured.out
    assert "postgresql://" not in captured.out
    assert "ssl=require" not in captured.out
    assert "sslmode=require" not in captured.out
    assert "eyJ" not in captured.out


def test_bootstrap_secrets_skip_existing_and_push_only_missing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    pushed: list[str] = []

    updated = bootstrap_secrets(
        project_id="demo-project",
        prefix="mcp-guardrail-prod",
        gateway_db_host="10.41.0.3",
        checkpoint_db_host="10.41.0.3",
        skip_existing=True,
        environ={},
        exists_fn=lambda name, _proj: name.endswith("-jwt-secret"),
        push_fn=lambda name, _val, _proj: pushed.append(name),
    )

    captured = capsys.readouterr()
    assert "mcp-guardrail-prod-jwt-secret" not in pushed
    assert "mcp-guardrail-prod-jwt-secret" not in updated
    assert len(pushed) == 10
    assert "[skip]" in captured.out
    assert "postgresql+asyncpg://" not in captured.out
    assert "eyJ" not in captured.out


def test_emit_sql_hardening_cli(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["--emit-sql-hardening"])
    assert exit_code == 0
    out = capsys.readouterr().out
    expected = build_sql_hardening_statements()
    assert "REVOKE ALL ON DATABASE mcp_guardrail FROM PUBLIC, mcp_checkpoint;" in out
    assert "GRANT ALL PRIVILEGES ON DATABASE mcp_checkpoint TO mcp_checkpoint;" in out
    assert "REVOKE ALL ON SCHEMA public FROM PUBLIC;" in out
    assert "REVOKE CREATE ON SCHEMA public FROM PUBLIC;" in out
    assert "mcp_migrate" in out
    assert "mcp_gateway" in out
    assert "mcp_runbooks" in out
    assert "audit_events" in out
    assert "audit_anchors" in out
    assert expected.strip() == out.strip()


def test_rerun_keeps_database_passwords_that_match_the_kept_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    users: list[str] = []
    monkeypatch.setattr(
        "scripts.gcp_bootstrap_secrets.ensure_cloudsql_user",
        lambda *, user, **_kwargs: users.append(user),
    )

    bootstrap_secrets(
        project_id="demo-project",
        prefix="mcp-guardrail-prod",
        gateway_db_host="10.41.0.3",
        checkpoint_db_host="10.41.0.3",
        cloudsql_instance="mcp-guardrail-prod-pg16",
        skip_existing=True,
        environ={},
        exists_fn=lambda name, _proj: not name.endswith("-runbooks-database-url"),
        push_fn=lambda _name, _val, _proj: None,
    )

    assert users == ["mcp_runbooks"]


def test_first_deploy_creates_every_database_user() -> None:
    script = (REPO_ROOT / "scripts" / "deploy_gcp.ps1").read_text(encoding="utf-8")
    assert '"--cloudsql-instance", "$NamePrefix-pg16"' in script
    assert script.count("@InstanceArgs") == 2


def test_cloud_run_services_choose_their_cpu_billing() -> None:
    # Leaving cpu_idle unset next to limits silently bills idle instances.
    cloudrun = (REPO_ROOT / "infra" / "terraform-gcp" / "cloudrun.tf").read_text(encoding="utf-8")
    assert cloudrun.count("cpu_idle") == cloudrun.count('resource "google_cloud_run_v2_service"')


def test_cloud_run_callers_avoid_reserved_health_path() -> None:
    for path in ("scripts/deploy_gcp.ps1", "apps/gateway/downstream/client.py"):
        assert "/healthz" not in (REPO_ROOT / path).read_text(encoding="utf-8")


def test_gateway_uses_its_own_database_login() -> None:
    cloudrun = (REPO_ROOT / "infra" / "terraform-gcp" / "cloudrun.tf").read_text(encoding="utf-8")
    gateway = cloudrun.split('resource "google_cloud_run_v2_service" "gateway"')[1]
    gateway = gateway.split('\nresource "')[0]
    assert 'name = "DATABASE_URL"' in gateway
    assert "secret.gateway_database_url." in gateway
    assert "runbooks_database_url" not in gateway


@pytest.mark.parametrize(
    ("extra_args", "expected"),
    [
        ([], ["mcp_gateway", "mcp_runbooks", "mcp_checkpoint"]),
        (["--checkpoint-cloudsql-instance", "cp-pg16"], ["mcp_gateway", "mcp_runbooks"]),
    ],
)
def test_restrict_db_users_covers_runtime_logins_but_not_migrations(
    monkeypatch: pytest.MonkeyPatch, extra_args: list[str], expected: list[str]
) -> None:
    users: list[str] = []
    monkeypatch.setattr(
        "scripts.gcp_bootstrap_secrets.restrict_cloudsql_user",
        lambda *, user, **_kwargs: users.append(user),
    )
    args = ["--restrict-db-users", "--project-id", "demo", "--cloudsql-instance", "pg16"]
    assert main([*args, *extra_args]) == 0
    assert users == expected
