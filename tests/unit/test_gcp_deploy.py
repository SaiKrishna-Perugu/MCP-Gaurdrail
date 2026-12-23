"""Unit tests for scripts/gcp_bootstrap_secrets.py."""

from urllib.parse import parse_qs, urlsplit

import pytest

from scripts.gcp_bootstrap_secrets import (
    bootstrap_secrets,
    build_checkpoint_database_url,
    build_gateway_database_url,
    build_sql_hardening_statements,
    generate_secret_payloads,
    main,
)


def test_database_url_builders_enforce_distinct_ssl_query_params() -> None:
    gw_url = build_gateway_database_url(
        user="mcp_gateway",
        password="secret-pw-1",
        host="10.41.0.3",
    )
    cp_url = build_checkpoint_database_url(
        user="mcp_checkpoint",
        password="secret-pw-2",
        host="10.41.0.4",
    )

    gw_parsed = urlsplit(gw_url)
    assert gw_parsed.scheme == "postgresql+asyncpg"
    assert gw_parsed.hostname == "10.41.0.3"
    assert gw_parsed.path == "/mcp_guardrail"
    assert parse_qs(gw_parsed.query) == {"ssl": ["require"]}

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
        "mcp-guardrail-prod-gateway-database-url",
        "mcp-guardrail-prod-checkpoint-database-url",
    }
    assert set(payloads.keys()) == expected_keys
    assert len({v for v in payloads.values()}) == len(expected_keys)
    assert payloads["mcp-guardrail-prod-agent-client-id"] == "agent-worker"
    assert len(payloads["mcp-guardrail-prod-agent-client-secret"]) >= 32
    assert all("eyJ" not in val for val in payloads.values())

    assert "?ssl=require" in payloads["mcp-guardrail-prod-gateway-database-url"]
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
    assert len(updated) == 9
    assert "mcp-guardrail-prod-jwt-secret" in captured.out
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
    assert len(pushed) == 8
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
    assert expected.strip() == out.strip()
