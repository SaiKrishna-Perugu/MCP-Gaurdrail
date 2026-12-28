"""Integration tests for Phase C (Workstreams 2.3 & 2.4): Claude 5.6, backends, pilot policy."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import yaml

from apps.agent_worker.llm_adapter import (
    MODEL_PRICING_PER_MILLION,
    AnthropicClaudeAdapter,
    GoogleGeminiAdapter,
    _estimate_cost_microusd,
)
from apps.agent_worker.state import TriageState
from apps.gateway.policy import PolicyEngine
from apps.mcp_servers.github_server.backends import MockGitHubBackend, build_github_backend
from apps.mcp_servers.logs_server.backends import MockLogsBackend, build_logs_backend
from apps.shared.config import GatewaySettings
from apps.shared.contracts import ApprovalStatus, ErrorCode, Principal
from apps.shared.db.repositories import ApprovalRepo
from tests.conftest import TEST_JWT_SECRET, build_gateway_test_env

_REPO_ROOT = Path(__file__).resolve().parents[2]
_POLICY_PATH = _REPO_ROOT / "policies" / "rbac.yaml"
_PILOT_POLICY_PATH = _REPO_ROOT / "policies" / "rbac.pilot.example.yaml"


def _parse_tool_result(result: Any) -> dict[str, Any]:
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    assert result.content
    text = getattr(result.content[0], "text", "")
    parsed = json.loads(text)
    assert isinstance(parsed, dict)
    return parsed


# ---------------------------------------------------------------------------
# Workstream 2.3 — Claude Model (claude-sonnet-5-6) & $2/$10 Pricing
# ---------------------------------------------------------------------------


async def test_claude_sonnet_5_6_default_and_model_pricing() -> None:
    cfg = GatewaySettings(JWT_SECRET=TEST_JWT_SECRET)
    assert cfg.ANTHROPIC_MODEL == "claude-sonnet-5-6"

    assert MODEL_PRICING_PER_MILLION["claude-sonnet-5-6"] == (2.00, 10.00)
    assert MODEL_PRICING_PER_MILLION["claude-3-5-sonnet-latest"] == (3.00, 15.00)
    assert MODEL_PRICING_PER_MILLION["gemini-3.8-flash"] == (1.50, 7.50)

    # Exact $2/$10 per 1M tokens for claude-sonnet-5-6 and anthropic fallback
    assert (
        _estimate_cost_microusd("anthropic", 1_000_000, 1_000_000, model="claude-sonnet-5-6")
        == 12_000_000
    )
    assert _estimate_cost_microusd("anthropic", 1_000_000, 1_000_000) == 12_000_000
    assert (
        _estimate_cost_microusd("anthropic", 1_000_000, 1_000_000, model="claude-3-5-sonnet-latest")
        == 18_000_000
    )
    assert (
        _estimate_cost_microusd("gemini", 1_000_000, 1_000_000, model="gemini-3.8-flash")
        == 9_000_000
    )
    # A Gemini model without a listed price must not look cheaper than the one we know.
    assert (
        _estimate_cost_microusd("gemini", 1_000_000, 1_000_000, model="gemini-unlisted")
        == 9_000_000
    )
    assert _estimate_cost_microusd("gemini", 1_000_000, 1_000_000) == 9_000_000
    assert _estimate_cost_microusd("simulator", 1_000, 1_000) == 0

    mock_anthropic = MagicMock()
    mock_anthropic.messages = MagicMock()
    mock_anthropic.messages.create = AsyncMock(
        return_value=SimpleNamespace(
            content=[],
            usage=SimpleNamespace(input_tokens=1_000_000, output_tokens=1_000_000),
        )
    )
    adapter = AnthropicClaudeAdapter(api_key="test-key", client=mock_anthropic)
    assert adapter.model_name == "claude-sonnet-5-6"

    state: TriageState = {
        "incident_id": "inc-pricing-1",
        "tenant_id": "default",
        "title": "Test",
        "description": "Test",
        "service": "payments-api",
        "tool_history": [],
        "available_tools": [],
        "step_count": 0,
        "max_steps": 8,
    }
    decision = await adapter.decide(state)
    assert decision.usage.cost_microusd == 12_000_000

    mock_gemini = MagicMock()
    mock_gemini.aio = MagicMock()
    mock_gemini.aio.models = MagicMock()
    mock_gemini.aio.models.generate_content = AsyncMock(
        return_value=SimpleNamespace(
            function_calls=[],
            usage_metadata=SimpleNamespace(
                prompt_token_count=1_000_000,
                candidates_token_count=400_000,
                thoughts_token_count=600_000,
            ),
            text="Done",
        )
    )
    gemini = GoogleGeminiAdapter(api_key="test-key", model="gemini-3.8-flash", client=mock_gemini)
    g_decision = await gemini.decide(state)
    assert g_decision.usage.completion_tokens == 1_000_000
    assert g_decision.usage.cost_microusd == 9_000_000


# ---------------------------------------------------------------------------
# Workstream 2.4 — Fail-Closed Mock Backends in Production
# ---------------------------------------------------------------------------


async def test_backends_fail_closed_in_production_unless_allowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in ("ENVIRONMENT", "GITHUB_BACKEND", "LOGS_BACKEND", "ALLOW_MOCK_BACKENDS"):
        monkeypatch.delenv(var, raising=False)

    # Production + mock + ALLOW_MOCK_BACKENDS=false -> fail closed
    prod_cfg = GatewaySettings(
        ENVIRONMENT="production",
        GITHUB_BACKEND="mock",
        LOGS_BACKEND="mock",
        ALLOW_MOCK_BACKENDS=False,
    )
    with pytest.raises(ValueError, match="GITHUB_BACKEND='mock' is forbidden in production"):
        build_github_backend(prod_cfg)
    with pytest.raises(ValueError, match="LOGS_BACKEND='mock' is forbidden in production"):
        build_logs_backend(prod_cfg)

    # Env override ALLOW_MOCK_BACKENDS=true unlocks mock in production
    monkeypatch.setenv("ALLOW_MOCK_BACKENDS", "true")
    gh_mock = build_github_backend(prod_cfg)
    logs_mock = build_logs_backend(prod_cfg)
    assert isinstance(gh_mock, MockGitHubBackend)
    assert isinstance(logs_mock, MockLogsBackend)
    await gh_mock.aclose()
    await logs_mock.aclose()

    # Non-production ENVIRONMENT=test permits mock without ALLOW_MOCK_BACKENDS
    monkeypatch.delenv("ALLOW_MOCK_BACKENDS", raising=False)
    test_cfg = GatewaySettings(
        ENVIRONMENT="test",
        GITHUB_BACKEND="mock",
        LOGS_BACKEND="mock",
        ALLOW_MOCK_BACKENDS=False,
    )
    gh_test = build_github_backend(test_cfg)
    logs_test = build_logs_backend(test_cfg)
    assert isinstance(gh_test, MockGitHubBackend)
    assert isinstance(logs_test, MockLogsBackend)
    await gh_test.aclose()
    await logs_test.aclose()


# ---------------------------------------------------------------------------
# Workstream 2.4 — POLICY_ALLOWED_REPOS & POLICY_READ_ONLY_MODE
# ---------------------------------------------------------------------------


def test_policy_allowed_repos_validation_and_exact_matching() -> None:
    for bad_val in (
        "",
        "   ",
        "myorg/pilot-repo,,myorg/other.repo",
        "myorg/pilot-repo,",
        ",myorg/pilot-repo",
        "not-a-repo",
        "myorg/sub/repo",
        "../etc",
        "myorg/..",
        "./repo",
        "myorg/.",
        "myorg/repo..name",
        "myorg/repo with spaces",
    ):
        with pytest.raises(ValueError):
            PolicyEngine.from_yaml_file(_POLICY_PATH, allowed_repos=bad_val)

    engine = PolicyEngine.from_yaml_file(
        _POLICY_PATH,
        allowed_repos="myorg/pilot-repo, myorg/other.repo",
    )
    triage = Principal(
        sub="agent-1", tenant_id="default", role="triage_agent", roles=["triage_agent"]
    )
    responder = Principal(sub="agent-2", tenant_id="default", role="responder", roles=["responder"])

    # Allowed repos succeed
    assert engine.evaluate_tool_call(
        triage, "github__get_pr", {"repo": "myorg/pilot-repo", "pr_number": 1}
    ).allowed
    assert engine.evaluate_tool_call(
        triage, "github__get_pr", {"repo": "myorg/other.repo", "pr_number": 1}
    ).allowed

    # Original acme/* repo from YAML is now denied; regex-injection attempts also denied
    for rejected_repo in (
        "acme/payments-api",
        "myorg/pilot-repo\n",
        "myorg/pilot-repoX",
        "myorg/otherXrepo",
        "../etc/passwd",
        "other-org/prod-secrets",
    ):
        decision = engine.evaluate_tool_call(
            triage, "github__get_pr", {"repo": rejected_repo, "pr_number": 1}
        )
        assert not decision.allowed, f"Expected denial for {rejected_repo!r}"
        assert decision.effect == "deny"

    # Explicit deny rules remain intact and untouched
    merge_denied = engine.evaluate_tool_call(
        triage,
        "github__merge_pr",
        {"repo": "myorg/pilot-repo", "pr_number": 1, "head_sha": "a" * 40},
    )
    assert not merge_denied.allowed
    assert merge_denied.rule_id == "triage-deny-merge-pr"

    # Responder's github__merge_pr rule preserves required=True on head_sha & scopes repo
    resp_missing_sha = engine.evaluate_tool_call(
        responder,
        "github__merge_pr",
        {"repo": "myorg/pilot-repo", "pr_number": 1},
    )
    assert not resp_missing_sha.allowed
    resp_ok = engine.evaluate_tool_call(
        responder,
        "github__merge_pr",
        {"repo": "myorg/pilot-repo", "pr_number": 1, "head_sha": "a" * 40},
    )
    assert resp_ok.allowed
    assert resp_ok.requires_hitl is True


async def test_gateway_policy_allowed_repos_and_read_only_mode_e2e() -> None:
    assert _PILOT_POLICY_PATH.is_file()
    pilot_yaml = yaml.safe_load(_PILOT_POLICY_PATH.read_text(encoding="utf-8"))
    assert pilot_yaml["default_effect"] == "deny"

    # 1. End-to-end POLICY_ALLOWED_REPOS + POLICY_READ_ONLY_MODE=true wired via GatewaySettings
    ro_settings = GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        POLICY_PATH=str(_POLICY_PATH),
        POLICY_ALLOWED_REPOS="myorg/pilot-repo,myorg/other.repo",
        POLICY_READ_ONLY_MODE=True,
    )
    async with build_gateway_test_env(settings_override=ro_settings) as env:
        env.github_store.add_pr("myorg/pilot-repo", 7, "Pilot PR")
        env.github_store.add_pr("myorg/other.repo", 8, "Other Pilot PR")
        pilot_sha = str(env.github_store.get_pr("myorg/pilot-repo", 7)["head_sha"])

        intake_tok = env.mint_jwt(role="intake", sub="intake-pilot")
        triage_tok = env.mint_jwt(role="triage_agent", sub="triage-pilot")
        responder_tok = env.mint_jwt(role="responder", sub="responder-pilot")

        async with env.http_client() as client:
            inc_resp = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "service": "payments-api",
                    "severity": "sev2",
                    "title": "Pilot read-only triage",
                    "description": "Verify allowlist and read-only enforcement",
                },
            )
            assert inc_resp.status_code == 201
            inc_id = str(inc_resp.json()["id"])

        # Seed a pre-approved HITL approval in DB to prove read-only mode denies BEFORE consume!
        async with env.session_factory() as db_session:
            apr_repo = ApprovalRepo(db_session)
            apr = await apr_repo.create_approval(
                tenant_id="default",
                requested_by="triage-pilot",
                tool_name="github__post_pr_comment",
                tool_schema_hash="a" * 64,
                args_hash="b" * 64,
                args_redacted={"repo": "myorg/pilot-repo", "pr_number": 7, "body": "hi"},
                risk_level="medium",
                incident_id=inc_id,
                ttl_seconds=900,
            )
            await apr_repo.approve(apr.id, "default", "human-approver", reason="Pre-existing")
            pre_apr_id = apr.id
            await db_session.commit()

        # tools/list hides all write/mutating tools
        expected_ro_tools = {
            "logs__query_logs",
            "logs__get_trace",
            "logs__list_services",
            "github__get_pr",
            "github__get_pr_diff",
            "github__list_recent_commits",
            "github__list_pr_comments",
            "runbooks__search_runbooks",
            "runbooks__get_runbook",
        }
        for tok in (triage_tok, responder_tok):
            async with env.open_mcp(tok, headers={"X-Incident-Id": inc_id}) as session:
                listed = {t.name for t in (await session.list_tools()).tools}
                assert listed == expected_ro_tools

        # Allowed pilot repo reads succeed; acme/* and regex injections are denied
        async with env.open_mcp(
            triage_tok,
            headers={
                "X-Incident-Id": inc_id,
                "Idempotency-Key": "idem-ro-1",
                "X-Approval-Id": pre_apr_id,
            },
        ) as session:
            ok_pr = await session.call_tool(
                "github__get_pr", {"repo": "myorg/pilot-repo", "pr_number": 7}
            )
            assert not ok_pr.isError
            assert _parse_tool_result(ok_pr)["repo"] == "myorg/pilot-repo"

            denied_acme = await session.call_tool(
                "github__get_pr", {"repo": "acme/payments-api", "pr_number": 42}
            )
            assert denied_acme.isError
            assert _parse_tool_result(denied_acme)["code"] == ErrorCode.POLICY_DENIED.value

            for bad_repo in ("myorg/pilot-repo\n", "myorg/pilot-repoX", "../etc/passwd"):
                bad_res = await session.call_tool(
                    "github__get_pr", {"repo": bad_repo, "pr_number": 7}
                )
                assert bad_res.isError
                assert _parse_tool_result(bad_res)["code"] == ErrorCode.POLICY_DENIED.value

            # Write tool denied with rule_id="read-only-pilot-mode" even with approved approval_id
            denied_comment = await session.call_tool(
                "github__post_pr_comment",
                {"repo": "myorg/pilot-repo", "pr_number": 7, "body": "Should fail"},
            )
            assert denied_comment.isError
            err_comment = _parse_tool_result(denied_comment)
            assert err_comment["code"] == ErrorCode.POLICY_DENIED.value
            assert "read-only-pilot-mode" in err_comment["message"] or (
                "POLICY_READ_ONLY_MODE" in err_comment["message"]
            )

        # Verify pre-approved approval was NOT consumed and zero mutations happened
        async with env.session_factory() as db_session:
            apr_after = await ApprovalRepo(db_session).get_approval(
                pre_apr_id, "default", populate_existing=True
            )
            assert apr_after is not None
            assert apr_after.status == ApprovalStatus.APPROVED
            assert apr_after.consumed_at is None
        assert len(env.github_store.mutations) == 0

        # Responder merge_pr also denied with read-only-pilot-mode
        async with env.open_mcp(
            responder_tok,
            headers={
                "X-Incident-Id": inc_id,
                "Idempotency-Key": "idem-ro-merge-1",
                "X-Approval-Id": pre_apr_id,
            },
        ) as session:
            denied_merge = await session.call_tool(
                "github__merge_pr",
                {
                    "repo": "myorg/pilot-repo",
                    "pr_number": 7,
                    "head_sha": pilot_sha,
                    "merge_method": "squash",
                },
            )
            assert denied_merge.isError
            err_merge = _parse_tool_result(denied_merge)
            assert err_merge["code"] == ErrorCode.POLICY_DENIED.value
            assert "POLICY_READ_ONLY_MODE" in err_merge["message"]

        # Confirm rule_id="read-only-pilot-mode" directly via PolicyEngine
        ro_decision = env.app.state.policy.evaluate_tool_call(
            Principal(
                sub="responder-pilot",
                tenant_id="default",
                role="responder",
                roles=["responder"],
            ),
            "github__merge_pr",
            {"repo": "myorg/pilot-repo", "pr_number": 7, "head_sha": pilot_sha},
        )
        assert not ro_decision.allowed
        assert ro_decision.rule_id == "read-only-pilot-mode"


# ---------------------------------------------------------------------------
# Deployment Compose Checks
# ---------------------------------------------------------------------------


def test_docker_compose_worker_serve_and_allow_mock_isolation() -> None:
    compose = yaml.safe_load((_REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]

    worker = services["agent-worker"]
    assert worker["command"] == ["python", "-m", "apps.agent_worker.worker", "serve"]
    cmd_str = " ".join(worker["command"])
    assert "sleep" not in cmd_str
    assert "signal.pause" not in cmd_str

    worker_env = worker["environment"]
    assert worker_env["ANTHROPIC_MODEL"] == "${ANTHROPIC_MODEL:-claude-sonnet-5-6}"
    assert "AGENT_JWT_TOKEN" in worker_env
    assert "AGENT_CLIENT_ID" in worker_env
    assert "AGENT_CLIENT_SECRET" in worker_env
    assert "AGENT_TOKEN_URL" in worker_env
    for forbidden_worker_key in (
        "JWT_SECRET",
        "DATABASE_URL",
        "ALERT_WEBHOOK_SECRET",
        "PAGERDUTY_WEBHOOK_SECRET",
        "MCP_LOGS_SERVICE_TOKEN",
        "MCP_GITHUB_SERVICE_TOKEN",
        "MCP_RUNBOOKS_SERVICE_TOKEN",
        "ALLOW_MOCK_BACKENDS",
    ):
        assert forbidden_worker_key not in worker_env

    # Only the worker reaches ServiceNow and Microsoft, so only it gets their secrets.
    for secret in ("SERVICENOW_CLIENT_SECRET", "GRAPH_CLIENT_SECRET"):
        assert secret in worker_env
        assert secret not in services["gateway"]["environment"]
    assert worker_env["CONNECTORS"] == services["gateway"]["environment"]["CONNECTORS"]

    # ALLOW_MOCK_BACKENDS must ONLY be set on logs-server and github-server
    assert "ALLOW_MOCK_BACKENDS" in services["logs-server"]["environment"]
    assert "ALLOW_MOCK_BACKENDS" in services["github-server"]["environment"]
    for isolated_svc in ("gateway", "agent-worker", "runbooks-server"):
        assert "ALLOW_MOCK_BACKENDS" not in services[isolated_svc]["environment"]

    gw_env = services["gateway"]["environment"]
    for expected_gw_key in (
        "POLICY_ALLOWED_REPOS",
        "POLICY_READ_ONLY_MODE",
        "ALERT_WEBHOOK_SECRET",
        "MAX_TOKEN_TTL_SECONDS",
        "OIDC_ISSUER_URL",
        "OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET",
        "OIDC_REDIRECT_URI",
        "AGENT_CLIENT_ID",
        "AGENT_CLIENT_SECRET",
        "AGENT_WORKLOAD_CLIENTS_JSON",
    ):
        assert expected_gw_key in gw_env
