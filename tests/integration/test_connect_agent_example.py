"""The published example must keep working against the real gateway pipeline."""

import ast
from pathlib import Path

import httpx
import pytest

from apps.shared.config import GatewaySettings
from examples.connect_agent import GuardedTools
from tests.conftest import (
    TEST_JWT_SECRET,
    GatewayTestEnv,
    build_gateway_test_env,
    make_asgi_client_factory,
    mint_jwt,
)

_SECRET = "example-agent-client-secret-at-least-32-chars"
_PR = {"repo": "acme/payments-api", "pr_number": 42}


def _settings() -> GatewaySettings:
    return GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        AGENT_CLIENT_ID="my-agent",
        AGENT_CLIENT_SECRET=_SECRET,
    )


def _bearer(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {mint_jwt(sub=f'{role}-1', role=role)}"}


async def _open_incident(client: httpx.AsyncClient) -> str:
    resp = await client.post(
        "/v1/incidents",
        headers=_bearer("admin"),
        json={"service": "payments-api", "severity": "sev2", "title": "Errors", "description": "x"},
    )
    assert resp.status_code == 201
    return str(resp.json()["id"])


def _tools(env: GatewayTestEnv) -> GuardedTools:
    return GuardedTools(
        "http://testserver",
        "my-agent",
        _SECRET,
        client_factory=make_asgi_client_factory(env.app),
    )


def _comment_count(env: GatewayTestEnv) -> int:
    return len(env.github_store.list_pr_comments("acme/payments-api", 42)["comments"])


@pytest.mark.parametrize(("decision", "comments"), [("approve", 1), ("reject", 0)])
async def test_example_reads_freely_and_writes_only_after_approval(
    decision: str, comments: int
) -> None:
    async with (
        build_gateway_test_env(settings_override=_settings()) as env,
        env.http_client() as client,
    ):
        incident_id = await _open_incident(client)
        tools = _tools(env)
        names = await tools.list_tools()
        assert "github__get_pr" in names
        assert "github__merge_pr" not in names

        pull_request = await tools.call("github__get_pr", _PR, incident_id=incident_id)
        assert "code" not in pull_request

        async def _decide(approval_id: str) -> None:
            resp = await client.post(
                f"/v1/approvals/{approval_id}/{decision}",
                headers=_bearer("approver"),
                json={"reason": "test"},
            )
            assert resp.status_code == 200

        before = _comment_count(env)
        outcome = await tools.write_with_approval(
            "github__post_pr_comment",
            {**_PR, "body": "Possible cause."},
            incident_id=incident_id,
            poll_seconds=0.02,
            on_waiting=_decide,
        )
        after = _comment_count(env)
        assert after - before == comments
        assert (outcome.get("code") == "NOT_APPROVED") is (decision == "reject")


async def test_example_shows_refusals() -> None:
    async with (
        build_gateway_test_env(settings_override=_settings()) as env,
        env.http_client() as client,
    ):
        refused = await _tools(env).call(
            "github__merge_pr", _PR, incident_id=await _open_incident(client)
        )
        assert refused["code"]
        assert refused["message"]


def test_example_can_be_copied_out_of_this_repository() -> None:
    source = Path("examples/connect_agent.py").read_text(encoding="utf-8")
    imported = {
        (node.module or "") if isinstance(node, ast.ImportFrom) else node.names[0].name
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Import | ast.ImportFrom)
    }
    assert not [name for name in imported if name.split(".")[0] in {"apps", "evals", "tests"}]
