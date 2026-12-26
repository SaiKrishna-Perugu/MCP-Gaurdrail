"""Regression tests: a write whose reply is lost must never be executed twice."""

import json
from typing import Any

import httpx
import pytest

from apps.agent_worker.llm_adapter import LLMDecision
from apps.agent_worker.mcp_client import ToolCallResponse
from apps.agent_worker.state import TriageInput, TriageRunResult
from apps.agent_worker.worker import TriageAgentWorker
from apps.gateway.downstream.client import _write_outcome_from_error
from apps.mcp_servers.github_server.backends import LiveGitHubBackend
from apps.shared.contracts import ErrorCode, GuardrailError
from tests.conftest import GatewayTestEnv

TOOL = "github__post_pr_comment"
ARGS = {"repo": "acme/payments-api", "pr_number": 42, "body": "Rollback recommended"}
DAY_SECONDS = 86_400


def _payload(result: Any) -> dict[str, Any]:
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    return dict(json.loads(result.content[0].text))


async def _create_incident(env: GatewayTestEnv) -> str:
    async with env.http_client() as client:
        resp = await client.post(
            "/v1/incidents",
            headers={"Authorization": f"Bearer {env.mint_jwt(role='admin', sub='admin-1')}"},
            json={"service": "payments-api", "severity": "sev2", "title": "t", "description": "d"},
        )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


async def _approve(env: GatewayTestEnv, approval_id: str) -> None:
    async with env.http_client() as client:
        resp = await client.post(
            f"/v1/approvals/{approval_id}/approve",
            headers={"Authorization": f"Bearer {env.mint_jwt(role='approver', sub='human-1')}"},
            json={},
        )
    assert resp.status_code == 200, resp.text


class _Gateway:
    """MCP client for the in-process gateway that records the keys used for writes."""

    def __init__(self, env: GatewayTestEnv) -> None:
        self.env = env
        self.keys: list[str | None] = []

    async def list_tools(self) -> list[dict[str, Any]]:
        return []

    async def report_llm_usage(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {}

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        idempotency_key: str | None = None,
        approval_id: str | None = None,
        incident_id: str | None = None,
        correlation_id: str | None = None,
    ) -> ToolCallResponse:
        headers = {"Idempotency-Key": str(idempotency_key), "X-Incident-Id": str(incident_id)}
        if approval_id:
            headers["X-Approval-Id"] = approval_id
        self.keys.append(idempotency_key)
        token = self.env.mint_jwt(role="triage_agent", sub="agent-1")
        async with self.env.open_mcp(token, headers=headers) as session:
            result = await session.call_tool(tool_name, arguments)
        payload = _payload(result)
        return ToolCallResponse(
            tool_name=tool_name,
            is_error=bool(result.isError),
            error_code=payload.get("code"),
            error_message=payload.get("message"),
            payload=payload,
            details=payload.get("details") or {},
        )


class _PersistentLlm:
    """Requests the same write until it succeeds, as a model retrying an error would."""

    async def decide(self, state: Any) -> LLMDecision:
        history = state.get("tool_history") or []
        if history and not history[-1]["is_error"]:
            return LLMDecision(action="finalize")
        return LLMDecision(action="call_tool", tool_name=TOOL, arguments=dict(ARGS))


def _break_downstream(env: GatewayTestEnv, *, applied: bool, times: int = 1) -> None:
    """Fail the next `times` writes, either after or before they reach GitHub."""
    downstream = env.app.state.downstream
    real = downstream.call_tool
    remaining = [times]

    async def flaky(name: str, arguments: dict[str, Any]) -> Any:
        if remaining[0] <= 0:
            return await real(name, arguments)
        remaining[0] -= 1
        if applied:
            await real(name, arguments)
        raise GuardrailError(ErrorCode.DOWNSTREAM_ERROR, "timed out", status_code=504)

    downstream.call_tool = flaky


def _worker(env: GatewayTestEnv, client: Any) -> TriageAgentWorker:
    async def sleep(seconds: float) -> None:
        env.clock.advance(seconds)

    return TriageAgentWorker(mcp_client=client, llm_router=_PersistentLlm(), sleep=sleep)  # type: ignore[arg-type]


def _triage_input(incident_id: str) -> TriageInput:
    return TriageInput(incident_id=incident_id, title="t", description="d", service="payments-api")


async def _approve_until_done(
    env: GatewayTestEnv, worker: TriageAgentWorker, result: TriageRunResult
) -> tuple[TriageRunResult, int]:
    approvals = 0
    while result.status == "awaiting_approval" and approvals < 5:
        assert result.pending_approval is not None
        approvals += 1
        approval_id = result.pending_approval.approval_id
        await _approve(env, approval_id)
        result = await worker.resume_hitl(result.thread_id, "approved", approval_id)
    return result, approvals


async def test_worker_lost_reply_writes_once_with_one_approval(gateway_env: GatewayTestEnv) -> None:
    env = gateway_env
    _break_downstream(env, applied=True)
    client = _Gateway(env)
    worker = _worker(env, client)
    result = await worker.start_triage(_triage_input(await _create_incident(env)))
    result, approvals = await _approve_until_done(env, worker, result)

    assert result.status == "completed"
    assert approvals == 1
    assert len(set(client.keys)) == 1
    assert len(env.github_store.mutations) == 1


async def test_worker_retries_write_that_was_never_applied(gateway_env: GatewayTestEnv) -> None:
    env = gateway_env
    _break_downstream(env, applied=False)
    worker = _worker(env, _Gateway(env))
    result = await worker.start_triage(_triage_input(await _create_incident(env)))
    result, approvals = await _approve_until_done(env, worker, result)

    assert result.status == "completed"
    assert result.tool_history[0].error_code == "WRITE_NOT_APPLIED"
    assert approvals == 2  # the first approval was consumed by the failed attempt
    assert len(env.github_store.mutations) == 1


async def test_unresolved_write_fails_run_and_job_retry_reuses_key(
    gateway_env: GatewayTestEnv,
) -> None:
    env = gateway_env
    _break_downstream(env, applied=True)
    downstream = env.app.state.downstream
    real_reconcile = downstream.reconcile_github_write

    async def unavailable(_payload: dict[str, Any]) -> dict[str, Any]:
        raise GuardrailError(ErrorCode.DOWNSTREAM_ERROR, "github down", status_code=502)

    downstream.reconcile_github_write = unavailable
    client = _Gateway(env)
    worker = _worker(env, client)
    paused = await worker.start_triage(_triage_input(await _create_incident(env)))
    assert paused.pending_approval is not None
    approval_id = paused.pending_approval.approval_id
    await _approve(env, approval_id)

    failed = await worker.resume_hitl(paused.thread_id, "approved", approval_id)
    assert failed.status == "failed"
    assert "unknown" in str(failed.error_message)

    # The queue retries the same resume job once GitHub is reachable again.
    downstream.reconcile_github_write = real_reconcile
    done = await worker.resume_hitl(paused.thread_id, "approved", approval_id)
    assert done.status == "completed"
    assert len(set(client.keys)) == 1
    assert len(env.github_store.mutations) == 1

    # A duplicate delivery of the finished job reports the result without running again.
    calls = len(client.keys)
    assert (await worker.resume_hitl(paused.thread_id, "approved", approval_id)) == done
    assert len(client.keys) == calls


async def test_worker_crash_during_write_resumes_with_same_key(gateway_env: GatewayTestEnv) -> None:
    env = gateway_env

    class _Crash(BaseException):
        pass

    class _CrashingGateway(_Gateway):
        crash = True

        async def call_tool(self, *args: Any, **kwargs: Any) -> ToolCallResponse:
            resp = await super().call_tool(*args, **kwargs)
            if kwargs.get("approval_id") and self.crash:
                self.crash = False
                raise _Crash
            return resp

    client = _CrashingGateway(env)
    worker = _worker(env, client)
    paused = await worker.start_triage(_triage_input(await _create_incident(env)))
    assert paused.pending_approval is not None
    approval_id = paused.pending_approval.approval_id
    await _approve(env, approval_id)
    with pytest.raises(_Crash):
        await worker.resume_hitl(paused.thread_id, "approved", approval_id)

    done = await worker.resume_hitl(paused.thread_id, "approved", approval_id)
    assert done.status == "completed"
    assert len(set(client.keys)) == 1
    assert len(env.github_store.mutations) == 1


async def test_stale_resume_is_not_applied_to_a_later_approval(gateway_env: GatewayTestEnv) -> None:
    env = gateway_env
    _break_downstream(env, applied=False)
    worker = _worker(env, _Gateway(env))
    first = await worker.start_triage(_triage_input(await _create_incident(env)))
    assert first.pending_approval is not None
    first_id = first.pending_approval.approval_id
    await _approve(env, first_id)
    second = await worker.resume_hitl(first.thread_id, "approved", first_id)
    assert second.pending_approval is not None
    assert second.pending_approval.approval_id != first_id

    again = await worker.resume_hitl(first.thread_id, "approved", first_id)
    assert again.status == "awaiting_approval"
    assert again.pending_approval == second.pending_approval
    assert env.github_store.mutations == []


async def _lose_reply(env: GatewayTestEnv, client: _Gateway, incident_id: str, key: str) -> None:
    _break_downstream(env, applied=True)
    pending = await client.call_tool(TOOL, ARGS, idempotency_key=key, incident_id=incident_id)
    approval_id = pending.details["approval_id"]
    await _approve(env, approval_id)
    lost = await client.call_tool(
        TOOL, ARGS, idempotency_key=key, incident_id=incident_id, approval_id=approval_id
    )
    assert lost.error_code == "DOWNSTREAM_ERROR"
    assert len(env.github_store.mutations) == 1


async def test_gateway_adopts_unresolved_write_sent_under_new_key(
    gateway_env: GatewayTestEnv,
) -> None:
    env = gateway_env
    client = _Gateway(env)
    incident_id = await _create_incident(env)
    await _lose_reply(env, client, incident_id, "key-1")

    retry = await client.call_tool(TOOL, ARGS, idempotency_key="key-2", incident_id=incident_id)
    assert not retry.is_error
    assert len(env.github_store.mutations) == 1

    # Once settled, an intentional identical write under another key is a new request.
    fresh = await client.call_tool(TOOL, ARGS, idempotency_key="key-3", incident_id=incident_id)
    assert fresh.error_code == "APPROVAL_REQUIRED"


async def test_unknown_write_is_still_reconciled_after_ledger_ttl(
    gateway_env: GatewayTestEnv,
) -> None:
    env = gateway_env
    client = _Gateway(env)
    incident_id = await _create_incident(env)
    await _lose_reply(env, client, incident_id, "key-1")
    env.clock.advance(DAY_SECONDS + 1)

    retry = await client.call_tool(TOOL, ARGS, idempotency_key="key-1", incident_id=incident_id)
    assert not retry.is_error
    assert len(env.github_store.mutations) == 1


def _live_backend(heads: list[str]) -> LiveGitHubBackend:
    """Backend whose PR head moves to the next entry of `heads` after each diff read."""
    position = [0]

    def handler(request: httpx.Request) -> httpx.Response:
        head = heads[min(position[0], len(heads) - 1)]
        if "diff" in request.headers.get("accept", ""):
            position[0] += 1
            return httpx.Response(200, text=f"diff --git a/f b/f\n+at {head}\n")
        return httpx.Response(200, json={"number": 42, "head": {"sha": head, "ref": "x"}})

    return LiveGitHubBackend(token="t", transport=httpx.MockTransport(handler))


async def test_pr_diff_refetched_when_push_lands_during_read() -> None:
    old, new = "a" * 40, "b" * 40
    diff = await _live_backend([old, new, new]).get_pr_diff("acme/payments-api", 42)
    assert diff["head_sha"] == new
    assert new in diff["diff"]


async def test_pr_diff_reports_no_head_when_it_never_settles() -> None:
    heads = [c * 40 for c in "abcdef"]
    diff = await _live_backend(heads).get_pr_diff("acme/payments-api", 42)
    assert diff["head_sha"] is None


async def test_refused_write_reports_the_reason_without_retrying(
    gateway_env: GatewayTestEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = gateway_env

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("github post_pr_comment: upstream HTTP 403: not accessible by token")

    client = _Gateway(env)
    worker = _worker(env, client)
    paused = await worker.start_triage(_triage_input(await _create_incident(env)))
    assert paused.pending_approval is not None
    approval_id = paused.pending_approval.approval_id
    await _approve(env, approval_id)
    first_key = client.keys[0]
    monkeypatch.setattr(env.github_store, "post_pr_comment", refuse)
    monkeypatch.setattr(env.github_store, "create_issue", refuse)
    result = await worker.resume_hitl(paused.thread_id, "approved", approval_id)

    refused = result.tool_history[0]
    assert refused.error_code == "DOWNSTREAM_ERROR"
    assert "HTTP 403" in str(refused.error_message)
    assert client.keys.count(first_key) == 2  # the approval request and a single attempt
    assert env.github_store.mutations == []


@pytest.mark.parametrize(
    ("error", "outcome"),
    [
        ("upstream HTTP 422: x", "rejected"),
        ("resource not found (HTTP 404)", "rejected"),
        ("upstream HTTP 502: x", "unknown"),
        ("upstream rate limit exceeded (HTTP 403)", "unknown"),
        ("upstream request failed (ReadTimeout)", "unknown"),
        (
            "upstream HTTP 500: Error executing tool x: github x: upstream HTTP 403",
            "unknown",
        ),
    ],
)
def test_only_clear_refusals_settle_a_write(error: str, outcome: str) -> None:
    message = f"Error executing tool create_issue: github create_issue: {error}"
    assert _write_outcome_from_error(message) == outcome
