"""What a reviewer can read before approving, from a paused investigation to its report."""

from typing import Any

import sqlalchemy as sa

from apps.gateway.findings import _as_lines, _finding
from apps.shared.db.models import AgentJob
from tests.integration.test_connectors import Setup, _setup


async def _paused(s: Setup) -> str:
    await s.add_servicenow_incident_that_wants_a_change()
    assert await s.daemon._cycle() is True
    [approval] = (await s.client.get("/v1/approvals", headers=s.auth("approver", "amy"))).json()
    return str(approval["id"])


async def test_reviewer_sees_what_the_agent_found_before_and_after_deciding() -> None:
    async with _setup() as s:
        approval_id = await _paused(s)
        url = f"/v1/approvals/{approval_id}/findings"
        headers = s.auth("approver", "amy")
        before = (await s.client.get(url, headers=headers)).json()

        decision = await s.client.post(f"/v1/approvals/{approval_id}/approve", headers=headers)
        assert decision.status_code == 200
        assert await s.daemon._cycle() is True
        after = (await s.client.get(url, headers=headers)).json()

    assert before["incident_title"] == "INC0010001: Checkout returns HTTP 500"
    assert (before["service"], before["severity"]) == ("payments-api", "sev1")
    assert before["incident_description"] == "Started after the last release."
    names = [check["tool_name"] for check in before["checks"]]
    assert names[0] == "logs__query_logs"
    assert "github__get_pr_diff" in names
    diff = before["checks"][names.index("github__get_pr_diff")]
    assert diff["arguments"] == {"repo": "acme/payments-api", "pr_number": 42}
    assert "\n  -        pool_size=50,\n" in diff["text"]
    assert "_provenance" not in str(before)
    assert not any(check["failed"] or check["suspicious"] for check in before["checks"])
    # The approved change happens later, so it must not appear as something known beforehand.
    assert after == before


async def test_findings_need_both_permissions_and_the_same_client() -> None:
    async with _setup() as s:
        approval_id = await _paused(s)
        url = f"/v1/approvals/{approval_id}/findings"
        other = s.env.mint_jwt(role="approver", sub="eve", tenant_id="another-client")
        statuses = {
            "nobody": (await s.client.get(url)).status_code,
            "connector": (await s.client.get(url, headers=s.auth("connector", "c"))).status_code,
            "other client": (
                await s.client.get(url, headers={"Authorization": f"Bearer {other}"})
            ).status_code,
            "unknown": (
                await s.client.get(
                    "/v1/approvals/apr_missing/findings", headers=s.auth("approver", "amy")
                )
            ).status_code,
        }
    assert statuses == {"nobody": 401, "connector": 403, "other client": 404, "unknown": 404}


async def test_checks_are_missing_until_the_worker_saves_them() -> None:
    async with _setup() as s:
        approval_id = await _paused(s)
        async with s.env.session_factory() as session:
            await session.execute(sa.update(AgentJob).values(result_json=None))
            await session.commit()
        resp = await s.client.get(
            f"/v1/approvals/{approval_id}/findings", headers=s.auth("approver", "amy")
        )
    assert resp.status_code == 200
    assert resp.json()["checks"] is None
    assert resp.json()["incident_title"] == "INC0010001: Checkout returns HTTP 500"


def test_failed_suspicious_and_long_checks_are_marked() -> None:
    step: dict[str, Any] = {
        "tool_name": "logs__query_logs",
        "payload": {"message": "x" * 5000},
        "provenance": {"injection_detected": True},
    }
    long = _finding(step)
    assert (long.suspicious, long.failed, long.truncated) == (True, False, True)
    assert len(long.text) == 4000

    failed = _finding({"tool_name": "t", "is_error": True, "error_message": "Timed out"})
    assert (failed.failed, failed.text, failed.truncated) == (True, "Timed out", False)


def test_tool_results_are_laid_out_as_readable_text() -> None:
    result = {
        "count": 0,
        "found": False,
        "empty": [],
        "entries": [{"level": "ERROR", "stack": "line 1\nline 2"}, "plain"],
        "_provenance": {"untrusted": True},
    }
    assert _as_lines(result) == [
        "count: 0",
        "found: False",
        "entries:",
        "  -",
        "    level: ERROR",
        "    stack:",
        "      line 1",
        "      line 2",
        "  - plain",
    ]
