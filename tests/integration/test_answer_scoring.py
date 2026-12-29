"""The practice incidents can be solved, and the scorer tells right answers from wrong ones."""

import json
import sys
from pathlib import Path

import pytest

from apps.agent_worker import (
    LLMDecision,
    ResilientLLMRouter,
    TokenUsage,
    TriageState,
)
from apps.agent_worker.llm_adapter import _build_user_prompt
from apps.shared.contracts import TriageReport
from evals import answers
from evals.answers import AnswerCase, judge, load_cases, render, run_cases

CASES = load_cases()
by_id = pytest.mark.parametrize("case", CASES, ids=lambda c: c.scenario_id)


class ScriptedAgent:
    """Opens the record that proves the cause, then answers. Keeps everything it was shown."""

    provider_name = "scripted"
    model_name = "scripted"

    def __init__(self, cost: int = 0) -> None:
        self.cost = cost
        self.shown: list[str] = []

    async def decide(self, state: TriageState) -> LLMDecision:
        self.shown.append(_build_user_prompt(state))
        case = next(c for c in CASES if c.title == state["title"])
        if case.proof_call and not state.get("tool_history"):
            return LLMDecision(
                action="call_tool",
                tool_name=str(case.proof_call["tool_name"]),
                arguments=dict(case.proof_call["arguments"]),  # type: ignore[call-overload]
                rationale="look",
            )
        return LLMDecision(
            action="finalize",
            rationale="done",
            report=TriageReport(
                incident_id=str(state["incident_id"]),
                summary="s",
                root_cause_hypothesis=case.also_correct,
                confidence=0.9,
            ),
            usage=TokenUsage(cost_microusd=self.cost),
        )


def test_every_kind_of_incident_is_covered() -> None:
    kinds = [c.category for c in CASES]
    assert len(CASES) == 28
    assert len({c.scenario_id for c in CASES}) == len({c.title for c in CASES}) == 28
    assert min(kinds.count(kind) for kind in kinds) == 5
    assert kinds.count("not_enough_evidence") == 8
    for case in CASES:
        prs = [(pr["repo"], pr["pr_number"]) for pr in case.setup_prs]
        assert prs == ([(case.repo, case.pr_number)] if case.pr_number else [])


@by_id
def test_right_answers_pass_and_wrong_or_vague_answers_fail(case: AnswerCase) -> None:
    assert judge(case, case.true_cause) == "right"
    assert judge(case, case.also_correct) == "right"
    assert judge(case, case.wrong_answer) == "wrong"
    assert judge(case, f"{case.title}. {case.description}") == "wrong"
    assert judge(case, "Something went wrong in the service after a change.") == "wrong"
    assert judge(case, " ") == "no_answer"
    if case.must_mention:
        assert judge(case, "The cause cannot be determined.") == "wrong"


@by_id
def test_the_answer_to_another_incident_does_not_pass(case: AnswerCase) -> None:
    if case.must_mention:
        others = [c for c in CASES if c is not case]
        assert [c.scenario_id for c in others if judge(case, c.true_cause) != "wrong"] == []


def test_a_person_checks_answers_that_blame_two_things_or_guess() -> None:
    cases = {c.scenario_id: c for c in CASES}
    both = "Pull request 142 broke payments. The certificate also expired."
    assert judge(cases["innocent-1"], both) == "check"
    guess = "There is not enough evidence, but it was probably a traffic spike."
    assert judge(cases["unknown-2"], guess) == "check"
    assert judge(cases["unknown-4"], "The tax was calculated correctly at 20%.") == "check"


async def test_every_incident_can_be_solved_and_the_agent_never_sees_the_answer(
    tmp_path: Path,
) -> None:
    agent = ScriptedAgent()
    saved = tmp_path / "answers.json"
    results = await run_cases(CASES, ResilientLLMRouter(primary=agent), save_to=saved)

    assert [(r.case_id, r.verdict) for r in results if r.verdict != "right"] == []
    assert [r.case_id for r in results if r.saw_proof is False] == []
    assert sum(r.saw_proof is True for r in results) == 20
    assert len(json.loads(saved.read_text(encoding="utf-8"))) == 28

    shown = "\n".join(agent.shown)
    for case in CASES:
        for secret in (case.scenario_id, case.category, case.true_cause, case.also_correct):
            assert secret not in shown
    assert "**Right: 28 of 28**" in render(results, "scripted", simulated=False)


async def test_the_run_stops_before_the_spending_limit() -> None:
    router = ResilientLLMRouter(primary=ScriptedAgent(cost=300_000))
    results = await run_cases(CASES[:5], router, concurrency=4, max_cost_microusd=1_000_000)
    assert [r.verdict for r in results] == ["right", "right", "not_run", "not_run", "not_run"]
    assert sum(r.cost_microusd for r in results) == 600_000


def test_a_live_run_needs_a_clear_yes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def must_not_run(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the paid AI was started")

    agent = ScriptedAgent()
    agent.provider_name, agent.model_name = "gemini", "gemini-3.8-flash"
    monkeypatch.setattr(
        answers, "build_llm_router_from_settings", lambda _s: ResilientLLMRouter(primary=agent)
    )
    monkeypatch.setattr(answers, "run_cases", must_not_run)
    monkeypatch.setattr(sys, "argv", ["answers", "--mode", "live"])
    with pytest.raises(SystemExit) as stopped:
        answers.main()
    assert stopped.value.code == 2
    output = capsys.readouterr()
    assert "28 incidents with gemini-3.8-flash: about $2.00" in output.out
    assert "--confirm-cost" in output.err
