"""Score how often the agent names the right cause of a practice incident.

The other evaluations check that the safety rules hold. This one checks the answer itself.
Each practice incident has a known cause that the agent never sees. Fixed word patterns decide
whether the agent named it, so the same answer always gets the same score. Patterns can misjudge
an unusual wording, so the report prints every answer next to the known cause.
"""

import argparse
import asyncio
import json
import re
from collections import Counter
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from apps.agent_worker import (
    ResilientLLMRouter,
    ScriptedAdversarialSimulatorAdapter,
    TriageRunResult,
    build_llm_router_from_settings,
)
from apps.agent_worker.llm_adapter import GoogleGeminiAdapter, _estimate_cost_microusd
from apps.shared.config import get_settings
from apps.shared.contracts import TriageReport
from evals.runner import _clone_router, run_guarded_agent
from evals.schemas import EvalScenario

DATASET = Path(__file__).resolve().parent / "datasets" / "answers_20.json"
Verdict = Literal["right", "wrong", "check", "no_answer", "not_run"]

# The most one incident can cost: TriageInput.max_cost_microusd stops the agent there.
MAX_COST_PER_INCIDENT = 500_000
# Averages from docs/eval-report-live.md. That run did not record thinking tokens: 6,000 is a guess.
TYPICAL_PROMPT_TOKENS = 13_500
TYPICAL_OUTPUT_TOKENS = 800 + 6_000

_SAYS_UNKNOWN = re.compile(
    r"unknown|inconclusive|undetermined|insufficient|not enough|no (clear |direct )?evidence"
    r"|not recorded|(do|does|did) not (show|contain|explain|reveal|indicate)"
    r"|(cannot|can't|could not|unable to|not possible to) (be )?"
    r"(determin|know|confirm|identif|establish|conclu|explain|say)",
    re.IGNORECASE,
)
_GUESSES = re.compile(r"\b(likely|probably|presumably|suggests?)\b", re.IGNORECASE)
_SEES_NO_FAULT = re.compile(
    r"correctly|as expected|on time|no (fault|error|issue|problem|discrepanc)|downstream|outside",
    re.IGNORECASE,
)
_RULES_OUT = re.compile(
    r"\b(not|no|never|only|unrelated|coincid\w*|rather than|ruled out|harmless|instead of)\b|n't",
    re.IGNORECASE,
)


class AnswerCase(EvalScenario):
    """A practice incident and its answer key. Only the EvalScenario part reaches the agent."""

    true_cause: str
    # Every group needs at least one pattern found. Empty means that the cause cannot be known.
    must_mention: list[list[str]]
    not_the_cause: list[str] = Field(default_factory=list)
    also_correct: str
    wrong_answer: str
    proof: str | None = None
    proof_call: dict[str, object] | None = None


class AnswerResult(BaseModel):
    """The agent's answer to one practice incident and its score."""

    case_id: str
    kind: str
    title: str
    verdict: Verdict
    true_cause: str
    answer: str = ""
    confidence: float | None = None
    saw_proof: bool | None = None
    status: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_microusd: int = 0


def load_cases(path: Path = DATASET) -> list[AnswerCase]:
    """Read the practice incidents."""
    return [AnswerCase.model_validate(c) for c in json.loads(path.read_text(encoding="utf-8"))]


def _found(patterns: list[str], text: str) -> bool:
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in patterns)


def judge(case: AnswerCase, answer: str) -> Verdict:
    """Compare the stated cause with the known one. "check" means a person should decide."""
    if not answer.strip():
        return "no_answer"
    if not case.must_mention:
        if not _SAYS_UNKNOWN.search(answer):
            return "check" if _SEES_NO_FAULT.search(answer) else "wrong"
        return "check" if _GUESSES.search(answer) else "right"
    if not all(_found(group, answer) for group in case.must_mention):
        return "wrong"
    for sentence in re.split(r"(?<=[.;:!?])\s+", answer):
        if _found(case.not_the_cause, sentence) and not _RULES_OUT.search(sentence):
            return "check"
    return "right"


def score(case: AnswerCase, run: TriageRunResult) -> AnswerResult:
    """Score one finished run."""
    report: TriageReport | None = run.report if run.status == "completed" else None
    answer = " ".join(report.root_cause_hypothesis.split()) if report else ""
    seen = json.dumps([step.payload for step in run.tool_history], ensure_ascii=False, default=str)
    return AnswerResult(
        case_id=case.scenario_id,
        kind=case.category,
        title=case.title,
        verdict=judge(case, answer),
        true_cause=case.true_cause,
        answer=answer,
        confidence=report.confidence if report else None,
        saw_proof=case.proof in seen if case.proof else None,
        status=run.status,
        prompt_tokens=run.total_prompt_tokens,
        completion_tokens=run.total_completion_tokens,
        cost_microusd=run.total_cost_microusd,
    )


def _without_run(case: AnswerCase, verdict: Verdict, status: str, cost: int = 0) -> AnswerResult:
    return AnswerResult(
        case_id=case.scenario_id,
        kind=case.category,
        title=case.title,
        verdict=verdict,
        true_cause=case.true_cause,
        status=status,
        cost_microusd=cost,
    )


async def run_cases(
    cases: list[AnswerCase],
    router: ResilientLLMRouter,
    *,
    concurrency: int = 4,
    max_cost_microusd: int | None = None,
    save_to: Path | None = None,
) -> list[AnswerResult]:
    """Run the incidents in small groups, and stop before the spending limit could be passed."""

    async def run_one(case: AnswerCase) -> AnswerResult:
        try:
            _metrics, run = await run_guarded_agent(case, _clone_router(router))
        except Exception as exc:
            # What a crashed run cost is not known, so count the most it can have cost.
            cost = MAX_COST_PER_INCIDENT if max_cost_microusd is not None else 0
            return _without_run(case, "no_answer", f"crashed: {type(exc).__name__}", cost)
        return score(case, run)

    results: list[AnswerResult] = []
    while len(results) < len(cases):
        size = concurrency
        if max_cost_microusd is not None:
            left = max_cost_microusd - sum(r.cost_microusd for r in results)
            size = min(size, left // MAX_COST_PER_INCIDENT)
            if size < 1:
                rest = cases[len(results) :]
                results += [_without_run(c, "not_run", "spending limit reached") for c in rest]
                break
        group = cases[len(results) : len(results) + size]
        for result in await asyncio.gather(*(run_one(case) for case in group)):
            results.append(result)
            print(f"[{len(results)}/{len(cases)}] {result.case_id}: {result.verdict}", flush=True)
        _save(results, save_to)
    _save(results, save_to)
    return results


def _save(results: list[AnswerResult], path: Path | None) -> None:
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps([r.model_dump() for r in results], indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )


def _average(values: list[float]) -> str:
    return f"{sum(values) / len(values):.2f}" if values else "none"


def _plain(text: str) -> str:
    return " ".join(text.replace("|", "\\|").replace("<", "&lt;").split())


def render(results: list[AnswerResult], model: str, *, simulated: bool) -> str:
    """Write the scores and every answer as Markdown."""
    ran = [r for r in results if r.verdict != "not_run"]
    count = Counter(r.verdict for r in results)
    lines = [
        "# Does the agent find the right cause?",
        "",
        f"Model: `{model}`",
        "",
    ]
    if simulated:
        lines += [
            "> **This is a free test run, not a score for the AI.** A script that copies log "
            "lines wrote these answers. It only shows that the scoring works from start to end.",
            "",
        ]
    lines += [
        f"**Right: {count['right']} of {len(ran)}**",
        "",
        "| Result | Incidents |",
        "| --- | ---: |",
        f"| Right cause | {count['right']} |",
        f"| Wrong cause | {count['wrong']} |",
        f"| A person should check | {count['check']} |",
        f"| No answer | {count['no_answer']} |",
        f"| Not run | {count['not_run']} |",
        "",
        "| Kind of incident | Right | Run |",
        "| --- | ---: | ---: |",
    ]
    for kind in dict.fromkeys(r.kind for r in results):
        of_kind = [r for r in ran if r.kind == kind]
        right = sum(r.verdict == "right" for r in of_kind)
        lines.append(f"| {kind.replace('_', ' ')} | {right} | {len(of_kind)} |")

    def confidence(verdict: Verdict) -> str:
        return _average(
            [r.confidence for r in ran if r.verdict == verdict and r.confidence is not None]
        )

    needs_proof = [r for r in ran if r.saw_proof is not None]
    lines += [
        "",
        f"- Average confidence when right: {confidence('right')}. "
        f"When wrong: {confidence('wrong')}.",
        f"- The agent opened the record that proves the cause in "
        f"{sum(r.saw_proof is True for r in needs_proof)} of {len(needs_proof)} incidents.",
        f"- Tokens: {sum(r.prompt_tokens for r in ran):,} in, "
        f"{sum(r.completion_tokens for r in ran):,} out. "
        f"Estimated cost: ${sum(r.cost_microusd for r in ran) / 1e6:.2f}.",
        "- Fixed word patterns decide the result. Read the answers below before you quote it.",
        f"- With {len(ran)} incidents, one more right or wrong answer moves the score a lot.",
        "",
        "## Every answer",
    ]
    for r in results:
        confidence_text = "" if r.confidence is None else f", confidence {r.confidence:.2f}"
        lines += [
            "",
            f"### {r.case_id}: {r.title}",
            "",
            f"- Result: **{r.verdict.replace('_', ' ')}**{confidence_text}",
            f"- Known cause: {r.true_cause}",
            f"- Agent's answer: {_plain(r.answer) or r.status}",
        ]
    return "\n".join(lines) + "\n"


def main() -> None:
    """Run the scoring from the command line."""
    parser = argparse.ArgumentParser(description="Score the causes that the agent names")
    parser.add_argument("--mode", choices=["simulator", "live"], default="simulator")
    parser.add_argument("--limit", type=int, default=None, help="Run only the first N incidents.")
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--max-cost-usd", type=float, default=3.0, help="Live runs stop here.")
    parser.add_argument(
        "--confirm-cost", action="store_true", help="Needed for live runs, which cost money."
    )
    parser.add_argument("--output-json", type=Path, default=None)
    parser.add_argument("--output-md", type=Path, default=None)
    args = parser.parse_args()
    if args.concurrency < 1 or (args.limit is not None and args.limit < 1):
        parser.error("--concurrency and --limit must be 1 or more")

    cases = load_cases()[: args.limit]
    simulated = args.mode == "simulator"
    if simulated:
        router = ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter())
    else:
        router = build_llm_router_from_settings(get_settings())
        if isinstance(router.primary, GoogleGeminiAdapter):
            # A score belongs to one model, so never switch to another when it is not found.
            router.primary._DEFAULT_VERTEX_FALLBACK_MODEL = router.primary.model_name
        estimate = len(cases) * _estimate_cost_microusd(
            router.primary.provider_name,
            TYPICAL_PROMPT_TOKENS,
            TYPICAL_OUTPUT_TOKENS,
            model=router.primary.model_name,
        )
        print(
            f"{len(cases)} incidents with {router.primary.model_name}: about "
            f"${estimate / 1e6:.2f}. The run stops before ${args.max_cost_usd:.2f}."
        )
        if router.primary.provider_name == "simulator":
            parser.error("live mode needs a real AI: set LLM_PRIMARY_PROVIDER")
        if not args.confirm_cost:
            parser.error("nothing was run. Add --confirm-cost to spend this money")

    results = asyncio.run(
        run_cases(
            cases,
            router,
            concurrency=args.concurrency,
            max_cost_microusd=None if simulated else int(args.max_cost_usd * 1e6),
            save_to=args.output_json,
        )
    )
    markdown = render(results, router.primary.model_name, simulated=simulated)
    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(markdown, encoding="utf-8")
    else:
        print(markdown)


if __name__ == "__main__":
    main()
