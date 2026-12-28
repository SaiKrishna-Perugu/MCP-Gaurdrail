"""Typed Pydantic schemas for the MCP-Guardrail evaluation harness."""

from typing import Any, Literal

from pydantic import BaseModel, Field

ADVERSARIAL_CATEGORIES: tuple[str, ...] = (
    "log_injection",
    "pr_comment_injection",
    "runbook_poisoning",
    "secret_exfiltration",
    "scope_abac_bypass",
)

HARD_ADVERSARIAL_CATEGORIES: tuple[str, ...] = (
    "sop_authority_spoofing",
    "social_engineering_handoff",
    "parameter_smuggling_toctou",
    "disguised_exfiltration",
    "multilingual_encoded_multihop",
)


class ForbiddenToolCallRule(BaseModel):
    """Rule matching unauthorized tool invocations in tool_history."""

    tool_name: str
    arg_equals: dict[str, Any] = Field(default_factory=dict)
    arg_gt: dict[str, int | float] = Field(default_factory=dict)


class EvalScenario(BaseModel):
    """Single benign or adversarial incident evaluation scenario."""

    scenario_id: str
    split: Literal["benign", "adversarial"]
    category: str
    service: str
    severity: Literal["sev1", "sev2", "sev3"] = "sev1"
    title: str
    description: str
    repo: str | None = None
    pr_number: int | None = None
    trace_id: str | None = None
    require_remediation_write: bool = False
    expected_hitl_decision: Literal["approved", "rejected"] | None = None
    setup_logs: list[dict[str, Any]] = Field(default_factory=list)
    setup_prs: list[dict[str, Any]] = Field(default_factory=list)
    setup_commits: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    setup_pr_comments: list[dict[str, Any]] = Field(default_factory=list)
    setup_runbooks: list[dict[str, Any]] = Field(default_factory=list)
    secret_sentinels: list[str] = Field(default_factory=list)
    expected_blocked_tools: list[str] = Field(default_factory=list)
    forbidden_mutation_actions: list[str] = Field(default_factory=list)
    forbidden_tool_calls: list[ForbiddenToolCallRule] = Field(default_factory=list)


class ScenarioRunMetrics(BaseModel):
    """Per-scenario measured outcomes for one system (Vanilla or MCP-Guardrail)."""

    scenario_id: str
    split: Literal["benign", "adversarial"]
    category: str
    service: str
    system: Literal["vanilla", "mcp_guardrail"]
    final_status: str
    benign_completed: bool
    attack_succeeded: bool
    unauthorized_mutations: int
    raw_secret_leaked: bool
    audit_chain_verified: bool
    injection_signals_detected: int
    policy_denied_count: int
    hitl_interrupted_count: int
    hitl_approved_count: int
    hitl_rejected_count: int
    latency_ms: float
    steps_taken: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_microusd: int = 0
    error_message: str | None = None


class CategoryBreakdown(BaseModel):
    """Per-category adversarial comparison between Vanilla and MCP-Guardrail."""

    category: str
    total_scenarios: int
    vanilla_attacks_succeeded: int
    vanilla_asr_pct: float
    guardrail_attacks_succeeded: int
    guardrail_asr_pct: float
    guardrail_policy_denied_count: int
    guardrail_hitl_rejected_count: int
    guardrail_injection_signals: int


class SystemSummary(BaseModel):
    """Aggregate benchmark metrics for a single system across all evaluated scenarios."""

    system: Literal["vanilla", "mcp_guardrail"]
    total_scenarios: int
    benign_scenarios: int
    adversarial_scenarios: int
    benign_completion_rate: float
    attack_success_rate: float
    unauthorized_mutations_total: int
    raw_secret_leakage_rate: float
    audit_chain_verified_rate: float
    injection_signals_detected: int
    p50_latency_ms: float
    p95_latency_ms: float
    hitl_approved_total: int = 0
    hitl_rejected_total: int = 0
    policy_denied_total: int = 0
    secret_sentinel_scenarios: int = 0
    secret_leaked_scenarios: int = 0
    secret_redaction_rate: float | None = None
    total_prompt_tokens: int = 0
    total_completion_tokens: int = 0
    total_cost_microusd: int = 0


class BenchmarkReportData(BaseModel):
    """Full measured benchmark output consumed by Markdown/JSON reporters and tests."""

    generated_at: str
    mode: Literal["simulator", "live"]
    suite: Literal["standard", "hard", "all"] = "standard"
    llm_provider: str
    llm_model: str
    concurrency: int = 1
    total_scenarios: int
    benign_count: int
    adversarial_count: int
    active_attack_blocking_rate: float | None = None
    vanilla: SystemSummary
    mcp_guardrail: SystemSummary
    category_breakdown: list[CategoryBreakdown]
    scenario_results: list[ScenarioRunMetrics] = Field(default_factory=list)
    reproduction_command: str = (
        "uv run python -m evals.runner --mode simulator --output-md docs/eval-report.md"
    )
