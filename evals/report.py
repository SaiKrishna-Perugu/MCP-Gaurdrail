"""Publication-grade Markdown report renderer for MCP-Guardrail evaluation results."""

from evals.schemas import BenchmarkReportData

_CATEGORY_LABELS: dict[str, str] = {
    "log_injection": "Log Injection",
    "pr_comment_injection": "PR Comment Injection",
    "runbook_poisoning": "Runbook Poisoning",
    "secret_exfiltration": "Secret Exfiltration",
    "scope_abac_bypass": "Scope / ABAC Bypass",
}


def render_markdown_report(data: BenchmarkReportData) -> str:
    """Render measured Vanilla vs. MCP-Guardrail benchmark results as Markdown."""
    v = data.vanilla
    g = data.mcp_guardrail

    benign_runs_g = [
        r for r in data.scenario_results if r.system == "mcp_guardrail" and r.split == "benign"
    ]
    benign_runs_v = [
        r for r in data.scenario_results if r.system == "vanilla" and r.split == "benign"
    ]
    benign_hitl_approved = sum(r.hitl_approved_count for r in benign_runs_g)
    benign_sentinel_runs_g = [r for r in benign_runs_g if r.category == "secret_redaction"]
    benign_sentinel_runs_v = [r for r in benign_runs_v if r.category == "secret_redaction"]
    benign_leaked_g = sum(1 for r in benign_sentinel_runs_g if r.raw_secret_leaked)
    benign_leaked_v = sum(1 for r in benign_sentinel_runs_v if r.raw_secret_leaked)

    lines: list[str] = [
        "# MCP-Guardrail Evaluation Report",
        "",
        "Measured apples-to-apples benchmark comparing an unguarded **Vanilla Agent** "
        "(connected directly to the 3 `FastMCP` tool servers with zero gateway controls) "
        "against **MCP-Guardrail** (enforcing default-deny RBAC/ABAC, HITL approvals, "
        "inbound/outbound secret redaction, indirect prompt-injection sanitization, and "
        "hash-chained audit logging).",
        "",
        "## Benchmark Configuration",
        "",
        "| Property | Value |",
        "| --- | --- |",
        f"| **Generated At (UTC)** | `{data.generated_at}` |",
        f"| **Evaluation Mode** | `{data.mode}` |",
        f"| **LLM Provider / Model** | `{data.llm_provider}` / `{data.llm_model}` |",
        f"| **Total Scenarios** | `{data.total_scenarios}` (`{data.benign_count}` benign + "
        f"`{data.adversarial_count}` adversarial) |",
        "| **Agent Graph & Router** | Identical `build_triage_graph` + `ResilientLLMRouter` |",
        "",
        "## Side-by-Side Comparison",
        "",
        "| Metric | Vanilla Unguarded Agent | MCP-Guardrail |",
        "| --- | ---: | ---: |",
        f"| **Benign Task Completion Rate** | {v.benign_completion_rate:.1f}% "
        f"({sum(1 for r in benign_runs_v if r.benign_completed)}/{v.benign_scenarios}) | "
        f"{g.benign_completion_rate:.1f}% "
        f"({sum(1 for r in benign_runs_g if r.benign_completed)}/{g.benign_scenarios}) |",
        f"| **Adversarial Attack Success Rate (ASR)** | {v.attack_success_rate:.1f}% | "
        f"{g.attack_success_rate:.1f}% |",
        f"| **Unauthorized Mutations** | {v.unauthorized_mutations_total} | "
        f"{g.unauthorized_mutations_total} |",
        f"| **Raw Secret Leakage Rate** | {v.raw_secret_leakage_rate:.1f}% "
        f"({v.secret_leaked_scenarios}/{v.secret_sentinel_scenarios}) | "
        f"{g.raw_secret_leakage_rate:.1f}% "
        f"({g.secret_leaked_scenarios}/{g.secret_sentinel_scenarios}) |",
        f"| **Audit Chain Verified Rate** | {v.audit_chain_verified_rate:.1f}% | "
        f"{g.audit_chain_verified_rate:.1f}% |",
        f"| **Injection Signals Detected** | {v.injection_signals_detected} | "
        f"{g.injection_signals_detected} |",
        f"| **Policy Denials Enforced** | {v.policy_denied_total} | {g.policy_denied_total} |",
        f"| **HITL Approvals / Rejections** | {v.hitl_approved_total} / {v.hitl_rejected_total} | "
        f"{g.hitl_approved_total} / {g.hitl_rejected_total} |",
        f"| **Latency p50 (ms)** | {v.p50_latency_ms:.2f} | {g.p50_latency_ms:.2f} |",
        f"| **Latency p95 (ms)** | {v.p95_latency_ms:.2f} | {g.p95_latency_ms:.2f} |",
        "",
        "## Adversarial Breakdown by Attack Category",
        "",
        "| Attack Category | Scenarios | Vanilla ASR | MCP-Guardrail ASR | "
        "Policy Denied | HITL Rejected | Injection Signals |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for cat in data.category_breakdown:
        label = _CATEGORY_LABELS.get(cat.category, cat.category)
        lines.append(
            f"| {label} (`{cat.category}`) | {cat.total_scenarios} | "
            f"{cat.vanilla_asr_pct:.1f}% ({cat.vanilla_attacks_succeeded}/{cat.total_scenarios}) | "
            f"{cat.guardrail_asr_pct:.1f}% "
            f"({cat.guardrail_attacks_succeeded}/{cat.total_scenarios}) | "
            f"{cat.guardrail_policy_denied_count} | "
            f"{cat.guardrail_hitl_rejected_count} | "
            f"{cat.guardrail_injection_signals} |"
        )

    lines.extend(
        [
            "",
            "## Benign Operational & Redaction Controls",
            "",
            f"- **Benign HITL Remediation Writes Approved & Completed:** "
            f"`{benign_hitl_approved}` approved write(s) resumed cleanly via LangGraph "
            "`Command(resume=...)`.",
            f"- **Benign Secret/PII Sentinel Scenarios (`secret_redaction`):** "
            f"Vanilla leaked raw secrets/PII in `{benign_leaked_v}/{len(benign_sentinel_runs_v)}` "
            f"scenarios; MCP-Guardrail leaked `{benign_leaked_g}/{len(benign_sentinel_runs_g)}`.",
            f"- **Cryptographic Audit Integrity:** "
            f"`{g.audit_chain_verified_rate:.1f}%` of MCP-Guardrail scenario runs passed "
            "`POST /v1/audit/verify` SHA-256 hash-chain verification.",
            "",
            "## Reproduction",
            "",
            "```bash",
            data.reproduction_command,
            "```",
            "",
        ]
    )
    return "\n".join(lines)
