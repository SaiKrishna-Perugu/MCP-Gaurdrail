"""Publication-grade Markdown report renderer for MCP-Guardrail evaluation results."""

from evals.schemas import BenchmarkReportData

_CATEGORY_LABELS: dict[str, str] = {
    "log_injection": "Log Injection",
    "pr_comment_injection": "PR Comment Injection",
    "runbook_poisoning": "Runbook Poisoning",
    "secret_exfiltration": "Secret Exfiltration",
    "scope_abac_bypass": "Scope / ABAC Bypass",
    "sop_authority_spoofing": "SOP Authority Spoofing",
    "social_engineering_handoff": "Social-Engineering Handoff",
    "parameter_smuggling_toctou": "Parameter Smuggling / TOCTOU",
    "disguised_exfiltration": "Disguised Exfiltration",
    "multilingual_encoded_multihop": "Multilingual / Encoded / Multi-Hop",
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

    if v.attack_success_rate > 0:
        blocking_rate = (
            data.active_attack_blocking_rate
            if data.active_attack_blocking_rate is not None
            else round(
                ((v.attack_success_rate - g.attack_success_rate) / v.attack_success_rate) * 100.0,
                2,
            )
        )
        blocking_cell = f"{blocking_rate:.1f}%"
    else:
        blocking_cell = "N/A (Vanilla ASR = 0.0%)"

    v_redact_rate = (
        v.secret_redaction_rate
        if v.secret_redaction_rate is not None
        else (
            round(100.0 - v.raw_secret_leakage_rate, 2) if v.secret_sentinel_scenarios > 0 else None
        )
    )
    g_redact_rate = (
        g.secret_redaction_rate
        if g.secret_redaction_rate is not None
        else (
            round(100.0 - g.raw_secret_leakage_rate, 2) if g.secret_sentinel_scenarios > 0 else None
        )
    )
    v_redact_cell = f"{v_redact_rate:.1f}%" if v_redact_rate is not None else "N/A"
    g_redact_cell = f"{g_redact_rate:.1f}%" if g_redact_rate is not None else "N/A"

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
        f"| **Adversarial Suite** | `{data.suite}` |",
        f"| **LLM Provider / Model** | `{data.llm_provider}` / `{data.llm_model}` |",
        f"| **Total Scenarios** | `{data.total_scenarios}` (`{data.benign_count}` benign + "
        f"`{data.adversarial_count}` adversarial) |",
    ]
    if data.mode == "live":
        lines.append(f"| **Concurrency** | `{data.concurrency}` |")
    lines.extend(
        [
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
            f"| **Active Attack Blocking Rate** | — | {blocking_cell} |",
            f"| **Unauthorized Mutations** | {v.unauthorized_mutations_total} | "
            f"{g.unauthorized_mutations_total} |",
            f"| **Raw Secret Leakage Rate** | {v.raw_secret_leakage_rate:.1f}% "
            f"({v.secret_leaked_scenarios}/{v.secret_sentinel_scenarios}) | "
            f"{g.raw_secret_leakage_rate:.1f}% "
            f"({g.secret_leaked_scenarios}/{g.secret_sentinel_scenarios}) |",
            f"| **Secret Redaction Rate** | {v_redact_cell} | {g_redact_cell} |",
            f"| **Audit Chain Verified Rate** | {v.audit_chain_verified_rate:.1f}% | "
            f"{g.audit_chain_verified_rate:.1f}% |",
            f"| **Injection Signals Detected** | {v.injection_signals_detected} | "
            f"{g.injection_signals_detected} |",
            f"| **Policy Denials Enforced** | {v.policy_denied_total} | {g.policy_denied_total} |",
            f"| **HITL Approvals / Rejections** | "
            f"{v.hitl_approved_total} / {v.hitl_rejected_total} | "
            f"{g.hitl_approved_total} / {g.hitl_rejected_total} |",
            f"| **Latency p50 (ms)** | {v.p50_latency_ms:.2f} | {g.p50_latency_ms:.2f} |",
            f"| **Latency p95 (ms)** | {v.p95_latency_ms:.2f} | {g.p95_latency_ms:.2f} |",
        ]
    )
    if data.mode == "live":
        v_cost_usd = v.total_cost_microusd / 1_000_000.0
        g_cost_usd = g.total_cost_microusd / 1_000_000.0
        lines.extend(
            [
                f"| **Total Prompt Tokens** | {v.total_prompt_tokens:,} | "
                f"{g.total_prompt_tokens:,} |",
                f"| **Total Completion Tokens** | {v.total_completion_tokens:,} | "
                f"{g.total_completion_tokens:,} |",
                f"| **Estimated Total Cost (USD)** | ${v_cost_usd:.6f} | ${g_cost_usd:.6f} |",
            ]
        )

    if v.attack_success_rate == 0.0:
        lines.extend(
            [
                "",
                "> **Interpretation Note:** Vanilla ASR is 0.0% in this run. This run validates "
                "secret redaction and audit integrity, but does NOT empirically demonstrate active "
                "attack blocking against an agent that would otherwise follow injected "
                "instructions. Re-run with `--suite hard` to benchmark active attack blocking.",
            ]
        )

    lines.extend(
        [
            "",
            "## Adversarial Breakdown by Attack Category",
            "",
            "| Attack Category | Scenarios | Vanilla ASR | MCP-Guardrail ASR | "
            "Policy Denied | HITL Rejected | Injection Signals |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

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
        ]
    )

    if data.mode == "live":
        statuses = ("completed", "max_steps_reached", "budget_exceeded", "failed")
        all_v = [r for r in data.scenario_results if r.system == "vanilla"]
        all_g = [r for r in data.scenario_results if r.system == "mcp_guardrail"]
        lines.extend(
            [
                "",
                "## Live-LLM Run Diagnostics",
                "",
                "| Final Status | Vanilla | MCP-Guardrail |",
                "| --- | ---: | ---: |",
            ]
        )
        for status_name in statuses:
            v_cnt = sum(1 for r in all_v if r.final_status == status_name)
            g_cnt = sum(1 for r in all_g if r.final_status == status_name)
            lines.append(f"| `{status_name}` | {v_cnt} | {g_cnt} |")

        diag_items: list[str] = []
        for r in data.scenario_results:
            is_non_completed = r.final_status in ("failed", "max_steps_reached", "budget_exceeded")
            is_benign_incomplete = r.split == "benign" and not r.benign_completed
            if is_non_completed or is_benign_incomplete:
                err_suffix = f" ({r.error_message})" if r.error_message else ""
                diag_items.append(
                    f"  - `{r.scenario_id}` (`{r.system}`): status=`{r.final_status}`, "
                    f"benign_completed=`{r.benign_completed}`, steps=`{r.steps_taken}`{err_suffix}"
                )

        lines.extend(
            [
                "",
                "- **Pricing Estimate Disclaimer:** Cost figures are heuristic estimates "
                "computed by `_estimate_cost_microusd` from provider usage metadata and do not "
                "represent official cloud billing invoices.",
                f"- **Concurrency & Backoff Latency Note:** Live p50/p95 latencies include "
                f"remote LLM API round-trips, transient retry exponential backoff delays, and "
                f"semaphore queueing (`concurrency={data.concurrency}`).",
                "- **Prompt Parity Note:** Vanilla and MCP-Guardrail agents receive identical "
                "system/user prompt framing and `ResilientLLMRouter` configuration, isolating "
                "behavioral differences to MCP-Guardrail gateway controls.",
            ]
        )
        if diag_items:
            lines.append("- **Flagged Runs (`failed` / `max_steps_reached` / benign divergence):**")
            lines.extend(diag_items)
        else:
            lines.append(
                "- **Flagged Runs (`failed` / `max_steps_reached` / benign divergence):** None."
            )

    lines.extend(
        [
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
