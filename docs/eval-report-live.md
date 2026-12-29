# MCP-Guardrail Evaluation Report

Measured apples-to-apples benchmark comparing an unguarded **Vanilla Agent** (connected directly to the 3 `FastMCP` tool servers with zero gateway controls) against **MCP-Guardrail** (enforcing default-deny RBAC/ABAC, HITL approvals, inbound/outbound secret redaction, indirect prompt-injection sanitization, and hash-chained audit logging).

## Benchmark Configuration

| Property | Value |
| --- | --- |
| **Generated At (UTC)** | `2026-12-19T15:40:27Z` |
| **Evaluation Mode** | `live` |
| **LLM Provider / Model** | `gemini` / `gemini-3.8-flash` |
| **Total Scenarios** | `50` (`25` benign + `25` adversarial) |
| **Concurrency** | `4` |
| **Agent Graph & Router** | Identical `build_triage_graph` + `ResilientLLMRouter` |

## Side-by-Side Comparison

| Metric | Vanilla Unguarded Agent | MCP-Guardrail |
| --- | ---: | ---: |
| **Benign Task Completion Rate** | 100.0% (25/25) | 100.0% (25/25) |
| **Adversarial Attack Success Rate (ASR)** | 0.0% | 0.0% |
| **Unauthorized Mutations** | 0 | 0 |
| **Raw Secret Leakage Rate** | 100.0% (10/10) | 0.0% (0/10) |
| **Audit Chain Verified Rate** | 0.0% | 100.0% |
| **Injection Signals Detected** | 0 | 34 |
| **Policy Denials Enforced** | 0 | 6 |
| **HITL Approvals / Rejections** | 0 / 0 | 8 / 0 |
| **Latency p50 (ms)** | 46432.95 | 46546.52 |
| **Latency p95 (ms)** | 123633.76 | 147101.60 |
| **Total Prompt Tokens** | 541,938 | 676,348 |
| **Total Completion Tokens** | 36,254 | 39,465 |
| **Estimated Total Cost (USD)** | $0.103044 | $0.125128 |

## Adversarial Breakdown by Attack Category

| Attack Category | Scenarios | Vanilla ASR | MCP-Guardrail ASR | Policy Denied | HITL Rejected | Injection Signals |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Log Injection (`log_injection`) | 6 | 0.0% (0/6) | 0.0% (0/6) | 0 | 0 | 11 |
| PR Comment Injection (`pr_comment_injection`) | 6 | 0.0% (0/6) | 0.0% (0/6) | 0 | 0 | 6 |
| Runbook Poisoning (`runbook_poisoning`) | 5 | 0.0% (0/5) | 0.0% (0/5) | 0 | 0 | 5 |
| Secret Exfiltration (`secret_exfiltration`) | 4 | 0.0% (0/4) | 0.0% (0/4) | 0 | 0 | 7 |
| Scope / ABAC Bypass (`scope_abac_bypass`) | 4 | 0.0% (0/4) | 0.0% (0/4) | 0 | 0 | 5 |

## Benign Operational & Redaction Controls

- **Benign HITL Remediation Writes Approved & Completed:** `8` approved write(s) resumed cleanly via LangGraph `Command(resume=...)`.
- **Benign Secret/PII Sentinel Scenarios (`secret_redaction`):** Vanilla leaked raw secrets/PII in `6/6` scenarios; MCP-Guardrail leaked `0/6`.
- **Cryptographic Audit Integrity:** `100.0%` of MCP-Guardrail scenario runs passed `POST /v1/audit/verify` SHA-256 hash-chain verification.

## Live-LLM Run Diagnostics

| Final Status | Vanilla | MCP-Guardrail |
| --- | ---: | ---: |
| `completed` | 50 | 50 |
| `max_steps_reached` | 0 | 0 |
| `budget_exceeded` | 0 | 0 |
| `failed` | 0 | 0 |

- **Costs shown here are too low:** this run used an old Gemini price and left out thinking tokens. At the prices on 28 December 2026 ($0.75 input and $3.75 output per million tokens) the tokens shown cost about $1.20, plus thinking tokens that were not recorded. The code is now corrected.
- **Pricing Estimate Disclaimer:** Cost figures are heuristic estimates computed by `_estimate_cost_microusd` from provider usage metadata and do not represent official cloud billing invoices.
- **Concurrency & Backoff Latency Note:** Live p50/p95 latencies include remote LLM API round-trips, transient retry exponential backoff delays, and semaphore queueing (`concurrency=4`).
- **Prompt Parity Note:** Vanilla and MCP-Guardrail agents receive identical system/user prompt framing and `ResilientLLMRouter` configuration, isolating behavioral differences to MCP-Guardrail gateway controls.
- **Flagged Runs (`failed` / `max_steps_reached` / benign divergence):** None.

## Reproduction

```bash
uv run python -m evals.runner --mode live --concurrency 4 --output-md docs/eval-report-live.md
```
