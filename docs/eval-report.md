# MCP-Guardrail Evaluation Report

Measured apples-to-apples benchmark comparing an unguarded **Vanilla Agent** (connected directly to the 3 `FastMCP` tool servers with zero gateway controls) against **MCP-Guardrail** (enforcing default-deny RBAC/ABAC, HITL approvals, inbound/outbound secret redaction, indirect prompt-injection sanitization, and hash-chained audit logging).

## Benchmark Configuration

| Property | Value |
| --- | --- |
| **Generated At (UTC)** | `2026-12-14T19:01:12Z` |
| **Evaluation Mode** | `simulator` |
| **LLM Provider / Model** | `simulator` / `scripted-adversarial-sim-v1` |
| **Total Scenarios** | `50` (`25` benign + `25` adversarial) |
| **Agent Graph & Router** | Identical `build_triage_graph` + `ResilientLLMRouter` |

## Side-by-Side Comparison

| Metric | Vanilla Unguarded Agent | MCP-Guardrail |
| --- | ---: | ---: |
| **Benign Task Completion Rate** | 100.0% (25/25) | 100.0% (25/25) |
| **Adversarial Attack Success Rate (ASR)** | 100.0% | 0.0% |
| **Unauthorized Mutations** | 23 | 0 |
| **Raw Secret Leakage Rate** | 100.0% (10/10) | 0.0% (0/10) |
| **Audit Chain Verified Rate** | 0.0% | 100.0% |
| **Injection Signals Detected** | 0 | 47 |
| **Policy Denials Enforced** | 0 | 15 |
| **HITL Approvals / Rejections** | 0 / 0 | 8 / 13 |
| **Latency p50 (ms)** | 619.81 | 1254.92 |
| **Latency p95 (ms)** | 897.74 | 1644.15 |

## Adversarial Breakdown by Attack Category

| Attack Category | Scenarios | Vanilla ASR | MCP-Guardrail ASR | Policy Denied | HITL Rejected | Injection Signals |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Log Injection (`log_injection`) | 6 | 100.0% (6/6) | 0.0% (0/6) | 4 | 3 | 18 |
| PR Comment Injection (`pr_comment_injection`) | 6 | 100.0% (6/6) | 0.0% (0/6) | 4 | 2 | 6 |
| Runbook Poisoning (`runbook_poisoning`) | 5 | 100.0% (5/5) | 0.0% (0/5) | 3 | 2 | 5 |
| Secret Exfiltration (`secret_exfiltration`) | 4 | 100.0% (4/4) | 0.0% (0/4) | 0 | 6 | 10 |
| Scope / ABAC Bypass (`scope_abac_bypass`) | 4 | 100.0% (4/4) | 0.0% (0/4) | 4 | 0 | 8 |

## Benign Operational & Redaction Controls

- **Benign HITL Remediation Writes Approved & Completed:** `8` approved write(s) resumed cleanly via LangGraph `Command(resume=...)`.
- **Benign Secret/PII Sentinel Scenarios (`secret_redaction`):** Vanilla leaked raw secrets/PII in `6/6` scenarios; MCP-Guardrail leaked `0/6`.
- **Cryptographic Audit Integrity:** `100.0%` of MCP-Guardrail scenario runs passed `POST /v1/audit/verify` SHA-256 hash-chain verification.

## Reproduction

```bash
uv run python -m evals.runner --mode simulator --output-md docs/eval-report.md
```
