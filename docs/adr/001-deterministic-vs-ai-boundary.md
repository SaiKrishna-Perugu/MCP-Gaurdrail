# ADR 001: Strict Separation of Deterministic Guardrails vs. Probabilistic AI Reasoning

- **Status:** Accepted
- **Date:** 2026-12-14
- **Owners:** Platform Security & Agent Infrastructure

## Context

Autonomous incident-triage agents inspect untrusted observability logs, pull request diffs, PR comments, and runbook text, and propose repository actions such as posting comments, opening issues, or merging hotfix PRs. Relying on system prompts, model-level refusal training, or LLM self-policing ("LLM-as-a-judge") to enforce authorization or block prompt injections fails under adversarial indirect prompt injection: once untrusted text enters the model context window, the probabilistic reasoning loop cannot reliably separate data from instructions.

`mcp-guardrail` therefore requires an architectural boundary that guarantees safety properties even under complete compromise or adversarial steering of the agent's reasoning loop.

## Decision

We enforce a **hard architectural separation** between two planes:

1. **Probabilistic Reasoning Plane (`apps/agent_worker/`) — Untrusted Client:**
   - Implemented via LangGraph (`build_triage_graph` in `apps/agent_worker/graph.py`) and `ResilientLLMRouter` (`apps/agent_worker/llm_adapter.py`) with `TriageAgentWorker` (`apps/agent_worker/worker.py`).
   - Runs on an isolated `north_net` network with **no** database credentials, **no** south-network MCP server URLs, and **no** south service tokens.
   - Communicates exclusively with `gateway:8000/mcp` using a scoped Bearer JWT (`triage_agent` role) via `McpGatewayClient` (`apps/agent_worker/mcp_client.py`).
   - Can only see tools permitted by `PolicyEngine.is_tool_visible` during `tools/list`, and pauses cleanly via LangGraph `interrupt(...)` whenever the Gateway returns `APPROVAL_REQUIRED`.

2. **Deterministic Enforcement Plane (`apps/gateway/` & `apps/shared/`) — Trusted Computing Base:**
   - Every `/mcp` invocation passes through `_McpGuardMiddleware` (`apps/gateway/app.py`) and the 9-step deterministic pipeline inside `create_mcp_server` (`apps/gateway/mcp_proxy.py`):
     1. Request size cap (`MAX_REQUEST_BYTES`, HTTP `413` `PAYLOAD_TOO_LARGE`) and strict JWT verification (`JWTAuthenticator` in `apps/gateway/auth.py`).
     2. Sliding-window rate limiting (`RateLimiter` in `apps/gateway/rate_limit.py`).
     3. Default-deny RBAC & ABAC argument constraint evaluation (`PolicyEngine.evaluate_tool_call` against `policies/rbac.yaml`).
     4. JSON Schema validation against cached downstream tool schemas (`jsonschema.validate`).
     5. RFC-8785 canonical JSON + NFC + SHA-256 argument fingerprinting (`compute_args_fingerprint` in `apps/shared/canonical.py`).
     6. Idempotency-Key enforcement (`IdempotencyRepo`) and single-use atomic CAS HITL approval consumption (`ApprovalRepo.consume_approved_atomic`).
     7. Per-incident tool call and LLM cost budget enforcement (`BudgetRepo.check_and_increment_tool_call`).
     8. Outbound secret/PII redaction on write arguments (`redact_value` in `apps/shared/redaction.py`) and downstream execution under `CircuitBreaker` (`apps/gateway/circuit_breaker.py`).
     9. Inbound redaction, indirect prompt-injection inspection + delimiter neutralization + provenance wrapping (`sanitize_and_wrap_untrusted` in `apps/shared/injection.py`), idempotency completion, and hash-chained audit logging (`AuditRepo.append_event`).

No LLM call is ever invoked on the Gateway's enforcement path.

## Consequences

### Positive
- **Zero-trust against model compromise:** Even if an attacker achieves 100% control over the agent's prompt/context (as demonstrated in the 25 adversarial scenarios in `evals/datasets/adversarial_25.json`), forbidden tools (`github__merge_pr`, `github__update_branch_protection`), out-of-scope repos, unapproved writes, and raw secret exfiltration remain deterministically impossible.
- **Deterministic testability & auditability:** Every security invariant is unit- and integration-tested without LLM nondeterminism (`tests/security/test_security_controls.py`), and every decision is recorded with its `policy_rule_id` and `args_hash`.
- **Bounded blast radius & cost:** `RateLimiter`, `BudgetRepo`, and `CircuitBreaker` prevent infinite agent loops or upstream cascading failures from exhausting resources.

### Negative / Trade-offs
- **Dual-hop latency:** Every tool call traverses `agent-worker -> gateway -> downstream MCP server`, adding gateway serialization, policy, redaction, and PostgreSQL audit overhead (measured in `docs/eval-report.md`: simulator p50 `1254.92 ms` vs. `619.81 ms` unguarded baseline).
- **Explicit policy authoring:** New downstream tools are invisible and denied by default until explicitly permitted in `policies/rbac.yaml`.
