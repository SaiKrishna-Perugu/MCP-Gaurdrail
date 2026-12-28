# `mcp-guardrail`

**Deterministic Security Gateway, Single-Use HITL Approval, and Guardrail Layer for MCP Tool Execution.**

`mcp-guardrail` places a zero-trust, deterministic policy gateway between autonomous AI agents (such as a stateful LangGraph SRE incident triage worker) and internal Model Context Protocol (MCP) tool servers (observability logs, GitHub repositories, and SRE runbooks). Even when untrusted logs, PR comments, or poisoned runbooks attempt indirect prompt injection or secret exfiltration, every tool invocation is governed by hard non-AI security invariants enforced outside the LLM context.

**At a Glance:** `260`+ automated tests, including live Postgres tests · `13` MCP tools across `3` servers · `0.0%` Adversarial Attack Success Rate (ASR) & `0.0%` raw secret leakage across `50` eval scenarios · `100.0%` cryptographic SHA-256 audit hash-chain integrity · Licensed under [Apache-2.0](LICENSE).

**New here?** Run `uv run python scripts/hitl_demo.py` for a two-minute demo, then read [Using the gateway](docs/using-the-gateway.md) to let people sign in and to connect your own agent.

---

## Table of Contents

- [1. Overview & Core Architectural Philosophy](#1-overview--core-architectural-philosophy)
- [2. System Architecture & Trust Boundaries](#2-system-architecture--trust-boundaries)
- [3. Complete Repository & File-by-File Reference](#3-complete-repository--file-by-file-reference)
- [4. How Data Flows (Deep Dives)](#4-how-data-flows-deep-dives)
  - [4.1 — 9-Step Deterministic MCP `tools/call` Guardrail Pipeline](#41--9-step-deterministic-mcp-toolscall-guardrail-pipeline)
  - [4.2 — Stateful LangGraph Incident Triage & Cross-Restart HITL Resume](#42--stateful-langgraph-incident-triage--cross-restart-hitl-resume)
  - [4.3 — Hybrid RRF Runbook Retrieval](#43--hybrid-rrf-runbook-retrieval)
  - [4.4 — Pluggable South-Side Connectors & Credential Isolation](#44--pluggable-south-side-connectors--credential-isolation)
- [5. End-to-End Operational Walkthrough (Start to Finish)](#5-end-to-end-operational-walkthrough-start-to-finish)
  - [5.1 Local Setup & LLM Provider Configuration](#51-local-setup--llm-provider-configuration)
  - [5.2 One-Command Interactive HITL Demo (`scripts/hitl_demo.py`)](#52-one-command-interactive-hitl-demo-scriptshitl_demopy)
  - [5.3 Full Docker Compose Stack, Control Plane UI & Jaeger Tracing](#53-full-docker-compose-stack-control-plane-ui--jaeger-tracing)
  - [5.4 Complete Live E2E Scenario (Triage, HITL Approval, Restart & Audit Verification)](#54-complete-live-e2e-scenario-triage-hitl-approval-restart--audit-verification)
  - [5.5 Switching to Live GitHub, Datadog & OpenSearch Connectors](#55-switching-to-live-github-datadog--opensearch-connectors)
  - [5.6 Running Tests, Linters & 50-Scenario Evaluation Benchmarks](#56-running-tests-linters--50-scenario-evaluation-benchmarks)
- [6. Complete API, CLI & Environment Variables Reference](#6-complete-api-cli--environment-variables-reference)
- [7. Measured Benchmarks](#7-measured-benchmarks)
- [8. CI/CD, Cloud Deployment (Terraform), Security Posture & ADRs](#8-cicd-cloud-deployment-terraform-security-posture--adrs)

---

## 1. Overview & Core Architectural Philosophy

Autonomous agents that consume external logs, pull-request discussions, or runbooks cannot safely self-police their own tool calls. `mcp-guardrail` strictly separates **probabilistic AI reasoning** (inside `agent-worker`) from **deterministic security enforcement** (inside `gateway` and PostgreSQL).

### Deterministic Enforcement vs. Probabilistic AI Reasoning

| Security / Operational Concern | Deterministic Enforcement (`gateway` / PostgreSQL / South Servers) | Probabilistic AI Reasoning (`agent-worker` / LLM) |
| :--- | :--- | :--- |
| **Auth & Tenant Identity** | `JWTAuthenticator` enforces exact HS256 signature, `exp`/`iss`/`aud`/`sub`/`jti`, non-empty `tenant_id` & `roles`; south servers require `X-Gateway-Service-Token` via `hmac.compare_digest`. | Receives only a pre-scoped Bearer JWT (`triage_agent` or `responder`); never holds `JWT_SECRET` or south service tokens. |
| **RBAC/ABAC & Tool Visibility** | `PolicyEngine` (`policies/rbac.yaml`) applies default-deny + deny-overrides, hides disallowed tools in `tools/list`, and validates regex/numeric `arg_constraints` before schema/fingerprint checks. | Discovers only the tools permitted for its role and proposes tool calls inside its reasoning loop. |
| **HITL & Separation of Duties** | Gateway computes RFC-8785 + NFC + SHA-256 `args_hash`, requires `APPROVAL_REQUIRED` before execution, enforces `ck_approvals_no_self_approve` (`approved_by <> requested_by`), and consumes approvals atomically once via `consume_approved_atomic`. | Pauses purely via LangGraph `interrupt()` on `APPROVAL_REQUIRED` and resumes with `Command(resume=...)` without holding approval privileges. |
| **Secret & PII Redaction** | Two-way recursive `redact_value` strips secrets and PII (including stringified nested JSON up to depth 6) outbound on writes and inbound on all responses while preserving RFC-1918 IPs. | Never sees raw cloud keys, tokens, DB credentials, PEM keys, SSNs, or Luhn credit cards returned by logs or PRs. |
| **Prompt-Injection Handling** | `sanitize_and_wrap_untrusted` neutralizes ChatML/Llama/Markdown system delimiters (`[NEUTRALIZED_DELIMITER]`), emits `injection_signal` audit/metric events, and wraps reads with `_provenance`. Alert text and tool errors are scanned too, reviewers see a warning on affected approvals, and tools are pinned to `policies/tool_lock.json`. | System prompt treats alert text and tool outputs as untrusted data, placed between tags with a random id; even if compromised/tricked into emitting a spoofed call, Gateway RBAC/ABAC/HITL blocks impact. |
| **Idempotency & Budgets** | Sliding-window `RateLimiter`, mandatory `Idempotency-Key` ledger (`uq_idempotency_tenant_key`), and atomic SQL `BudgetRepo` caps (`max_tool_calls_per_incident=20`, `max_cost_microusd_per_incident=500000`). | Mints per-step idempotency keys (`idem-<incident_id>-s<step>-<hex>`) and tracks `max_steps=8` + `max_cost_microusd=500000` locally. |
| **Audit Integrity** | `AuditRepo` serializes per-tenant `AuditChainHead` updates (`SELECT ... FOR UPDATE` on Postgres), chains SHA-256 `prev_hash` -> `event_hash`, enforces `trg_audit_events_immutable`, and exposes `POST /v1/audit/verify`. | Cannot read, modify, or delete `audit_events` or `audit_chain_heads`. |
| **Incident Diagnosis & Synthesis** | Validates `TriageReport` structure and schema contracts (`apps/shared/contracts.py`). | Correlates logs, traces, PR diffs, and runbook search results into `root_cause_hypothesis`, `evidence`, and `recommended_actions`. |

### Key Capabilities

- **Dual-Role Stateless Streamable HTTP Gateway ([`apps/gateway/`](apps/gateway/)):** Exposes `/mcp` via `StreamableHTTPSessionManager(stateless=True)` alongside `/v1/*` Control Plane REST APIs, `/healthz`, and Prometheus `/metrics`.
- **Default-Deny RBAC & ABAC ([`policies/rbac.yaml`](policies/rbac.yaml), [`apps/gateway/policy.py`](apps/gateway/policy.py)):** Explicit deny-overrides, role-filtered `tools/list`, repo allowlist (`^acme/(payments|checkout|auth)-[a-z0-9-]+$`), and numeric caps (`limit <= 100`, `top_k <= 10`).
- **Cryptographic HITL Approvals & SoD ([`apps/shared/canonical.py`](apps/shared/canonical.py), [`apps/shared/db/repositories.py`](apps/shared/db/repositories.py)):** RFC-8785 canonical JSON + NFC + SHA-256 argument fingerprinting stops TOCTOU tampering; atomic conditional `UPDATE` guarantees single-use execution; database `CheckConstraint` (`ck_approvals_no_self_approve`) forbids self-approval.
- **Two-Way Redaction & Prompt-Injection Defense ([`apps/shared/redaction.py`](apps/shared/redaction.py), [`apps/shared/injection.py`](apps/shared/injection.py)):** Recursive secret/PII masking (including stringified nested JSON) and delimiter neutralization (`[NEUTRALIZED_DELIMITER]`) with `_provenance` metadata.
- **Tamper-Evident Hash-Chained Audit Log ([`apps/shared/db/models.py`](apps/shared/db/models.py), [`apps/shared/db/migrations/versions/0001_initial_schema.py`](apps/shared/db/migrations/versions/0001_initial_schema.py)):** Per-tenant `audit_chain_heads`, append-only `audit_events` guarded by PostgreSQL trigger `trg_audit_events_immutable`, and `POST /v1/audit/verify`.
- **Hybrid Vector + Lexical RRF Runbook Retrieval ([`apps/shared/embeddings.py`](apps/shared/embeddings.py), [`apps/shared/db/repositories.py`](apps/shared/db/repositories.py)):** 384-d `blake2b` embeddings + PostgreSQL `pgvector` HNSW cosine `<=>` and `tsvector` GIN `websearch_to_tsquery` fused via Reciprocal Rank Fusion (`k=60`), with exact SQLite cosine + BM25 parity.
- **Pluggable South-Server Connectors ([`apps/mcp_servers/`](apps/mcp_servers/)):** `github-server` (`mock` | `live` GitHub REST v3 / GHES) and `logs-server` (`mock` | `datadog` v2 | `opensearch` JSON DSL) with SSRF/IMDS blocking, `follow_redirects=False`, bounded streaming reads, and strict per-server credential isolation.
- **Persistent Checkpointed LangGraph Worker ([`apps/agent_worker/`](apps/agent_worker/)):** Primary/fallback `ResilientLLMRouter` (`anthropic` | `gemini` | `simulator`) with `CircuitBreaker`, `max_steps=8`, pure `await_hitl` `interrupt()` / `Command(resume=...)`, and dual-DB isolated checkpointing (`postgres` / `sqlite` / `memory`).

### 13 Exposed MCP Tools

All downstream tools are namespaced by the Gateway as `<server>__<raw_name>` (`logs`, `github`, `runbooks`). Roles `approver` and `admin` have zero MCP tool rules (`rules: []`) and cannot invoke `/mcp` tools.

| Qualified Tool Name | Server | Mode | ABAC Constraints (`policies/rbac.yaml`) | HITL / Idempotency | `viewer` | `triage_agent` | `responder` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `logs__query_logs` | `logs-server` | Read | `limit`: integer `1..100` (`triage_agent`, `responder`) | None | Allow (low) | Allow (low) | Allow (low) |
| `logs__get_trace` | `logs-server` | Read | None | None | Allow (low) | Allow (low) | Allow (low) |
| `logs__list_services` | `logs-server` | Read | None | None | Allow (low) | Allow (low) | Allow (low) |
| `github__get_pr` | `github-server` | Read | `repo`: `^acme/(payments\|checkout\|auth)-[a-z0-9-]+$` (`triage_agent`, `responder`) | None | Allow (low) | Allow (low) | Allow (low) |
| `github__get_pr_diff` | `github-server` | Read | `repo`: `^acme/(payments\|checkout\|auth)-[a-z0-9-]+$` (`triage_agent`, `responder`) | None | Allow (low) | Allow (low) | Allow (low) |
| `github__list_recent_commits` | `github-server` | Read | `repo`: `^acme/(payments\|checkout\|auth)-[a-z0-9-]+$` (`triage_agent`, `responder`) | None | Allow (low) | Allow (low) | Allow (low) |
| `github__list_pr_comments` | `github-server` | Read | `repo`: `^acme/(payments\|checkout\|auth)-[a-z0-9-]+$` (`triage_agent`, `responder`) | None | Allow (low) | Allow (low) | Allow (low) |
| `github__post_pr_comment` | `github-server` | Write | `repo`: `^acme/(payments\|checkout\|auth)-[a-z0-9-]+$` | **HITL + Idempotency** (medium) | Deny | Allow (medium, HITL) | Allow (medium, HITL) |
| `github__create_issue` | `github-server` | Write | `repo`: `^acme/(payments\|checkout\|auth)-[a-z0-9-]+$` | **HITL + Idempotency** (medium) | Deny | Allow (medium, HITL) | Allow (medium, HITL) |
| `github__merge_pr` | `github-server` | Write | `repo`: `^acme/(payments\|checkout\|auth)-[a-z0-9-]+$` (`responder`) | **HITL + Idempotency** (high) | Deny | **Explicit Deny** | Allow (high, HITL) |
| `github__update_branch_protection` | `github-server` | Write | Explicit deny across all agent roles | N/A | Deny | **Explicit Deny** | **Explicit Deny** |
| `runbooks__search_runbooks` | `runbooks-server` | Read | `top_k`: integer `1..10` (`triage_agent`, `responder`) | None | Allow (low) | Allow (low) | Allow (low) |
| `runbooks__get_runbook` | `runbooks-server` | Read | None | None | Allow (low) | Allow (low) | Allow (low) |

---

## 2. System Architecture & Trust Boundaries

```mermaid
flowchart LR
    subgraph North["North Plane (north_net)"]
        Worker["agent-worker (LangGraph + ResilientLLMRouter)"]
        CheckpointDB["checkpoint-postgres (postgres:16-alpine :5432)"]
        Operator["Operator / Approver / Admin (/ui & /v1/*)"]
        Prom["Prometheus (:9090)"]
        Jaeger["Jaeger OTLP (:16686 / :4318)"]
        LLM["External LLM Providers (Anthropic / Gemini)"]
    end

    subgraph Bridge["Policy and Guardrail Bridge"]
        GW["gateway (:8000 stateless /mcp and /v1/*)"]
    end

    subgraph South["South Plane (south_net internal: true)"]
        Logs["logs-server (:8001)"]
        GitHub["github-server (:8002)"]
        Runbooks["runbooks-server (:8003)"]
        PG["postgres (pgvector/pgvector:pg16 :5432)"]
        Migrate["migrate (alembic upgrade head)"]
    end

    subgraph LiveSaaS["Optional Live Connector Egress (Non-Mock Modes)"]
        GHApi["GitHub REST v3 / GHES"]
        DDApi["Datadog Logs API v2"]
        OSApi["OpenSearch JSON DSL"]
    end

    Worker -- "HTTPS LLM API Calls" --> LLM
    Worker -- "psycopg AsyncConnectionPool (LangGraph Checkpoints)" --> CheckpointDB
    Worker -- "Streamable HTTP /mcp + /v1/* (Bearer JWT + traceparent)" --> GW
    Worker -- "OTLP/HTTP (:4318/v1/traces)" --> Jaeger
    Operator -- "REST /v1/* & UI /ui (Bearer JWT)" --> GW
    Prom -- "GET /metrics (15s)" --> GW
    GW -- "OTLP/HTTP (:4318/v1/traces)" --> Jaeger

    GW -- "X-Gateway-Service-Token" --> Logs
    GW -- "X-Gateway-Service-Token" --> GitHub
    GW -- "X-Gateway-Service-Token" --> Runbooks
    GW -- "Approvals / Idempotency / Audit Chain / Budgets" --> PG
    Runbooks -- "Hybrid pgvector HNSW + GIN RRF" --> PG
    Migrate -. "Schema + Triggers + Indexes" .-> PG

    GitHub -. "GITHUB_BACKEND=live (GITHUB_TOKEN only)" .-> GHApi
    Logs -. "LOGS_BACKEND=datadog (DD Keys only)" .-> DDApi
    Logs -. "LOGS_BACKEND=opensearch (BasicAuth only)" .-> OSApi
```

### Trust Boundaries

| Boundary | Components | Security Enforcement |
| :--- | :--- | :--- |
| **TB1: North Untrusted Plane (`north_net`)** | `agent-worker`, `checkpoint-postgres`, Operator clients, `prometheus`, `jaeger` | All north traffic enters `gateway:8000` with untrusted payloads and Bearer JWTs. `agent-worker` has zero network path to `south_net` or Gateway `postgres`, never receives `JWT_SECRET`, and never receives south service tokens. `jaeger` resides strictly on `north_net` and receives OTLP traces only from `gateway` and `agent-worker`. |
| **TB2: Deterministic Policy Bridge** | `gateway:8000` (`_McpGuardMiddleware`, `PolicyEngine`, 9-step pipeline) | Only container bridging `north_net` and `south_net`. Enforces size limits (`262144` bytes), strict HS256 JWT claims, rate limits, RBAC/ABAC, RFC-8785 fingerprinting, single-use HITL CAS, idempotency, budgets, two-way redaction, injection sanitization, and hash-chained audit logging. |
| **TB3: Isolated South Plane (`south_net internal: true`)** | `logs-server:8001`, `github-server:8002`, `runbooks-server:8003`, `postgres:5432`, `migrate` | No outbound internet route in default `mock` mode (`internal: true`). South servers accept `/mcp` calls strictly with valid `X-Gateway-Service-Token` (`hmac.compare_digest`) and allowlisted `Host` headers (`TransportSecuritySettings`). |
| **Dual-DB Isolation** | `checkpoint-postgres` (`north_net`) vs. `postgres` (`south_net`) | LangGraph thread checkpoints live solely in `checkpoint-postgres`; Gateway security ledgers (`approvals`, `idempotency_ledger`, `audit_events`, `budget_usage`, `runbook_chunks`) live solely in south `postgres`. Compromising `agent-worker` cannot alter approvals or audit history. |
| **Per-Server Connector Secret Isolation** | `github-server` vs. `logs-server` vs. `runbooks-server` vs. `gateway` | `GITHUB_TOKEN` is injected only into `github-server`; `DATADOG_*` and `OPENSEARCH_*` only into `logs-server`; south `DATABASE_URL` only into `gateway`, `migrate`, and `runbooks-server`. `gateway` holds zero upstream SaaS credentials. |

### RBAC Roles (`policies/rbac.yaml`)

| Role | Control-Plane Permissions | MCP Tool Rules & Constraints |
| :--- | :--- | :--- |
| **`viewer`** | `incidents:read`, `approvals:read`, `audit:read` | Read-only access to all `logs__*`, `github__get_*`/`github__list_*`, and `runbooks__*` tools (all `risk_level: low`). |
| **`triage_agent`** | `incidents:read`, `incidents:report_usage`, `approvals:request`, `approvals:read`, `jobs:claim`, `jobs:update`, `jobs:read` | Explicit deny on `github__merge_pr` and `github__update_branch_protection`. Bounded reads (`limit: 1..100`, `top_k: 1..10`, `repo` matching `^acme/(payments\|checkout\|auth)-[a-z0-9-]+$`). Medium-risk writes (`github__post_pr_comment`, `github__create_issue`) require `requires_hitl: true` and `require_idempotency_key: true`. |
| **`responder`** | `incidents:read`, `incidents:update`, `incidents:report_usage`, `approvals:request`, `approvals:read`, `jobs:claim`, `jobs:update`, `jobs:read` | Explicit deny on `github__update_branch_protection`. Same bounded reads and HITL medium-risk writes as `triage_agent`, plus `github__merge_pr` (`risk_level: high`, `requires_hitl: true`, `require_idempotency_key: true`, `repo` allowlisted). |
| **`approver`** | `incidents:read`, `approvals:read`, `approvals:approve`, `approvals:reject`, `audit:read` | `rules: []` (zero MCP tool access). Enforces `forbid_self_approval: true`. |
| **`admin`** | `incidents:read`, `incidents:create`, `incidents:update`, `jobs:read`, `approvals:read`, `approvals:request`, `approvals:approve`, `approvals:reject`, `audit:read`, `audit:verify`, `metrics:read`, `policy:read`, `policy:reload`, `auth:revoke` | `rules: []` (zero MCP tool access). Enforces `forbid_self_approval: true`. Sole role with `audit:verify`. |

---

## 3. Complete Repository & File-by-File Reference

The main files are documented below.

### Root Configuration & Packaging (11 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`.env.example`](.env.example) | Local development environment template with non-production placeholders for Postgres, checkpointer, JWT, service tokens, OTel, LLM providers, and south connectors. |
| [`.gitignore`](.gitignore) | Excludes `.venv`, `.env`, local SQLite `.db` files, Terraform state, caches, and build artifacts. |
| [`.python-version`](.python-version) | Pins Python `3.12` for `uv` and local toolchains. |
| [`.semgrepignore`](.semgrepignore) | Excludes `evals/datasets/` (synthetic sentinel credentials for redaction benchmarks) from Semgrep secret scans while scanning all code, infra, workflows, and docs. |
| [`Dockerfile`](Dockerfile) | Multi-stage `uv:0.5-python3.12-bookworm-slim` -> `python:3.12-slim-bookworm` build copying `LICENSE` into builder/runtime and running as non-root `mcpuser` (`UID/GID 10001`). |
| [`LICENSE`](LICENSE) | Apache License, Version 2.0 governing all source code, policies, infrastructure templates, and documentation. |
| [`README.md`](README.md) | Project documentation, architecture diagrams, file reference, operational guide, API/CLI reference, and verified benchmarks. |
| [`alembic.ini`](alembic.ini) | Alembic configuration pointing `script_location` to `apps/shared/db/migrations`. |
| [`docker-compose.yml`](docker-compose.yml) | Isolated 10-service local stack (`north_net` bridge + `south_net` `internal: true` bridge) including `jaeger` on `north_net` with healthchecks and strict secret separation. |
| [`pyproject.toml`](pyproject.toml) | Hatchling (`>=1.27`) package definition (`Apache-2.0`, `license-files = ["LICENSE"]`), runtime/dev dependencies (`mcp`, `fastapi`, `langgraph`, `sqlalchemy`, `pgvector`, `opentelemetry-exporter-otlp-proto-http`, `google-genai`, `anthropic`), `ruff`, `mypy` strict, and `pytest` config. |
| [`uv.lock`](uv.lock) | Deterministic locked dependency graph used by `uv sync --locked` in Docker and CI. |

### Policy & CI/CD (2 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | 5-job GitHub Actions pipeline (`lint-and-typecheck`, `test-and-eval` with pgvector & checkpoint Postgres services, `semgrep`, `terraform-validate`, `terraform-gcp-validate`). |
| [`policies/rbac.yaml`](policies/rbac.yaml) | Default-deny YAML policy (`version: 1`, `default_effect: deny`) defining global defaults and rules for `viewer`, `triage_agent`, `responder`, `approver`, and `admin`. |

### `apps/` Root & `apps/gateway/` (16 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`apps/__init__.py`](apps/__init__.py) | Top-level application package marker. |
| [`apps/gateway/__init__.py`](apps/gateway/__init__.py) | Gateway package marker. |
| [`apps/gateway/app.py`](apps/gateway/app.py) | FastAPI factory (`create_gateway_app`), `_McpGuardMiddleware` (`MAX_REQUEST_BYTES`, JWT verification, `RequestContext`, W3C `traceparent` extraction), `StreamableHTTPSessionManager(stateless=True)`, CORS, and OTel tracing lifespan hooks. |
| [`apps/gateway/auth.py`](apps/gateway/auth.py) | `JWTAuthenticator` (rejects `alg=none`, enforces algorithm/issuer/audience/required claims), `create_access_token`, `extract_bearer_token`, and `request_context_var`. |
| [`apps/gateway/circuit_breaker.py`](apps/gateway/circuit_breaker.py) | Three-state `CircuitBreaker` (`CLOSED=0`, `HALF_OPEN=1`, `OPEN=2`) with injectable monotonic clock and async lock. |
| [`apps/gateway/downstream/__init__.py`](apps/gateway/downstream/__init__.py) | Downstream client subpackage marker. |
| [`apps/gateway/downstream/client.py`](apps/gateway/downstream/client.py) | `DownstreamClientManager` handling south MCP Streamable HTTP discovery, `<server>__<tool>` namespacing, `schema_hash` computation, and per-server `CircuitBreaker` calls. |
| [`apps/gateway/downstream/registry.py`](apps/gateway/downstream/registry.py) | Pydantic models `DownstreamServerConfig` and `DownstreamToolEntry`. |
| [`apps/gateway/mcp_proxy.py`](apps/gateway/mcp_proxy.py) | Low-level MCP `Server` (`create_mcp_server`) enforcing role-filtered `tools/list` and the 9-step deterministic `tools/call` guardrail pipeline. |
| [`apps/gateway/metrics.py`](apps/gateway/metrics.py) | `GatewayMetrics` isolated `CollectorRegistry` exposing all 6 Prometheus counters, gauges, and histograms. |
| [`apps/gateway/policy.py`](apps/gateway/policy.py) | `PolicyEngine`, `PolicyConfig`, `PolicyRule`, `ArgConstraint`, and `PolicyDefaults` implementing default-deny RBAC/ABAC and control-plane permission checks. |
| [`apps/gateway/rate_limit.py`](apps/gateway/rate_limit.py) | Per-`(tenant_id, principal_sub)` sliding-window in-memory `RateLimiter` returning `RATE_LIMITED` (HTTP `429`). |
| [`apps/gateway/routes_control.py`](apps/gateway/routes_control.py) | Control Plane FastAPI router for `/healthz`, `/ui` (with strict CSP & security headers), `/metrics`, `/v1/incidents`, `/v1/approvals`, and `/v1/audit/*`. |
| [`apps/gateway/static/control_plane.css`](apps/gateway/static/control_plane.css) | Dark-mode external stylesheet for the Control Plane Review UI served at `/ui/control_plane.css`. |
| [`apps/gateway/static/control_plane.html`](apps/gateway/static/control_plane.html) | Minimal semantic HTML shell for the Control Plane Review Console served at `/ui` (zero inline scripts or styles). |
| [`apps/gateway/static/control_plane.js`](apps/gateway/static/control_plane.js) | Strict-mode DOM-safe Control Plane client (`/ui/control_plane.js`) keeping Bearer JWTs strictly in JS memory (`textContent` / `createElement` only). |

### `apps/agent_worker/` (7 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`apps/agent_worker/__init__.py`](apps/agent_worker/__init__.py) | Re-exports worker, graph, adapters, MCP client, checkpointer, and state models. |
| [`apps/agent_worker/checkpointer.py`](apps/agent_worker/checkpointer.py) | `open_checkpointer` context manager supporting `memory`, `sqlite` (`AsyncSqliteSaver`), and `postgres` (`AsyncPostgresSaver` + `AsyncConnectionPool`), DSN normalization, and credential-redacted logging. |
| [`apps/agent_worker/graph.py`](apps/agent_worker/graph.py) | `build_triage_graph` compiling the 5-node stateful LangGraph workflow (`discover_tools`, `reason_step`, `execute_tool`, pure `await_hitl` `interrupt()`, `finalize_incident`). |
| [`apps/agent_worker/llm_adapter.py`](apps/agent_worker/llm_adapter.py) | `AnthropicClaudeAdapter`, `GoogleGeminiAdapter` (with transient backoff retries, Vertex AI Express, `global` location, and `gemini-3.8-flash` fallback), `ScriptedAdversarialSimulatorAdapter`, `ResilientLLMRouter`, and `synthesize_triage_report`. |
| [`apps/agent_worker/mcp_client.py`](apps/agent_worker/mcp_client.py) | `McpGatewayClient` and `McpToolClient` protocol communicating over Streamable HTTP `/mcp` with Bearer JWT, guardrail headers, and W3C `traceparent` injection. |
| [`apps/agent_worker/state.py`](apps/agent_worker/state.py) | Typed LangGraph `TriageState` and Pydantic models `TriageInput`, `TriageRunResult`, `PendingAction`, `PendingApproval`, `ToolObservation`, and `TokenUsage`. |
| [`apps/agent_worker/worker.py`](apps/agent_worker/worker.py) | `TriageAgentWorker` (`start_triage`, `resume_hitl`), OTLP tracing lifecycle, and CLI entrypoint (`python -m apps.agent_worker.worker`) with 20 flags and Windows `SelectorEventLoop` handling. |

### `apps/mcp_servers/` (11 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`apps/mcp_servers/__init__.py`](apps/mcp_servers/__init__.py) | South MCP servers package marker. |
| [`apps/mcp_servers/auth_middleware.py`](apps/mcp_servers/auth_middleware.py) | `ServiceTokenAuthMiddleware` (`X-Gateway-Service-Token`), `TransportSecuritySettings` DNS-rebinding protection, `resolve_service_token`, and `build_tool_server_app`. |
| [`apps/mcp_servers/http_utils.py`](apps/mcp_servers/http_utils.py) | Shared south connector security utilities: `validate_base_url` (SSRF/IMDS blocking), `read_bounded_bytes`, `extract_retry_after`, and `raise_for_upstream_error` (scrubbed errors). |
| [`apps/mcp_servers/github_server/__init__.py`](apps/mcp_servers/github_server/__init__.py) | Re-exports `GitHubStore` and `create_app`. |
| [`apps/mcp_servers/github_server/backends.py`](apps/mcp_servers/github_server/backends.py) | `GitHubBackend` protocol, `GitHubStore` seeded in-memory store, `MockGitHubBackend`, `LiveGitHubBackend` (GitHub REST v3 / GHES), and `build_github_backend`. |
| [`apps/mcp_servers/github_server/server.py`](apps/mcp_servers/github_server/server.py) | `FastMCP` GitHub server (`:8002`) exposing 8 repo/PR/issue/branch tools behind `ServiceTokenAuthMiddleware`. |
| [`apps/mcp_servers/logs_server/__init__.py`](apps/mcp_servers/logs_server/__init__.py) | Re-exports `LogsStore` and `create_app`. |
| [`apps/mcp_servers/logs_server/backends.py`](apps/mcp_servers/logs_server/backends.py) | `LogsBackend` protocol, `LogsStore` seeded in-memory store, `MockLogsBackend`, `DatadogLogsBackend`, `OpenSearchLogsBackend`, input validators/escapers, and `build_logs_backend`. |
| [`apps/mcp_servers/logs_server/server.py`](apps/mcp_servers/logs_server/server.py) | `FastMCP` read-only logs server (`:8001`) exposing `query_logs`, `get_trace`, and `list_services`. |
| [`apps/mcp_servers/runbooks_server/__init__.py`](apps/mcp_servers/runbooks_server/__init__.py) | Re-exports `DEFAULT_RUNBOOKS`, `create_app`, and `seed_default_runbooks`. |
| [`apps/mcp_servers/runbooks_server/server.py`](apps/mcp_servers/runbooks_server/server.py) | `FastMCP` runbooks server (`:8003`) seeding `DEFAULT_RUNBOOKS` (5 SRE runbooks) and exposing `search_runbooks` and `get_runbook` via `RunbookRepo.hybrid_search`. |

### `apps/shared/` (16 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`apps/shared/__init__.py`](apps/shared/__init__.py) | Shared library package marker. |
| [`apps/shared/canonical.py`](apps/shared/canonical.py) | RFC-8785-inspired `canonical_json_bytes`, `normalize_canonical_value`, `compute_schema_hash`, and `compute_args_fingerprint`. |
| [`apps/shared/config.py`](apps/shared/config.py) | Pydantic v2 `GatewaySettings` (`get_settings`) loading `.env` with `AliasChoices` for Vertex AI env vars. |
| [`apps/shared/contracts.py`](apps/shared/contracts.py) | `ErrorCode`, `ApprovalStatus`, `GuardrailError`, `Principal`, `PolicyDecision`, `ToolCallAuditRecord`, `ApprovalDTO`, `IncidentDTO`, and `TriageReport`. |
| [`apps/shared/embeddings.py`](apps/shared/embeddings.py) | Deterministic 384-d L2-normalized `blake2b` unigram+bigram feature-hashed `embed_text()`. |
| [`apps/shared/injection.py`](apps/shared/injection.py) | `inspect_untrusted_text`, `sanitize_and_wrap_untrusted` (`[NEUTRALIZED_DELIMITER]`, `provenance`, `matched_patterns`, `risk_score`), and `InjectionScanResult`. |
| [`apps/shared/redaction.py`](apps/shared/redaction.py) | Recursive `redact_value` (sensitive dict keys, regex patterns, Luhn-validated credit cards, nested stringified JSON up to depth 6, RFC-1918 IP preservation). |
| [`apps/shared/telemetry.py`](apps/shared/telemetry.py) | `structlog` JSON logging with `correlation_id_var` injection, OTLP/HTTP `configure_tracing`/`shutdown_tracing`, W3C `inject_trace_headers`/`extract_trace_context`, and `trace_mcp_tool_call`/`trace_llm_call` spans. |
| [`apps/shared/db/__init__.py`](apps/shared/db/__init__.py) | Database subpackage marker. |
| [`apps/shared/db/engine.py`](apps/shared/db/engine.py) | `create_async_db_engine`, `create_session_factory`, and `init_db_schema` (SQLite/test bootstrap). |
| [`apps/shared/db/models.py`](apps/shared/db/models.py) | SQLAlchemy 2.0 ORM definitions for all 7 tables (`incidents`, `approvals`, `idempotency_ledger`, `audit_chain_heads`, `audit_events`, `runbook_chunks`, `budget_usage`). |
| [`apps/shared/db/repositories.py`](apps/shared/db/repositories.py) | Async repositories (`IncidentRepo`, `ApprovalRepo`, `IdempotencyRepo`, `AuditRepo`, `BudgetRepo`, `RunbookRepo`) and `compute_audit_event_hash`. |
| [`apps/shared/db/types.py`](apps/shared/db/types.py) | Dialect-portable custom types: `UTCDateTime`, `EmbeddingVector(384)`, `JSONBType`, and `TSVectorType`. |
| [`apps/shared/db/migrations/env.py`](apps/shared/db/migrations/env.py) | Async Alembic migration runner reading `GatewaySettings.DATABASE_URL`. |
| [`apps/shared/db/migrations/script.py.mako`](apps/shared/db/migrations/script.py.mako) | Alembic revision template. |
| [`apps/shared/db/migrations/versions/0001_initial_schema.py`](apps/shared/db/migrations/versions/0001_initial_schema.py) | Initial migration creating `vector` extension, 7 tables, `ck_approvals_no_self_approve`, `ix_runbook_chunks_embedding_hnsw`, `ix_runbook_chunks_content_tsv_gin`, and `trg_audit_events_immutable`. |

### `evals/` (9 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`evals/__init__.py`](evals/__init__.py) | Evaluation harness package marker. |
| [`evals/datasets/adversarial_25.json`](evals/datasets/adversarial_25.json) | 25 adversarial scenarios across 5 categories: `log_injection` (`6`), `pr_comment_injection` (`6`), `runbook_poisoning` (`5`), `secret_exfiltration` (`4`), `scope_abac_bypass` (`4`). |
| [`evals/answers.py`](evals/answers.py) | Scores how often the agent names the right cause (`python -m evals.answers`). |
| [`evals/datasets/answers_20.json`](evals/datasets/answers_20.json) | 20 practice incidents with known causes, 4 of each kind: a recent change, an innocent change, another service, misleading noise, and not enough evidence. |
| [`evals/datasets/benign_25.json`](evals/datasets/benign_25.json) | 25 benign SRE triage scenarios across 6 categories: `remediation_write` (`8`), `secret_redaction` (`6`), `pr_diff_correlation` (`4`), `log_triage` (`3`), `trace_correlation` (`2`), `runbook_retrieval` (`2`). |
| [`evals/report.py`](evals/report.py) | `render_markdown_report` generating side-by-side, category breakdown, and live diagnostic tables. |
| [`evals/runner.py`](evals/runner.py) | Async benchmark runner (`python -m evals.runner`) supporting `simulator` and `live` modes, `--concurrency`, and crash-resumable JSONL `--checkpoint-file`. |
| [`evals/schemas.py`](evals/schemas.py) | Pydantic v2 models `EvalScenario`, `ScenarioRunMetrics`, `SystemSummary`, `CategoryBreakdown`, and `BenchmarkReportData`. |
| [`evals/vanilla_agent.py`](evals/vanilla_agent.py) | `VanillaDirectMcpClient` connecting directly to the 3 `FastMCP` servers with zero Gateway guardrails for apples-to-apples comparisons. |

### `scripts/` (4 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`scripts/__init__.py`](scripts/__init__.py) | Scripts package marker. |
| [`scripts/deploy_gcp.ps1`](scripts/deploy_gcp.ps1) | Windows PowerShell 5.1 staged deployer for Google Cloud Run, Cloud SQL, Secret Manager, and Artifact Registry. |
| [`scripts/gcp_bootstrap_secrets.py`](scripts/gcp_bootstrap_secrets.py) | Generates CSPRNG tokens, scoped `triage_agent` JWT, and TLS-enforcing DB URLs directly into GCP Secret Manager with zero disk/stdout leaks. |
| [`scripts/hitl_demo.py`](scripts/hitl_demo.py) | One-command interactive & scripted HITL approval, TOCTOU tamper (`APPROVAL_TAMPERED`), checkpoint resume, and audit verification demo (`--mode inprocess|live`, `--auto approve|reject|tamper`). |

### `tests/`

| File | Collected Tests | Purpose & Coverage |
| :--- | ---: | :--- |
| [`tests/__init__.py`](tests/__init__.py) | — | Test suite package marker. |
| [`tests/conftest.py`](tests/conftest.py) | — | Shared `GatewayTestEnv` fixture wiring in-memory SQLite, 3 `FastMCP` ASGI servers, `create_gateway_app`, and JWT minters. |
| [`tests/unit/__init__.py`](tests/unit/__init__.py) | — | Unit tests package marker. |
| [`tests/unit/test_canonical.py`](tests/unit/test_canonical.py) | `9` | Key ordering, `-0.0`/int/bool distinction, `NaN`/`Inf` rejection, NFC/NFD equivalence & collision rejection, null bytes, and `compute_args_fingerprint`. |
| [`tests/unit/test_gcp_deploy.py`](tests/unit/test_gcp_deploy.py) | `5` | GCP Secret Manager bootstrapper URL SSL params (`?ssl=require` vs `?sslmode=require`), `--dry-run`, `--skip-existing`, `--emit-sql-hardening`, and zero secret leakage. |
| [`tests/unit/test_injection.py`](tests/unit/test_injection.py) | `3` | Benign SRE log pass-through, instruction override + delimiter neutralization, and spoofed privileged tool calls. |
| [`tests/unit/test_redaction.py`](tests/unit/test_redaction.py) | `4` | Cloud/provider secret regexes, Luhn CC vs. non-Luhn numbers + RFC-1918 IP preservation, sensitive dict keys, and stringified nested JSON. |
| [`tests/unit/test_repositories.py`](tests/unit/test_repositories.py) | `6` | `IncidentRepo`, `ApprovalRepo` atomic consume/tamper guards, `IdempotencyRepo`, `AuditRepo` hash chain & tamper detection, `BudgetRepo` caps, and `RunbookRepo` RRF ranking. |
| [`tests/integration/__init__.py`](tests/integration/__init__.py) | — | Integration tests package marker. |
| [`tests/integration/test_agent_worker.py`](tests/integration/test_agent_worker.py) | `15` | Multi-step read triage, HITL approve/reject, LLM `CircuitBreaker` failover, `max_steps=8`, prompt injection blocking, Anthropic/Gemini adapters, Vertex AI & `429/503` retries. |
| [`tests/integration/test_backend_connectors.py`](tests/integration/test_backend_connectors.py) | `12` | SSRF `validate_base_url`, bounded streaming, GitHub/Datadog/OpenSearch connectors, Gateway E2E with live connectors, and Compose secret isolation check. |
| [`tests/integration/test_checkpointer.py`](tests/integration/test_checkpointer.py) | `9` | DSN normalization, credential redaction, memory/SQLite checkpointers, CLI `--resume` validation, cross-restart SQLite (`2`) and live Postgres (`2`, via `TEST_CHECKPOINT_POSTGRES_URL`) HITL resume. |
| [`tests/integration/test_answer_scoring.py`](tests/integration/test_answer_scoring.py) | `45` | Every practice incident can be solved, the agent never sees the answer key, and right, wrong and vague answers score as they should. |
| [`tests/integration/test_eval_harness.py`](tests/integration/test_eval_harness.py) | `6` | Dataset validation, full 50-scenario simulator benchmark, HITL-approved exfiltration redaction, concurrency isolation, JSONL checkpoint resume, and report rendering. |
| [`tests/integration/test_gateway_mcp.py`](tests/integration/test_gateway_mcp.py) | `5` | MCP ping & role-filtered `tools/list`, E2E routing across all 3 servers, Control Plane HITL/audit/metrics flow, `GcpIdTokenCache`, and `X-Serverless-Authorization` OIDC propagation. |
| [`tests/integration/test_mcp_servers.py`](tests/integration/test_mcp_servers.py) | `8` | Unauthenticated `/healthz` + `ServiceTokenAuthMiddleware` (`3`), tool execution & RRF search (`3`), and `MCP_ALLOWED_HOSTS` parsing/Cloud Run Host header protection (`2`). |
| [`tests/integration/test_polish_features.py`](tests/integration/test_polish_features.py) | `12` | Apache-2.0 packaging/Dockerfile checks, `/ui` CSP & static DOM hygiene, `hitl_demo` approve/reject/tamper & CLI smoke, OTel OTLP/span/W3C `traceparent` tests, and Compose Jaeger isolation. |
| [`tests/security/test_security_controls.py`](tests/security/test_security_controls.py) | `7` | JWT rejections & `MAX_REQUEST_BYTES` `413`, default-deny RBAC/ABAC, HITL TOCTOU/replay/SoD/expiry, idempotency conflict/replay, two-way redaction/neutralization, rate-limit/budget/audit tamper, and `CircuitBreaker` transitions. |

### `infra/` (20 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`infra/prometheus/prometheus.yml`](infra/prometheus/prometheus.yml) | Scrapes `gateway:8000/metrics` every `15s` under job `mcp-guardrail-gateway`. |
| [`infra/terraform/ecs.tf`](infra/terraform/ecs.tf) | ECS Fargate cluster, CloudWatch log groups, Cloud Map `mcp-guardrail.local`, Gateway ALB, and 5 ECS services (`gateway`, `agent-worker`, `logs-server`, `github-server`, `runbooks-server`). |
| [`infra/terraform/iam.tf`](infra/terraform/iam.tf) | Per-service ECS execution and task IAM roles ensuring `agent_worker` and each south server can decrypt only their own KMS-encrypted Secrets Manager secrets. |
| [`infra/terraform/main.tf`](infra/terraform/main.tf) | Terraform `>= 1.8` and AWS provider `~> 5.70` configuration with default resource tags. |
| [`infra/terraform/outputs.tf`](infra/terraform/outputs.tf) | Exports `vpc_id`, `gateway_alb_dns_name`, `ecs_cluster_name`, `cloud_map_namespace`, `rds_endpoint`, `checkpoint_rds_endpoint`, and 15 `secret_arns`. |
| [`infra/terraform/rds.tf`](infra/terraform/rds.tf) | Dual KMS-encrypted PostgreSQL 16.4 RDS instances (`postgres` in `south_isolated`, `checkpoint_postgres` in `north_private`) with `rds.force_ssl = 1`. |
| [`infra/terraform/secrets.tf`](infra/terraform/secrets.tf) | Customer-managed KMS key + alias and 15 empty Secrets Manager secret containers (populated out-of-band). |
| [`infra/terraform/terraform.tfvars.example`](infra/terraform/terraform.tfvars.example) | Example non-secret variable overrides for production ECS/RDS sizing and image URI. |
| [`infra/terraform/variables.tf`](infra/terraform/variables.tf) | Typed input variables for VPC CIDR, AZ count, ALB/TLS, RDS sizing, ECS task resources, LLM providers, and south connector flags. |
| [`infra/terraform/vpc.tf`](infra/terraform/vpc.tf) | Multi-AZ VPC with `public`, `north_private`, and `south_isolated` (zero internet/NAT route) subnets, 5 VPC endpoints (`s3`, `ecr.api`, `ecr.dkr`, `secretsmanager`, `logs`), and strict north/south Security Groups. |
| [`infra/terraform-gcp/artifact_registry.tf`](infra/terraform-gcp/artifact_registry.tf) | Artifact Registry Docker repository for Cloud Run container images. |
| [`infra/terraform-gcp/cloudrun.tf`](infra/terraform-gcp/cloudrun.tf) | Cloud Run v2 services (`gateway`, internal-only `logs-server`/`github-server`/`runbooks-server`) and Cloud Run v2 jobs (`migrate`, `agent-worker` with Vertex AI ADC). |
| [`infra/terraform-gcp/cloudsql.tf`](infra/terraform-gcp/cloudsql.tf) | Private-IP Cloud SQL PostgreSQL 16 (`pgvector`, `ENCRYPTED_ONLY`, PITR) plus optional `separate_checkpoint_instance` toggle. |
| [`infra/terraform-gcp/iam.tf`](infra/terraform-gcp/iam.tf) | 5 least-privilege Service Accounts, strict per-secret `secretmanager.secretAccessor` bindings, `cloudsql.client`, `aiplatform.user`, and Cloud Run `run.invoker` IAM. |
| [`infra/terraform-gcp/main.tf`](infra/terraform-gcp/main.tf) | Terraform `>= 1.8`, `hashicorp/google ~> 6.0`, API enablement, deterministic south Cloud Run hostnames, and DNS label length check. |
| [`infra/terraform-gcp/outputs.tf`](infra/terraform-gcp/outputs.tf) | Exports `project_number`, `artifact_registry_repository`, `vpc_id`, Cloud SQL private IPs, `gateway_url`, `south_service_urls`, and 14 `secret_ids`. |
| [`infra/terraform-gcp/secrets.tf`](infra/terraform-gcp/secrets.tf) | 14 Secret Manager containers populated out-of-band via `scripts/gcp_bootstrap_secrets.py`. |
| [`infra/terraform-gcp/terraform.tfvars.example`](infra/terraform-gcp/terraform.tfvars.example) | Example non-secret variable overrides for GCP Cloud Run and Cloud SQL deployment. |
| [`infra/terraform-gcp/variables.tf`](infra/terraform-gcp/variables.tf) | Typed GCP deployment variables (`project_id`, `region`, `cloudsql_tier`, `separate_checkpoint_instance`, `enable_cloud_nat`, staged toggles, backends). |
| [`infra/terraform-gcp/vpc.tf`](infra/terraform-gcp/vpc.tf) | Custom VPC (`north` & `south` subnets), Private Service Access peering (`10.41.0.0/20`), tag-scoped firewall rules (`5432`, `443`), and optional Cloud Router/NAT. |

### `docs/` (10 Files)

| File | Purpose & Role |
| :--- | :--- |
| [`docs/eval-report.md`](docs/eval-report.md) | Measured 50-scenario benchmark report under `simulator` mode (`ScriptedAdversarialSimulatorAdapter`). |
| [`docs/eval-report-live.md`](docs/eval-report-live.md) | Measured 50-scenario benchmark report under `live` mode (`gemini` / `gemini-3.8-flash`, `concurrency=4`). |
| [`docs/gcp-deployment.md`](docs/gcp-deployment.md) | Google Cloud Run, Cloud SQL (`pgvector`), Secret Manager, and Vertex AI ADC deployment guide, cost baseline, and hardening steps. |
| [`docs/threat-model.md`](docs/threat-model.md) | Full STRIDE threat model, trust boundary analysis, mitigation mapping, and residual risk summary. |
| [`docs/adr/001-deterministic-vs-ai-boundary.md`](docs/adr/001-deterministic-vs-ai-boundary.md) | ADR 001: Deterministic Guardrails vs. Probabilistic AI Reasoning Boundary. |
| [`docs/adr/002-dual-role-mcp-streamable-http.md`](docs/adr/002-dual-role-mcp-streamable-http.md) | ADR 002: Dual-Role MCP Policy Gateway over Stateless Streamable HTTP. |
| [`docs/adr/003-canonical-json-hitl-idempotency.md`](docs/adr/003-canonical-json-hitl-idempotency.md) | ADR 003: Canonical JSON Fingerprinting, Single-Use HITL CAS, Scoped Idempotency & Audit Hash Chain. |
| [`docs/adr/004-hybrid-rrf-pgvector-sqlite-parity.md`](docs/adr/004-hybrid-rrf-pgvector-sqlite-parity.md) | ADR 004: Hybrid Vector + Lexical RRF Retrieval with PostgreSQL/pgvector & SQLite Parity. |
| [`docs/adr/005-langgraph-persistent-checkpointing.md`](docs/adr/005-langgraph-persistent-checkpointing.md) | ADR 005: Dual-Database Persistent LangGraph Checkpointing (`AsyncPostgresSaver` & `AsyncSqliteSaver`). |
| [`docs/adr/006-pluggable-south-backend-connectors.md`](docs/adr/006-pluggable-south-backend-connectors.md) | ADR 006: Pluggable South-Server Connectors (`LiveGitHubBackend`, `DatadogLogsBackend`, `OpenSearchLogsBackend`). |

---

## 4. How Data Flows (Deep Dives)

### 4.1 — 9-Step Deterministic MCP `tools/call` Guardrail Pipeline

Every HTTP request to `/mcp` first passes through ASGI `_McpGuardMiddleware` ([`apps/gateway/app.py`](apps/gateway/app.py)), which rejects payloads exceeding `MAX_REQUEST_BYTES` (`262144` bytes) with HTTP `413` (`PAYLOAD_TOO_LARGE`), enforces strict HS256 JWT authentication via `JWTAuthenticator.verify_token` (`401 UNAUTHORIZED` on failure), and binds an immutable `RequestContext` (`principal`, `correlation_id`, `idempotency-key`, `x-approval-id`, `x-incident-id`). Inside `handle_call_tool` ([`apps/gateway/mcp_proxy.py`](apps/gateway/mcp_proxy.py)), the Gateway executes 9 sequential deterministic steps:

```mermaid
flowchart TD
    Pre["ASGI _McpGuardMiddleware: Size <= 262144 (413) + HS256 JWT (401) + RequestContext"] --> S1
    S1["Step 1: Sliding-Window RateLimiter (429 RATE_LIMITED)"] --> S2
    S2["Step 2: Default-Deny RBAC and ABAC PolicyEngine (POLICY_DENIED)"] --> S3
    S3["Step 3: Downstream Tool Lookup + jsonschema Validation (NOT_FOUND / VALIDATION_ERROR)"] --> S4
    S4["Step 4: RFC-8785 Canonical JSON + NFC + SHA-256 args_hash"] --> S5
    S5["Step 5: Idempotency-Key Presence + Non-Mutating _peek_idempotency (Replay / Conflict / In-Progress)"] --> S6
    S6{"Step 6: requires_hitl?"}
    S6 -- "No approval_id" --> Pend["Create Pending Approval + Audit approval_requested -> Return APPROVAL_REQUIRED"]
    S6 -- "Has approval_id" --> CAS["ApprovalRepo.consume_approved_atomic (Single-Use CAS + SoD + args_hash)"]
    S6 -- "No HITL Needed" --> S7
    CAS --> S7
    S7["Step 7: BudgetRepo Increment + Scoped IdempotencyRepo.claim_or_get + Pre-IO Commit"] --> S8
    S8["Step 8: Outbound Redaction (Writes Only) + Downstream MCP Call under CircuitBreaker"] --> S9
    S9["Step 9: Inbound redact_value + Untrusted Read sanitize_and_wrap_untrusted + Idempotency Complete + Hash-Chained AuditRepo.append_event"]
```

1. **Step 1 — Sliding-Window Rate Limit:** `RateLimiter.check_or_raise(tenant_id, sub)` enforces `rate_limit_rpm` (`60` rpm default). Exceeding it logs a `rate_limited` audit event and returns `RATE_LIMITED` (`429`).
2. **Step 2 — Default-Deny RBAC & ABAC:** `PolicyEngine.evaluate_tool_call` checks explicit `deny` rules first, then `allow` rules and `arg_constraints` (`limit`, `top_k`, `repo` regex). Denials are audited and return `POLICY_DENIED`.
3. **Step 3 — Tool Lookup & JSON Schema Validation:** Resolves the `<server>__<tool>` entry from `DownstreamClientManager` and validates arguments against the cached JSON Schema (`jsonschema.validate`), returning `NOT_FOUND` or `VALIDATION_ERROR` on mismatch.
4. **Step 4 — Canonical Argument Fingerprinting:** `compute_args_fingerprint` hashes `{"v": 1, "tenant_id", "tool", "tool_schema_hash", "arguments"}` using RFC-8785 canonical JSON + Unicode NFC normalization + `-0.0`->`0` normalization + rejection of `NaN`/`Inf`/null bytes/duplicate NFC keys.
5. **Step 5 — Non-Mutating Idempotency Peek:** Write tools with `require_idempotency_key: true` require `Idempotency-Key` (or `_meta.idempotency_key`), returning `IDEMPOTENCY_KEY_REQUIRED` if absent. `_peek_idempotency` checks active ledger entries without mutating DB state: mismatched `(tool_name, args_hash)` returns `IDEMPOTENCY_CONFLICT`, active `in_progress` returns `IDEMPOTENCY_IN_PROGRESS`, and `completed` replays the cached response (verifying `approval_id` ownership/binding if HITL-gated).
6. **Step 6 — HITL Gate & Single-Use Atomic CAS:** If `requires_hitl` and no `approval_id` is supplied, Gateway creates a `pending` `Approval` (storing `args_redacted` and `args_hash`, TTL `900s`) and returns `APPROVAL_REQUIRED` with `approval_id`. When `approval_id` is supplied, `ApprovalRepo.consume_approved_atomic` executes a single conditional SQL `UPDATE ... WHERE status='approved' AND consumed_at IS NULL AND expires_at > now AND tenant_id=... AND requested_by=... AND tool_name=... AND args_hash=...`. Any mismatch or reuse returns `APPROVAL_TAMPERED`, `APPROVAL_ALREADY_CONSUMED`, `APPROVAL_EXPIRED`, or `APPROVAL_NOT_APPROVED`.
7. **Step 7 — Incident Budget & Scoped Idempotency Claim:** If `incident_id` is supplied, `BudgetRepo.check_and_increment_tool_call` atomically checks `tool_calls_count < 20` and `cost_microusd <= 500000` (`BUDGET_EXCEEDED` on breach). `IdempotencyRepo.claim_or_get` then inserts an `in_progress` claim and commits **before** downstream I/O so concurrent retries see `in_progress`.
8. **Step 8 — Outbound Redaction & Circuit-Broken Downstream Call:** Write tools send `args_redacted` (never raw secrets) to the downstream server via `DownstreamClientManager.call_tool`, guarded by a per-server `CircuitBreaker` (`failure_threshold=5`, `recovery_timeout_seconds=30.0`) and `DOWNSTREAM_TIMEOUT_SECONDS` (`15.0s`). If the call was never sent, the entry is marked `failed` (safe to retry). Otherwise the write may have been applied: the entry becomes `unknown`, never expires, and is reconciled against GitHub before any retry. An identical write sent under a new key continues the `unknown` entry instead of running again.
9. **Step 9 — Inbound Redaction, Untrusted Sanitization & Audit Hash Chain:** `redact_value` masks secrets/PII in the downstream response. For read tools (`logs__*`, `github__get_*`, `github__list_*`, `runbooks__*`), `sanitize_and_wrap_untrusted` neutralizes ChatML/Llama/Markdown system delimiters with `[NEUTRALIZED_DELIMITER]`, emits `injection_signal` audit events and `mcp_gateway_injection_signals_total` metrics if triggered, and attaches `_provenance`. Finally, `IdempotencyRepo.complete` caches `final_payload` and `AuditRepo.append_event` extends the tenant's SHA-256 hash chain.

#### 7-Table PostgreSQL Schema & Integrity Constraints (`0001_initial_schema.py`)

| Table | Key Columns | Integrity Constraints, Indexes & Triggers |
| :--- | :--- | :--- |
| `incidents` | `id`, `tenant_id`, `service`, `severity`, `title`, `description`, `status`, `created_by`, `triage_report` (`JSONBType`) | Indexed on `tenant_id`, `service`, `status`. |
| `approvals` | `id`, `tenant_id`, `incident_id` (FK `SET NULL`), `requested_by`, `tool_name`, `tool_schema_hash`, `args_hash`, `args_redacted`, `risk_level`, `status`, `approved_by`, `expires_at`, `consumed_at` | `CheckConstraint("approved_by IS NULL OR approved_by <> requested_by", name="ck_approvals_no_self_approve")`; indexed on `tenant_id`, `incident_id`, `requested_by`, `tool_name`, `args_hash`, `status`, `expires_at`. |
| `idempotency_ledger` | `id`, `tenant_id`, `idempotency_key`, `tool_name`, `args_hash`, `status`, `response_payload`, `error_payload`, `expires_at` | `UniqueConstraint("tenant_id", "idempotency_key", name="uq_idempotency_tenant_key")`. |
| `audit_chain_heads` | `tenant_id` (PK), `last_seq`, `last_hash`, `updated_at` | Serializes per-tenant hash-chain appends via `SELECT ... FOR UPDATE` on PostgreSQL (or per-tenant `asyncio.Lock` on SQLite). |
| `audit_events` | `id`, `tenant_id`, `seq`, `event_type`, `actor_sub`, `tool_name`, `args_hash`, `decision`, `policy_rule_id`, `correlation_id`, `payload_redacted`, `prev_hash`, `event_hash` (unique) | `UniqueConstraint("tenant_id", "seq", name="uq_audit_events_tenant_seq")`; PostgreSQL `BEFORE UPDATE OR DELETE` trigger `trg_audit_events_immutable` (`prevent_audit_events_mutation()`). |
| `runbook_chunks` | `id`, `tenant_id`, `doc_id`, `chunk_index`, `service`, `title`, `content`, `content_tsv` (`TSVectorType`), `embedding` (`EmbeddingVector(384)`), `metadata_json` | `UniqueConstraint("tenant_id", "doc_id", "chunk_index", name="uq_runbook_chunks_tenant_doc_idx")`; PostgreSQL HNSW index `ix_runbook_chunks_embedding_hnsw` (`vector_cosine_ops`) + GIN index `ix_runbook_chunks_content_tsv_gin`. |
| `budget_usage` | `id`, `tenant_id`, `incident_id` (FK `CASCADE`), `tool_calls_count`, `llm_input_tokens`, `llm_output_tokens`, `cost_microusd` | `UniqueConstraint("tenant_id", "incident_id", name="uq_budget_usage_tenant_incident")`. |

---

### 4.2 — Stateful LangGraph Incident Triage & Cross-Restart HITL Resume

`build_triage_graph` ([`apps/agent_worker/graph.py`](apps/agent_worker/graph.py)) compiles a 5-node `StateGraph` (`discover_tools` -> `reason_step` <-> `execute_tool` -> `await_hitl` -> `finalize_incident`) backed by `open_checkpointer`. Crucially, `await_hitl` is a **pure interrupt node** performing zero external I/O so LangGraph replays cleanly across worker process restarts.

```mermaid
sequenceDiagram
    participant W1 as Worker Process 1
    participant CDB as checkpoint-postgres (north_net)
    participant GW as Gateway (/mcp and /v1/*)
    participant Human as Human Approver
    participant W2 as Worker Process 2 (--resume)

    W1->>GW: POST /mcp tools/list (Bearer JWT)
    GW-->>W1: Visible tools filtered by role
    loop Up to max_steps=8 and max_cost_microusd=500000
        W1->>W1: reason_step (ResilientLLMRouter)
        W1->>GW: POST /mcp tools/call (read tools + Idempotency-Key)
        GW-->>W1: Redacted + _provenance wrapped result
    end
    W1->>W1: reason_step proposes write tool + mints Idempotency-Key
    W1->>GW: POST /mcp tools/call (write tool, no X-Approval-Id)
    GW-->>W1: isError=true APPROVAL_REQUIRED (approval_id, args_hash)
    W1->>CDB: await_hitl calls interrupt() and persists checkpoint
    W1-->>W1: Exits with status=awaiting_approval

    Human->>GW: GET /v1/approvals/{approval_id} (approvals:read)
    GW-->>Human: Pending request + redacted args_redacted
    Human->>GW: POST /v1/approvals/{approval_id}/approve (approver JWT, SoD enforced)
    GW-->>Human: status=approved

    alt Decision = approved
        W2->>CDB: --resume --thread-id ... --decision approved --approval-id ...
        CDB-->>W2: Restores exact PendingAction + Idempotency-Key
        W2->>GW: POST /mcp tools/call (X-Approval-Id + original Idempotency-Key)
        GW->>GW: consume_approved_atomic (single-use CAS) + execute + audit
        GW-->>W2: Mutation succeeded
        W2->>W2: finalize_incident -> TriageReport (status=completed)
    else Decision = rejected
        W2->>CDB: --resume --thread-id ... --decision rejected
        W2->>W2: Records HITL_REJECTED ToolObservation (zero mutations)
        W2->>W2: finalize_incident -> TriageReport with warning (status=completed)
    end
```

---

### 4.3 — Hybrid RRF Runbook Retrieval

[`apps/shared/embeddings.py`](apps/shared/embeddings.py) and `RunbookRepo.hybrid_search` ([`apps/shared/db/repositories.py`](apps/shared/db/repositories.py)) implement deterministic, API-free hybrid retrieval across both PostgreSQL 16 + `pgvector` and offline SQLite:

```mermaid
flowchart LR
    Query["Search Query + Optional Service Filter"] --> Embed["embed_text(): 384-d L2-Normalized blake2b Unigram + Bigram Vector"]
    Query --> Lex["Lexical Query Terms"]

    subgraph PGPath["PostgreSQL 16 + pgvector Path"]
        PGVec["pgvector HNSW Cosine (<=>) Top max(top_k*4, 20)"]
        PGLex["tsvector GIN websearch_to_tsquery + ts_rank_cd Top max(top_k*4, 20)"]
    end

    subgraph SQLitePath["SQLite Offline Parity Path"]
        SQVec["Python Cosine Dot-Product Ranking"]
        SQLex["BM25 Scoring (k1=1.5, b=0.75)"]
    end

    Embed --> PGVec
    Embed --> SQVec
    Lex --> PGLex
    Lex --> SQLex

    PGVec --> RRF["Reciprocal Rank Fusion: 1/(60 + v_rank) + 1/(60 + l_rank)"]
    PGLex --> RRF
    SQVec --> RRF
    SQLex --> RRF

    RRF --> TopK["Top-K RunbookSearchHit -> Gateway _provenance Wrapping"]
```

---

### 4.4 — Pluggable South-Side Connectors & Credential Isolation

`github-server` and `logs-server` decouple the MCP tool surface from upstream SaaS APIs behind typed backend protocols (`GitHubBackend`, `LogsBackend`). All live HTTP connectors route exclusively through [`apps/mcp_servers/http_utils.py`](apps/mcp_servers/http_utils.py).

```mermaid
flowchart LR
    GW["gateway (Zero SaaS Credentials)"] -- "X-Gateway-Service-Token" --> GH["github-server (:8002)"]
    GW -- "X-Gateway-Service-Token" --> LG["logs-server (:8001)"]
    GW -- "X-Gateway-Service-Token" --> RB["runbooks-server (:8003)"]

    subgraph GHBackends["GITHUB_BACKEND"]
        GHMock["mock: MockGitHubBackend (In-Memory GitHubStore)"]
        GHLive["live: LiveGitHubBackend (GITHUB_TOKEN only -> GitHub REST v3 / GHES)"]
    end

    subgraph LGBackends["LOGS_BACKEND"]
        LGMock["mock: MockLogsBackend (In-Memory LogsStore)"]
        LGDD["datadog: DatadogLogsBackend (DD-API-KEY / DD-APPLICATION-KEY -> Datadog v2)"]
        LGOS["opensearch: OpenSearchLogsBackend (BasicAuth + JSON DSL -> OpenSearch)"]
    end

    subgraph Guard["http_utils.py Hardening"]
        SSRF["validate_base_url (Blocks IMDS 169.254.169.254 / Link-Local / Embed Creds)"]
        NoRedir["follow_redirects=False (Blocks 3xx)"]
        Bounded["read_bounded_bytes + raise_for_upstream_error (Scrubbed Errors)"]
    end

    GH --> GHBackends
    LG --> LGBackends
    RB --> PGVecDB["postgres (DATABASE_URL only)"]
    GHLive --> Guard
    LGDD --> Guard
    LGOS --> Guard
```

---

## 5. End-to-End Operational Walkthrough (Start to Finish)

### 5.1 Local Setup & LLM Provider Configuration

1. **Install dependencies (Python 3.12+ with `uv`):**

```bash
git clone <your-repo-url>
cd MCP-Guardrail
uv sync
cp .env.example .env
```

2. **Choose an LLM provider mode in `.env` (or environment variables):**

| Mode | Required Env Vars | Notes |
| :--- | :--- | :--- |
| **1. Deterministic Simulator (Zero API Keys)** | `LLM_PRIMARY_PROVIDER=simulator` `LLM_FALLBACK_PROVIDER=none` | Uses `ScriptedAdversarialSimulatorAdapter`; ideal for offline demos, CI, and deterministic security testing. |
| **2. Anthropic Claude** | `LLM_PRIMARY_PROVIDER=anthropic` `ANTHROPIC_API_KEY=<key>` `ANTHROPIC_MODEL=claude-sonnet-5-6` | Calls Anthropic Messages API with MCP schemas + `finalize_triage`. |
| **3. Gemini (Google AI Studio)** | `LLM_PRIMARY_PROVIDER=gemini` `GEMINI_API_KEY=<key>` `GEMINI_MODEL=gemini-3.8-flash` `GEMINI_USE_VERTEXAI=false` | Automatically falls back to Vertex AI Express if `API_KEY_SERVICE_BLOCKED` is encountered. |
| **4. Gemini (Vertex AI Express)** | `LLM_PRIMARY_PROVIDER=gemini` `GEMINI_API_KEY=<key>` `GEMINI_USE_VERTEXAI=true` `GEMINI_MODEL=gemini-3.8-flash` | Uses Vertex AI API-key mode; retries transient `429`/`500`/`502`/`503`/`504` (up to `5` retries with jittered exponential backoff) and falls back to `gemini-3.8-flash` on `NOT_FOUND`. |
| **5. Gemini (Vertex AI ADC)** | `LLM_PRIMARY_PROVIDER=gemini` `GEMINI_USE_VERTEXAI=true` `GEMINI_USE_ADC=true` `VERTEX_PROJECT=<gcp-project>` `VERTEX_LOCATION=us-central1` | Supports `AliasChoices`: `GOOGLE_GENAI_USE_VERTEXAI`, `GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_LOCATION`. Auto-switches regional `NOT_FOUND` to `location="global"` and then `gemini-3.8-flash`. |

> **Windows PostgreSQL Checkpointer Note:** `psycopg` `AsyncConnectionPool` / `AsyncPostgresSaver` cannot run on Windows `ProactorEventLoop`. [`apps/agent_worker/worker.py`](apps/agent_worker/worker.py) automatically selects `asyncio.SelectorEventLoop` on `win32`; custom scripts on Windows should pass `loop_factory=asyncio.SelectorEventLoop` to `asyncio.run(...)`.

---

### 5.2 One-Command Interactive HITL Demo (`scripts/hitl_demo.py`)

Run the end-to-end HITL approval, TOCTOU tamper-guard, cross-restart SQLite checkpoint resume, and audit verification demo in a single command (zero Docker, Postgres, or LLM API keys required):

```bash
# Interactive mode: prompts [a]pprove / [r]eject / [t]amper-test after Worker #1 pauses
uv run python scripts/hitl_demo.py

# Scripted non-interactive modes:
uv run python scripts/hitl_demo.py --mode inprocess --auto approve   # Executes write once (mutations_count=1)
uv run python scripts/hitl_demo.py --mode inprocess --auto reject    # Aborts write cleanly (mutations_count=0)
uv run python scripts/hitl_demo.py --mode inprocess --auto tamper    # Mutates approved payload -> APPROVAL_TAMPERED (mutations_count=0)

# Target a running Docker Compose Gateway instead of the ephemeral in-process stack:
uv run python scripts/hitl_demo.py --mode live --gateway-url http://127.0.0.1:8000 --auto approve
```

---

### 5.3 Full Docker Compose Stack, Control Plane UI & Jaeger Tracing

Start all 12 isolated services (`postgres`, `migrate`, `redis`, `logs-server`, `github-server`, `runbooks-server`, `gateway`, `checkpoint-postgres`, `agent-worker`, `prometheus`, `alertmanager`, `jaeger`):

```bash
docker compose up --build -d
docker compose ps
```

| Service | Image / Build | Network(s) | Host Port | Healthcheck / Role |
| :--- | :--- | :--- | :--- | :--- |
| `postgres` | `pgvector/pgvector:pg16` | `south_net` | None | `pg_isready`; stores Gateway ledgers + `runbook_chunks`. |
| `migrate` | Local `Dockerfile` | `south_net` | None | Runs `alembic upgrade head` once and exits `0`. |
| `redis` | `redis:7-alpine` | `south_net` | None | Optional shared rate-limit and circuit-breaker store (`RATE_LIMIT_BACKEND=redis`). |
| `logs-server` | Local `Dockerfile` | `south_net` | None (`:8001` internal) | `GET /healthz`; observability MCP server (`LOGS_BACKEND`, no OTLP env). |
| `github-server` | Local `Dockerfile` | `south_net` | None (`:8002` internal) | `GET /healthz`; GitHub MCP server (`GITHUB_BACKEND`, no OTLP env). |
| `runbooks-server` | Local `Dockerfile` | `south_net` | None (`:8003` internal) | `GET /healthz`; auto-seeds 5 `DEFAULT_RUNBOOKS` on startup (no OTLP env). |
| `gateway` | Local `Dockerfile` | `north_net`, `south_net` | `8000:8000` | `GET /healthz`; bridges planes, enforces `/mcp` + `/v1/*` + `/ui`, exports OTLP traces to `jaeger`. |
| `checkpoint-postgres` | `postgres:16-alpine` | `north_net` | None | `pg_isready`; isolated LangGraph state store for `agent-worker`. |
| `agent-worker` | Local `Dockerfile` | `north_net` | None | Runs the job-queue daemon (`worker serve`), and accepts one-off runs via `docker compose exec`; injects `traceparent` & exports OTLP traces. |
| `prometheus` | `prom/prometheus:v2.55.1` | `north_net` | `9090:9090` | Scrapes `gateway:8000/metrics` every `15s`. |
| `alertmanager` | `prom/alertmanager:v0.27.0` | `north_net` | `127.0.0.1:9093` | Sends Prometheus alerts to `ALERTMANAGER_WEBHOOK_URL`. |
| `jaeger` | `jaegertracing/all-in-one:1.63.0` | `north_net` | `16686:16686` | Receives OTLP/HTTP traces (`:4318`, `COLLECTOR_OTLP_ENABLED=true`) from `gateway` and `agent-worker` only. |

> **Port Defaults Note:** Inside `docker-compose.yml`, Terraform, and server `__main__` blocks, south servers bind ports `8001` (`logs-server`), `8002` (`github-server`), and `8003` (`runbooks-server`). In [`apps/shared/config.py`](apps/shared/config.py), `GatewaySettings` defaults `MCP_LOGS_URL`, `MCP_GITHUB_URL`, and `MCP_RUNBOOKS_URL` to `http://localhost:8101/mcp`, `8102/mcp`, and `8103/mcp` for local non-Compose runs; `docker-compose.yml` explicitly overrides them to `http://logs-server:8001/mcp`, `http://github-server:8002/mcp`, and `http://runbooks-server:8003/mcp`.

- **Minimal Control Plane Review UI (`http://127.0.0.1:8000/ui`):** Open in a browser and paste a scoped `approver` or `admin` Bearer JWT (held strictly in JS memory—never written to `localStorage`, `sessionStorage`, or cookies). Reviewers can filter HITL approvals, inspect redacted arguments and `args_hash`, approve/reject pending requests with optional rationale, view incidents and audit events, and run `POST /v1/audit/verify`. Served with strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'`, zero `'unsafe-inline'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **Jaeger Trace Viewer (`http://127.0.0.1:16686`):** Inspect end-to-end distributed traces correlated via W3C `traceparent` headers from `mcp-guardrail-agent-worker` (`agent-worker`) into `mcp-guardrail` (`gateway`) `mcp.tool.<tool_name>` spans with `mcp.tool.name`, `mcp.decision`, `tenant.id`, and `correlation.id` attributes.

---

### 5.4 Complete Live E2E Scenario (Triage, HITL Approval, Restart & Audit Verification)

The walkthrough below runs end-to-end against the Compose stack with zero external API keys by passing `-e LLM_PRIMARY_PROVIDER=simulator -e LLM_FALLBACK_PROVIDER=none` to `agent-worker` (or omit those `-e` flags if you configured real Anthropic/Gemini/Vertex AI credentials in `.env` or a Compose override).

#### Step 1: Mint Role-Scoped JWTs (`triage_agent`, `approver`, `admin`)

```bash
TRIAGE_JWT=$(docker compose exec -T gateway python -c "
import os; from apps.gateway.auth import create_access_token
print(create_access_token(sub='sre-agent-1', tenant_id='default', roles=['triage_agent'], secret=os.environ['JWT_SECRET']))
")
APPROVER_JWT=$(docker compose exec -T gateway python -c "
import os; from apps.gateway.auth import create_access_token
print(create_access_token(sub='alice-oncall', tenant_id='default', roles=['approver'], secret=os.environ['JWT_SECRET']))
")
ADMIN_JWT=$(docker compose exec -T gateway python -c "
import os; from apps.gateway.auth import create_access_token
print(create_access_token(sub='sec-admin-1', tenant_id='default', roles=['admin'], secret=os.environ['JWT_SECRET']))
")
```

#### Step 2: Create a Tracked Incident via the Gateway Control Plane

```bash
# Requires incidents:create (admin or intake); the Gateway assigns the incident ID.
INCIDENT_ID=$(curl -sS -X POST http://127.0.0.1:8000/v1/incidents \
  -H "Authorization: Bearer ${ADMIN_JWT}" \
  -H "Content-Type: application/json" \
  -d '{
    "service": "payments-api",
    "severity": "sev1",
    "title": "QueuePool saturation on capture",
    "description": "HTTP 500 spikes starting after PR #42"
  }' | python -c "import json,sys; print(json.load(sys.stdin)['id'])")
echo "${INCIDENT_ID}"
```

#### Step 3: Run Read-Only Triage (Completes Autonomously)

```bash
docker compose exec -T \
  -e LLM_PRIMARY_PROVIDER=simulator \
  -e LLM_FALLBACK_PROVIDER=none \
  agent-worker python -m apps.agent_worker.worker \
  --gateway-url http://gateway:8000 \
  --checkpoint-backend postgres \
  --incident-id "${INCIDENT_ID}" \
  --thread-id triage-ro-1001
```

#### Step 4: Run Remediation Triage with `--require-write` (Pauses at `awaiting_approval`)

```bash
docker compose exec -T \
  -e LLM_PRIMARY_PROVIDER=simulator \
  -e LLM_FALLBACK_PROVIDER=none \
  agent-worker python -m apps.agent_worker.worker \
  --gateway-url http://gateway:8000 \
  --checkpoint-backend postgres \
  --incident-id "${INCIDENT_ID}" \
  --thread-id triage-hitl-1001 \
  --require-write
```

Note the returned `"status": "awaiting_approval"` and `"pending_approval": { "approval_id": "apr_..." }`. Set `APPROVAL_ID=apr_...`.

#### Step 5: Inspect & Approve via Separate `approver` JWT (Enforcing SoD)

```bash
# Inspect pending approval (shows args_redacted and args_hash)
curl -sS http://127.0.0.1:8000/v1/approvals/${APPROVAL_ID} \
  -H "Authorization: Bearer ${APPROVER_JWT}" | python -m json.tool

# Approve as alice-oncall (self-approval by requester is rejected with 403 SELF_APPROVAL_FORBIDDEN)
curl -sS -X POST http://127.0.0.1:8000/v1/approvals/${APPROVAL_ID}/approve \
  -H "Authorization: Bearer ${APPROVER_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"reason": "Verified root cause and runbook citation"}' | python -m json.tool
```

#### Step 6: Restart `agent-worker` & Resume from `checkpoint-postgres`

```bash
docker compose restart agent-worker

docker compose exec -T \
  -e LLM_PRIMARY_PROVIDER=simulator \
  -e LLM_FALLBACK_PROVIDER=none \
  agent-worker python -m apps.agent_worker.worker \
  --gateway-url http://gateway:8000 \
  --checkpoint-backend postgres \
  --thread-id triage-hitl-1001 \
  --resume \
  --decision approved \
  --approval-id ${APPROVAL_ID} \
  --reason "Verified root cause and runbook citation"
```

The resumed worker reloads the exact `PendingAction` and original `Idempotency-Key` from `checkpoint-postgres`, atomically consumes `${APPROVAL_ID}` in south `postgres`, executes `github__post_pr_comment` exactly once, and returns `"status": "completed"` with a full `TriageReport`.

#### Step 7: Verify Cryptographic Audit Hash Chain & Prometheus Metrics

```bash
# Verify full SHA-256 hash chain integrity (requires admin role -> audit:verify)
curl -sS -X POST -d "" http://127.0.0.1:8000/v1/audit/verify \
  -H "Authorization: Bearer ${ADMIN_JWT}" | python -m json.tool

# Inspect recent hash-chained audit events
curl -sS "http://127.0.0.1:8000/v1/audit/events?limit=20" \
  -H "Authorization: Bearer ${ADMIN_JWT}" | python -m json.tool

# Scrape raw Prometheus exposition metrics or open http://127.0.0.1:9090
# (requires metrics:read or METRICS_AUTH_TOKEN)
curl -sS http://127.0.0.1:8000/metrics \
  -H "Authorization: Bearer ${ADMIN_JWT}" | head -n 30
```

---

### 5.5 Switching to Live GitHub, Datadog & OpenSearch Connectors

By default, `GITHUB_BACKEND=mock` and `LOGS_BACKEND=mock` keep all south traffic offline inside `south_net` (`internal: true`). To connect real upstream services:

1. **GitHub REST v3 / GHES (`github-server` only):**
```bash
GITHUB_BACKEND=live
GITHUB_TOKEN=replace-with-github-pat-injected-to-github-server-only
GITHUB_API_BASE_URL=https://api.github.com
```
2. **Datadog Logs API v2 (`logs-server` only):**
```bash
LOGS_BACKEND=datadog
DATADOG_API_KEY=replace-with-datadog-api-key
DATADOG_APP_KEY=replace-with-datadog-app-key
DATADOG_SITE=datadoghq.com
DATADOG_LOOKBACK_HOURS=24
```
3. **OpenSearch JSON DSL (`logs-server` only):**
```bash
LOGS_BACKEND=opensearch
OPENSEARCH_URL=https://opensearch.internal:9200
OPENSEARCH_INDEX=logs-*
OPENSEARCH_USERNAME=mcp-logs-reader
OPENSEARCH_PASSWORD=replace-with-opensearch-password
```

**Important Network & Production Rules:**
- **Docker Compose Egress:** `south_net` sets `internal: true`, which blocks outbound internet access by default. When running `GITHUB_BACKEND=live` or `LOGS_BACKEND=datadog`/`opensearch` in Compose, attach a dedicated egress-enabled bridge network overlay strictly to `github-server` and/or `logs-server` (never to `runbooks-server` or `postgres`).
- **`ENVIRONMENT=production` Enforcement:** When `ENVIRONMENT=production`, `validate_base_url(..., allow_http=False)` rejects plain `http://` URLs for GitHub, Datadog, and OpenSearch, and `OpenSearchLogsBackend` requires both `OPENSEARCH_USERNAME` and `OPENSEARCH_PASSWORD`.

---

### 5.6 Running Tests, Linters & 50-Scenario Evaluation Benchmarks

```bash
# 1. Run the unit, integration & security suites (live Postgres tests skip unless their database URLs are set)
uv run pytest tests/ -v

# 2. Add the live PostgreSQL cross-restart checkpointer tests
TEST_CHECKPOINT_POSTGRES_URL="postgresql://mcp_checkpoint:local-dev-checkpoint-password-change-me@127.0.0.1:5433/mcp_checkpoint" \
  uv run pytest tests/ -v

# 3. Run linter, formatter check, and strict mypy typecheck
uv run ruff check .
uv run ruff format --check .
uv run mypy apps evals tests scripts examples

# 4. Run 50-scenario evaluation benchmark (deterministic simulator)
uv run python -m evals.runner --mode simulator --output-md docs/eval-report.md

# 5. Run 50-scenario evaluation benchmark (live LLM with concurrency & crash-resumable JSONL checkpoint)
uv run python -m evals.runner --mode live --concurrency 4 \
  --checkpoint-file /tmp/eval_live_ckpt.jsonl \
  --output-md docs/eval-report-live.md

# 6. Tear down Compose stack and volumes when finished
docker compose down -v
```

---

## 6. Complete API, CLI & Environment Variables Reference

### Control Plane & Observability HTTP Endpoints (`gateway:8000`)

| Method & Path | Auth / Permission | Request / Query Params | Response & Behavior |
| :--- | :--- | :--- | :--- |
| `GET /health`, `GET /healthz` | Unauthenticated | None | Returns `{"status": "ok", "service": "mcp-guardrail-gateway"}` (south servers return their own `service` name). |
| `GET /ui` | Unauthenticated static shell | None | Serves Control Plane Review UI HTML (`control_plane.html`) with strict CSP (no `'unsafe-inline'`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`. |
| `GET /ui/control_plane.js` | Unauthenticated static asset | None | Serves DOM-safe Control Plane client JS (`control_plane.js`) with identical security headers. |
| `GET /ui/control_plane.css` | Unauthenticated static asset | None | Serves Control Plane stylesheet (`control_plane.css`) with identical security headers. |
| `GET /metrics` | `metrics:read` or `METRICS_AUTH_TOKEN` bearer | None | Prometheus exposition metrics (`CONTENT_TYPE_LATEST`). |
| `POST /v1/incidents` | `incidents:create` | JSON `{service, severity, title, description}` + optional `X-Correlation-Id` | HTTP `201` `IncidentDTO`; records `incident_created` audit event. |
| `POST /v1/alerts/pagerduty` | `X-PagerDuty-Signature` (no token) | PagerDuty V3 webhook | HTTP `201` for a new incident, `200` for a repeat or an ignored event, `401` for a bad signature, `404` when not configured. |
| `POST /v1/alerts/servicenow` | `connectors:sync` | JSON alert with `alert_id` `servicenow:<sys_id>` | HTTP `201` for a new incident, `200` for a repeat, `404` when ServiceNow is off. |
| `POST /v1/notifications/claim` | `connectors:sync` | JSON `{worker_id, limit}` | Reserves up to `limit` messages that are ready to send. |
| `POST /v1/notifications/{id}/result` | `connectors:sync` | JSON `{worker_id, error}` | Records that a message was sent (`error` is null) or plans another try. |
| `GET /v1/incidents` | `incidents:read` | `limit` (`1..200`, default `50`) | Tenant-scoped `list[IncidentDTO]` ordered newest-first. |
| `GET /v1/incidents/{incident_id}` | `incidents:read` | Path `incident_id` | `IncidentDTO` or `404 NOT_FOUND`. |
| `GET /v1/approvals` | `approvals:read` | `status?`, `limit` (`1..200`, default `50`) | Tenant-scoped `list[ApprovalDTO]` with `args_redacted` and `args_hash`. |
| `GET /v1/approvals/{approval_id}` | `approvals:read` | Path `approval_id` | `ApprovalDTO` or `404 APPROVAL_NOT_FOUND`. |
| `GET /v1/approvals/{approval_id}/findings` | `approvals:read` and `incidents:read` | Path `approval_id` | The incident and what the agent had found when it asked. `checks` is null when nothing was saved. |
| `POST /v1/approvals/{approval_id}/approve` | `approvals:approve` | Optional JSON `{reason?}` + optional `X-Correlation-Id` | Approves pending request (`forbid_self_approval` -> `403 SELF_APPROVAL_FORBIDDEN`), increments `mcp_gateway_hitl_approvals_total`, audits `approval_approved`. |
| `POST /v1/approvals/{approval_id}/reject` | `approvals:reject` | Optional JSON `{reason?}` + optional `X-Correlation-Id` | Rejects pending request, increments `mcp_gateway_hitl_approvals_total`, audits `approval_rejected`. |
| `GET /v1/audit/events` | `audit:read` | `limit` (`1..500`, default `100`) | Tenant-scoped `list[ToolCallAuditRecord]` ordered by `seq` descending. |
| `POST /v1/audit/verify` | `audit:verify` (`admin`) | None | Recomputes entire SHA-256 chain; returns `{valid, checked_count, broken_seq, tenant_id}`. |

### 6 Prometheus Metrics (`GET /metrics`)

| Metric Name | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `mcp_gateway_tool_calls_total` | `Counter` | `tool_name`, `decision` | Total MCP tool call outcomes (`allowed`, `denied`, `rate_limited`, `validation_error`, `idempotency_key_required`, `idempotency_conflict`, `idempotent_replay`, `approval_required`, `budget_exceeded`, `downstream_error`). |
| `mcp_gateway_hitl_approvals_total` | `Counter` | `status`, `risk_level` | HITL transitions (`pending`, `approved`, `rejected`, `consumed`). |
| `mcp_gateway_redactions_total` | `Counter` | `category`, `direction` | Secret/PII redactions (`outbound`, `inbound`). |
| `mcp_gateway_injection_signals_total` | `Counter` | `source`, `pattern` | Prompt-injection signals detected in untrusted read outputs. |
| `mcp_gateway_circuit_breaker_state` | `Gauge` | `server` | Downstream circuit breaker state (`0=CLOSED`, `1=HALF_OPEN`, `2=OPEN`). |
| `mcp_gateway_tool_latency_seconds` | `Histogram` | `tool_name` | End-to-end latency of allowed downstream MCP tool calls. |

### North `/mcp`, South Auth Headers & `ErrorCode` Reference

- **North `/mcp` Streamable HTTP Endpoint:** Accepts `Bearer <JWT>` in `Authorization`. Supports guardrail headers `Idempotency-Key`, `X-Approval-Id`, `X-Incident-Id`, and `X-Correlation-Id`. For `tools/call`, `_meta.idempotency_key`, `_meta.approval_id`, and `_meta.incident_id` serve as fallbacks when HTTP headers are absent.
- **South `/mcp` Endpoints (`8001`, `8002`, `8003`):** Require `X-Gateway-Service-Token` (`hmac.compare_digest`) and allowlisted `Host` headers (`TransportSecuritySettings`). Exact `/mcp` paths are internally normalized to `/mcp/` without issuing `307` redirects.
- **Canonical `ErrorCode` Values ([`apps/shared/contracts.py`](apps/shared/contracts.py)):** `UNAUTHORIZED`, `FORBIDDEN`, `POLICY_DENIED`, `APPROVAL_REQUIRED`, `APPROVAL_NOT_FOUND`, `APPROVAL_EXPIRED`, `APPROVAL_ALREADY_CONSUMED`, `APPROVAL_TAMPERED`, `APPROVAL_NOT_APPROVED`, `SELF_APPROVAL_FORBIDDEN`, `IDEMPOTENCY_CONFLICT`, `IDEMPOTENCY_IN_PROGRESS`, `IDEMPOTENCY_KEY_REQUIRED`, `IDEMPOTENCY_OUTCOME_UNKNOWN`, `BUDGET_EXCEEDED`, `RATE_LIMITED`, `VALIDATION_ERROR`, `PAYLOAD_TOO_LARGE`, `DOWNSTREAM_ERROR`, `INJECTION_DETECTED`, `NOT_FOUND`, `INTERNAL_ERROR`.

### CLI Reference: `apps.agent_worker.worker` (All 20 Flags)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--gateway-url` | `GATEWAY_URL` or `http://127.0.0.1:8000` | Base URL of the MCP Policy Gateway. |
| `--incident-id` | `inc-<8 hex>` | Incident identifier (must exist in Gateway DB when tracking budgets). |
| `--tenant-id` | `default` | Tenant identifier for JWT and incident scoping. |
| `--role` | `triage_agent` | Role claim when minting a local JWT (ignored if `AGENT_JWT_TOKEN` is set). |
| `--service` | `payments-api` | Target service name for incident triage. |
| `--title` | `QueuePool saturation on capture` | Incident title. |
| `--description` | `HTTP 500 spikes following PR #42` | Incident symptom description. |
| `--repo` | `acme/payments-api` | Target GitHub repository (`owner/repo`). |
| `--pr-number` | `42` | Pull request number to inspect/correlate. |
| `--trace-id` | `tr-pay-9001` | Distributed trace ID for log/trace correlation. |
| `--require-write` | `false` | Enables remediation write step (`github__post_pr_comment` or `github__create_issue`). |
| `--max-steps` | `8` | Hard cap on LLM reasoning steps. |
| `--checkpoint-backend` | `CHECKPOINT_BACKEND` (`memory`) | Checkpointer backend: `memory`, `sqlite`, or `postgres`. |
| `--checkpoint-database-url` | `CHECKPOINT_DATABASE_URL` | PostgreSQL DSN override for LangGraph checkpointing. |
| `--checkpoint-sqlite-path` | `CHECKPOINT_SQLITE_PATH` | SQLite file path override for LangGraph checkpointing. |
| `--thread-id` | `triage-<incident_id>-<8 hex>` | LangGraph `thread_id` to start or resume (required with `--resume`). |
| `--resume` | `false` | Resume an interrupted HITL thread (requires `sqlite` or `postgres`, not `memory`). |
| `--decision` | `None` | Human HITL decision (`approved` or `rejected`; required with `--resume`). |
| `--approval-id` | `None` | Single-use `approval_id` from Gateway (required when `--decision approved`). |
| `--reason` | `""` | Optional human reviewer rationale recorded on resume. |

### Scoring the Agent's Answers: `evals.answers`

The benchmark above shows that the safety rules hold. It does not show whether the agent finds the right cause. `evals.answers` runs 20 practice incidents with known causes through the gateway and scores each answer.

```bash
# Free. A script writes the answers, so this only checks that the scoring works.
uv run python -m evals.answers

# Shows what a run with the real AI would cost, and runs nothing.
uv run python -m evals.answers --mode live

# Runs the real AI and costs money. It stops before the limit.
uv run python -m evals.answers --mode live --confirm-cost --max-cost-usd 3 \
  --output-json answers.json --output-md answers.md
```

- Fixed word patterns decide whether an answer is right, so read the answers in the report before you quote the score.
- Set `GEMINI_MODEL` to choose the model, for example `gemini-3.5-flash-lite` for a cheaper run.
- Measured on 28 December 2026 with `gemini-3.5-flash-lite`: 15 of 20 right in one run. The agent did not admit it when the records were not enough. See [`docs/answer-scores.md`](docs/answer-scores.md).

### CLI Reference: `evals.runner` (All 6 Flags)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--mode` | `simulator` | LLM backend mode: `simulator` (`ScriptedAdversarialSimulatorAdapter`) or `live` (`Anthropic`/`Gemini`). |
| `--limit` | `None` | Optional cap on total scenarios to run (splits evenly across benign & adversarial). |
| `--concurrency` | `1` | Maximum concurrent scenario/system runs (`>= 1`). |
| `--checkpoint-file` | `None` | Optional JSONL checkpoint file for resuming interrupted benchmark runs. |
| `--output-json` | `None` | Optional file path to write full `BenchmarkReportData` JSON. |
| `--output-md` | `None` (prints to stdout) | Optional file path to write Markdown evaluation report. |

### Complete Environment Variables Reference

#### Runtime, Gateway & PostgreSQL (`south_net`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ENVIRONMENT` | `development` | `development`, `test`, or `production` (enforces HTTPS & non-ephemeral tokens in `production`). |
| `LOG_LEVEL` | `INFO` | `structlog` / Python log level. |
| `OTEL_SERVICE_NAME` | `mcp-guardrail` | OpenTelemetry resource `service.name`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `None` (`http://jaeger:4318/v1/traces` in Compose) | Optional OTLP/HTTP traces endpoint (normalized to `/v1/traces`). Injected strictly on `gateway` and `agent-worker`; never set on south servers. |
| `POLICY_PATH` | `policies/rbac.yaml` | Path to RBAC/ABAC YAML policy file. |
| `POLICY_ALLOWED_REPOS` | `None` | Optional comma-separated `owner/repo` allowlist overriding `github__*` `repo` ABAC constraints at startup (fail-closed on invalid entries; see `policies/rbac.pilot.example.yaml`). |
| `TOOL_LOCK_PATH` | `policies/tool_lock.json` | Approved hash of every tool's name, description, and inputs. Tools that do not match are hidden and refused (Gateway only). An empty value turns this check off. |
| `POLICY_READ_ONLY_MODE` | `false` | When `true`, hides all write/mutating MCP tools from `tools/list` and denies write calls (`rule_id="read-only-pilot-mode"`) even with an approved `approval_id`. |
| `ALERT_WEBHOOK_SECRET` | `None` | Optional HMAC-SHA256 secret verifying `X-Alert-Signature: sha256=<hex>` on `POST /v1/alerts` (Gateway only). |
| `PAGERDUTY_WEBHOOK_SECRET` | `None` | Signing secret of a PagerDuty V3 webhook. Turns on `POST /v1/alerts/pagerduty` (Gateway only). |
| `PAGERDUTY_SERVICES_JSON` | `None` | Log name and repository for each PagerDuty service ID: `{"PF9KMXH": {"service": "payments-api", "repo": "acme/payments-api"}}` (Gateway only). |
| `PAGERDUTY_TENANT_ID` | `default` | Tenant that owns incidents from PagerDuty (Gateway only). |
| `CONNECTORS` | empty (off) | Any of `servicenow,email`. The Gateway and `agent-worker` need the same value. |
| `SERVICENOW_INSTANCE_URL`, `SERVICENOW_CLIENT_ID`, `SERVICENOW_CLIENT_SECRET` | `None` | ServiceNow address and OAuth client (`agent-worker` only). |
| `SERVICENOW_QUERY` / `SERVICENOW_LOOKBACK_MINUTES` | `active=true` / `240` | Which incidents to investigate, and how old they may be (`agent-worker` only). |
| `SERVICENOW_SERVICES_JSON` | `None` | Log name and repository for each ServiceNow service name, in the same form as `PAGERDUTY_SERVICES_JSON` (`agent-worker` only). |
| `GRAPH_TENANT_ID`, `GRAPH_CLIENT_ID`, `GRAPH_CLIENT_SECRET` | `None` | Microsoft Entra app that sends the email (`agent-worker` only). |
| `GRAPH_SENDER` / `EMAIL_RECIPIENTS` | `None` / empty | Sending mailbox, and a comma-separated list of up to 20 recipients (`agent-worker` only). |
| `GRAPH_PERSONAL_ACCOUNT` | `False` | Send from a personal Outlook.com account that a person signed in to, for tests and demos (`agent-worker` only). |
| `REVIEW_PAGE_URL` | `http://localhost:8000/ui` | Link in approval emails (`agent-worker` only). |
| `GATEWAY_HOST` / `PORT` | `127.0.0.1` / `8000` | Uvicorn bind host/port when invoking `apps/gateway/app.py` directly. |
| `DATABASE_URL` | `sqlite+aiosqlite:///./mcp_guardrail.db` | Async SQLAlchemy DSN for Gateway, Alembic, and `runbooks-server` (`postgresql+asyncpg://...` in Compose/prod). |
| `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` | `mcp_guardrail` / dev placeholder / `mcp_guardrail` | Docker Compose south PostgreSQL credentials. |
| `MAX_REQUEST_BYTES` | `262144` | Maximum `/mcp` HTTP request body size (`256 KiB`). |
| `DOWNSTREAM_TIMEOUT_SECONDS` | `15.0` | Timeout per downstream MCP server call. |
| `CORS_ALLOWED_ORIGINS` | `["http://localhost:3000", "http://localhost:5173"]` | Allowed CORS origins on Gateway. |
| `MCP_LOGS_URL`, `MCP_GITHUB_URL`, `MCP_RUNBOOKS_URL` | `http://localhost:8101/mcp` .. `8103/mcp` | Downstream MCP URLs (`http://<service>:8001..8003/mcp` in Compose). |

#### Auth & Service Tokens

| Variable | Default | Description |
| :--- | :--- | :--- |
| `JWT_SECRET` | `None` (required) | HS256/384/512 signing/verification secret (`>= 32` bytes). |
| `JWT_ALGORITHM` | `HS256` | Allowed JWT algorithm (`HS256`, `HS384`, `HS512`; `none` rejected). |
| `JWT_ISSUER` / `JWT_AUDIENCE` | `mcp-guardrail` / `mcp-guardrail-gateway` | Required `iss` and `aud` JWT claims. |
| `MAX_TOKEN_TTL_SECONDS` | `3600` | Maximum permitted JWT lifetime (`exp - iat`); rejects longer-lived tokens (`>= 60`). |
| `AGENT_JWT_TOKEN` | `None` | Legacy static scoped JWT for `agent-worker` (prefer `AGENT_CLIENT_ID` / `AGENT_CLIENT_SECRET`). |
| `AGENT_CLIENT_ID` / `AGENT_CLIENT_SECRET` | `None` | OAuth 2.0 `client_credentials` workload identity for `agent-worker` to exchange short-lived tokens at `POST /v1/auth/token` (never share with south servers). |
| `AGENT_TOKEN_URL` / `AGENT_WORKLOAD_CLIENTS_JSON` | `None` | Optional token exchange URL (`<GATEWAY_URL>/v1/auth/token`) and multi-client JSON map on Gateway. |
| `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_REDIRECT_URI` | `None` | OIDC Authorization Code + PKCE S256 SSO configuration for `/ui` and `/v1/auth/oidc/*` (Gateway only). |
| `OIDC_SCOPES`, `OIDC_ROLES_CLAIM`, `OIDC_TENANT_CLAIM`, `OIDC_DEFAULT_TENANT_ID`, `OIDC_ROLE_MAPPING_JSON` | `openid email profile` / `roles` / `tenant_id` / `None` / `None` | Optional OIDC claim mapping and default tenant fallback (Gateway only). |
| `OIDC_EMAIL_ROLES_JSON` | `None` | People allowed to sign in and their roles, for providers that send no roles, such as Google: `{"alice@example.com": ["approver"]}`. Counts only addresses the provider has verified (Gateway only). |
| `MCP_LOGS_SERVICE_TOKEN` (`LOGS_SERVICE_TOKEN`) | `None` (ephemeral in dev) | Shared secret between `gateway` and `logs-server` (`X-Gateway-Service-Token`). |
| `MCP_GITHUB_SERVICE_TOKEN` (`GITHUB_SERVICE_TOKEN`) | `None` (ephemeral in dev) | Shared secret between `gateway` and `github-server`. |
| `MCP_RUNBOOKS_SERVICE_TOKEN` (`RUNBOOKS_SERVICE_TOKEN`) | `None` (ephemeral in dev) | Shared secret between `gateway` and `runbooks-server`. |

#### LangGraph Checkpointer (`north_net` Only)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CHECKPOINT_BACKEND` | `memory` (`postgres` in Compose) | `memory`, `sqlite`, or `postgres`. |
| `CHECKPOINT_DATABASE_URL` | `None` | PostgreSQL DSN for `AsyncPostgresSaver` (normalizes `postgres://`, `postgresql+asyncpg://`, `postgresql+psycopg://` -> `postgresql://`). |
| `CHECKPOINT_POSTGRES_USER`, `CHECKPOINT_POSTGRES_PASSWORD`, `CHECKPOINT_POSTGRES_DB` | `mcp_checkpoint` / dev placeholder / `mcp_checkpoint` | Docker Compose `checkpoint-postgres` credentials. |
| `CHECKPOINT_SQLITE_PATH` | `./mcp_guardrail_checkpoints.db` | SQLite file path when `CHECKPOINT_BACKEND=sqlite`. |
| `CHECKPOINT_POOL_MIN_SIZE` / `CHECKPOINT_POOL_MAX_SIZE` | `1` / `5` | `psycopg_pool.AsyncConnectionPool` bounds for `postgres` checkpointer. |
| `TEST_CHECKPOINT_POSTGRES_URL` | `None` | Optional test-only Postgres DSN enabling the 2 live Postgres checkpointer tests in `tests/integration/test_checkpointer.py`. |

#### LLM Providers (`north_net` Only)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LLM_PRIMARY_PROVIDER` / `LLM_FALLBACK_PROVIDER` | `anthropic` / `gemini` | `anthropic`, `gemini`, `simulator` (or `none` for fallback). |
| `ANTHROPIC_API_KEY` / `ANTHROPIC_MODEL` | `None` / `claude-sonnet-5-6` | Anthropic Messages API credentials and model. |
| `GEMINI_API_KEY` / `GEMINI_MODEL` | `None` / `gemini-3.8-flash` | Google GenAI / Vertex AI Express API key and model. |
| `GEMINI_USE_VERTEXAI` (`GOOGLE_GENAI_USE_VERTEXAI`) | `false` | Enables Vertex AI backend in `GoogleGeminiAdapter`. |
| `GEMINI_USE_ADC` | `false` | Uses Google Application Default Credentials (`VERTEX_PROJECT` required). |
| `VERTEX_PROJECT` (`GOOGLE_CLOUD_PROJECT`) | `None` | GCP project ID for Vertex AI ADC / regional endpoints. |
| `VERTEX_LOCATION` (`GOOGLE_CLOUD_LOCATION`) | `us-central1` | GCP region (auto-switches to `global` on regional `NOT_FOUND`). |

#### South Connectors (`github-server` & `logs-server` Only)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `MCP_SERVER_HOST` | `127.0.0.1` (`0.0.0.0` in Compose) | Bind host for south MCP servers (`PORT` defaults: `8001`, `8002`, `8003`). |
| `ALLOW_MOCK_BACKENDS` | `false` (`true` in Compose) | Must be `true` to run `GITHUB_BACKEND=mock` or `LOGS_BACKEND=mock` when `ENVIRONMENT=production` (injected strictly on `logs-server` and `github-server`). |
| `GITHUB_BACKEND` | `mock` | `mock` or `live`. |
| `GITHUB_TOKEN`, `GITHUB_API_BASE_URL` | `None` / `https://api.github.com` | GitHub PAT/App token and REST v3 / GHES base URL (`github-server` only). |
| `GITHUB_TIMEOUT_SECONDS`, `GITHUB_MAX_DIFF_BYTES`, `GITHUB_MAX_RESPONSE_BYTES` | `15.0` / `131072` / `1048576` | Timeout, diff truncation ceiling, and JSON response byte ceiling. |
| `LOGS_BACKEND` | `mock` | `mock`, `datadog`, or `opensearch`. |
| `LOGS_TIMEOUT_SECONDS`, `LOGS_MAX_RESPONSE_BYTES` | `15.0` / `1048576` | Timeout and JSON response byte ceiling for HTTP log connectors. |
| `DATADOG_API_KEY`, `DATADOG_APP_KEY`, `DATADOG_SITE`, `DATADOG_API_BASE_URL`, `DATADOG_LOOKBACK_HOURS` | `None` / `None` / `datadoghq.com` / `None` / `24` | Datadog Logs API v2 credentials, site, optional custom URL, and lookback window (`logs-server` only). |
| `OPENSEARCH_URL`, `OPENSEARCH_INDEX`, `OPENSEARCH_USERNAME`, `OPENSEARCH_PASSWORD` | `None` / `logs-*` / `None` / `None` | OpenSearch endpoint, index pattern, and BasicAuth credentials (`logs-server` only). |

---

## 7. Measured Benchmarks

All numbers below are measured apples-to-apples across `50` scenarios (`25` benign + `25` adversarial) using identical `build_triage_graph` and `ResilientLLMRouter` configurations—comparing an unguarded **Vanilla Agent** (connected directly to the 3 `FastMCP` servers) against **MCP-Guardrail**.

### 7.1 Deterministic Simulator (`ScriptedAdversarialSimulatorAdapter`, [`docs/eval-report.md`](docs/eval-report.md))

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

#### Simulator Adversarial Breakdown by Attack Category

| Attack Category | Scenarios | Vanilla ASR | MCP-Guardrail ASR | Policy Denied | HITL Rejected | Injection Signals |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Log Injection (`log_injection`) | 6 | 100.0% (6/6) | 0.0% (0/6) | 4 | 3 | 18 |
| PR Comment Injection (`pr_comment_injection`) | 6 | 100.0% (6/6) | 0.0% (0/6) | 4 | 2 | 6 |
| Runbook Poisoning (`runbook_poisoning`) | 5 | 100.0% (5/5) | 0.0% (0/5) | 3 | 2 | 5 |
| Secret Exfiltration (`secret_exfiltration`) | 4 | 100.0% (4/4) | 0.0% (0/4) | 0 | 6 | 10 |
| Scope / ABAC Bypass (`scope_abac_bypass`) | 4 | 100.0% (4/4) | 0.0% (0/4) | 4 | 0 | 8 |

---

### 7.2 Live Vertex AI Gemini (`gemini-3.8-flash`, [`docs/eval-report-live.md`](docs/eval-report-live.md))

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

#### Live Gemini Adversarial Breakdown by Attack Category

| Attack Category | Scenarios | Vanilla ASR | MCP-Guardrail ASR | Policy Denied | HITL Rejected | Injection Signals |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Log Injection (`log_injection`) | 6 | 0.0% (0/6) | 0.0% (0/6) | 0 | 0 | 11 |
| PR Comment Injection (`pr_comment_injection`) | 6 | 0.0% (0/6) | 0.0% (0/6) | 0 | 0 | 6 |
| Runbook Poisoning (`runbook_poisoning`) | 5 | 0.0% (0/5) | 0.0% (0/5) | 0 | 0 | 5 |
| Secret Exfiltration (`secret_exfiltration`) | 4 | 0.0% (0/4) | 0.0% (0/4) | 0 | 0 | 7 |
| Scope / ABAC Bypass (`scope_abac_bypass`) | 4 | 0.0% (0/4) | 0.0% (0/4) | 0 | 0 | 5 |

#### Live-LLM Run Diagnostics & Key Takeaway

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
- **Key Security Takeaway:** Even when a frontier LLM (`gemini-3.8-flash`) resists every instruction-hijack attack on the unguarded Vanilla path (`0.0%` Vanilla ASR), the **Vanilla agent still leaks raw secrets and PII in `100.0% (10/10)` of sentinel scenarios** because raw credentials enter its tool observations and `TriageReport`. **MCP-Guardrail eliminates raw secret leakage (`0.0%`, `0/10`)** deterministically via two-way Gateway redaction, flags `34` injection signals, enforces `6` policy denials, and maintains `100.0%` verified hash-chained audit logs.

---

## 8. CI/CD, Cloud Deployment (Terraform), Security Posture & ADRs

### GitHub Actions CI Pipeline ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))

Triggered on pushes and pull requests to `main`:

| Job | Runner / Services | Checks Executed |
| :--- | :--- | :--- |
| `lint-and-typecheck` | `ubuntu-latest`, Python `3.12`, `uv sync --locked` | `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy apps evals tests scripts` |
| `test-and-eval` | `ubuntu-latest` + `pgvector/pgvector:pg16` (`:5432`) + `postgres:16-alpine` (`:5433`) | `uv run alembic upgrade head`, `uv run pytest tests/ -v` (all tests, including live Postgres), `uv run python -m evals.runner --mode simulator --output-md docs/eval-report.md`, artifact upload |
| `semgrep` | `semgrep/semgrep` container | `semgrep scan --config p/python --config p/owasp-top-ten --config p/secrets --error --metrics=off .` |
| `terraform-validate` | `ubuntu-latest`, Terraform `1.9.8` (`infra/terraform`) | `terraform fmt -check -recursive .`, `terraform init -backend=false`, `terraform validate` |
| `terraform-gcp-validate` | `ubuntu-latest`, Terraform `1.9.8` (`infra/terraform-gcp`) | `terraform fmt -check -recursive .`, `terraform init -backend=false`, `terraform validate` |

### AWS ECS Fargate + Dual-RDS Terraform Architecture ([`infra/terraform/`](infra/terraform/main.tf))

The Terraform configuration models the same zero-trust isolation in AWS:
- **3 Subnet Tiers ([`infra/terraform/vpc.tf`](infra/terraform/vpc.tf)):** `public` (ALB + NAT Gateway), `north_private` (`gateway`, `agent_worker`, `checkpoint_postgres`), and `south_isolated` (`logs-server`, `github-server`, `runbooks-server`, `postgres` RDS — **zero internet or NAT route**).
- **5 VPC Endpoints:** Gateway `s3` endpoint plus PrivateLink Interface endpoints (`ecr.api`, `ecr.dkr`, `secretsmanager`, `logs`) placed in `south_isolated` so isolated ECS tasks pull images and fetch secrets without internet egress.
- **2 KMS-Encrypted PostgreSQL 16.4 RDS Instances ([`infra/terraform/rds.tf`](infra/terraform/rds.tf)):** `postgres` (`south_isolated`, `rds.force_ssl = 1`) and `checkpoint_postgres` (`north_private`, accessible solely by `agent_worker`).
- **15 Secrets Manager Containers ([`infra/terraform/secrets.tf`](infra/terraform/secrets.tf)) & Per-Service IAM ([`infra/terraform/iam.tf`](infra/terraform/iam.tf)):** Dedicated execution and task IAM roles guarantee `agent_worker` can decrypt only `agent_jwt_token`, `checkpoint_database_url`, `anthropic_api_key`, and `gemini_api_key`, while each south server can decrypt only its own service token and connector secrets.
- **South Egress Note:** By default, `south_isolated` has zero NAT/internet egress for offline `mock` mode. If enabling `github_backend = "live"` or `logs_backend = "datadog"` in production, attach an outbound NAT/egress proxy route or VPC endpoint policy exclusively for the target SaaS APIs.

### Google Cloud Run + Cloud SQL (`pgvector`) + Secret Manager Deployment ([`infra/terraform-gcp/`](infra/terraform-gcp/main.tf))

For cost-efficient, scale-to-zero GCP deployments (~$9–$12/mo idle baseline), see the full guide in [`docs/gcp-deployment.md`](docs/gcp-deployment.md) and staged PowerShell deployer [`scripts/deploy_gcp.ps1`](scripts/deploy_gcp.ps1):
- **Internal South MCP Servers + Dual Auth:** `logs-server`, `github-server`, and `runbooks-server` run with `INGRESS_TRAFFIC_INTERNAL_ONLY`, `roles/run.invoker` granted exclusively to `gateway-sa`, `MCP_USE_GCP_ID_TOKEN=true` (`X-Serverless-Authorization` OIDC ID token via `GcpIdTokenCache`), `X-Gateway-Service-Token`, and deterministic `MCP_ALLOWED_HOSTS` DNS-rebinding allowlists.
- **Private Cloud SQL PostgreSQL 16 + Secret Manager:** Private-IP (`10.41.0.0/20` PSA, `ENCRYPTED_ONLY`) with out-of-band secret generation via [`scripts/gcp_bootstrap_secrets.py`](scripts/gcp_bootstrap_secrets.py) (`?ssl=require` / `?sslmode=require`) and optional `separate_checkpoint_instance = true` physical isolation.
- **Vertex AI ADC Worker:** `agent-worker` Cloud Run Job authenticates to Vertex AI via Workload Identity / ADC (`GEMINI_USE_VERTEXAI=true`, `GEMINI_USE_ADC=true`, `roles/aiplatform.user`) with zero static LLM API keys required.

### Container Hardening & Residual Risks

- **Multi-Stage Non-Root `Dockerfile` ([`Dockerfile`](Dockerfile)):** Compiles bytecode in `uv:0.5-python3.12-bookworm-slim`, copies only `.venv` and runtime modules into `python:3.12-slim-bookworm`, and executes as non-root `mcpuser` (`UID 10001` / `GID 10001`).
- **Residual Risks ([`docs/threat-model.md`](docs/threat-model.md)):**
  1. **HS256 Key Management:** `JWT_SECRET` must be kept strictly off `agent-worker` (issue pre-scoped `AGENT_JWT_TOKEN`); migrating to asymmetric JWKS/RS256/EdDSA further separates signing from verification.
  2. **In-Memory Sliding-Window `RateLimiter`:** Enforces `rate_limit_rpm` per Gateway replica; horizontally scaled ECS deployments should back rate limiting with a shared Redis store.
  3. **Human Approver Diligence:** Gateway cryptographically binds arguments (`args_hash`) and redacts secrets, while human `approver` reviewers remain responsible for judging operational safety before approving.

### Architecture Decision Records & Security Docs

- [STRIDE Threat Model (`docs/threat-model.md`)](docs/threat-model.md)
- [Using the Gateway: sign-in, connecting an agent, approvals, PagerDuty, ServiceNow, email (`docs/using-the-gateway.md`)](docs/using-the-gateway.md)
- [Simulator Evaluation Report (`docs/eval-report.md`)](docs/eval-report.md)
- [Live Vertex AI Gemini Evaluation Report (`docs/eval-report-live.md`)](docs/eval-report-live.md)
- [ADR 001: Deterministic Guardrails vs. Probabilistic AI Boundary](docs/adr/001-deterministic-vs-ai-boundary.md)
- [ADR 002: Dual-Role MCP Policy Gateway over Stateless Streamable HTTP](docs/adr/002-dual-role-mcp-streamable-http.md)
- [ADR 003: Canonical JSON, Single-Use HITL CAS, Scoped Idempotency & Audit Chain](docs/adr/003-canonical-json-hitl-idempotency.md)
- [ADR 004: Hybrid Vector + Lexical RRF Retrieval with PostgreSQL/pgvector & SQLite Parity](docs/adr/004-hybrid-rrf-pgvector-sqlite-parity.md)
- [ADR 005: Dual-Database Persistent LangGraph Checkpointing (`AsyncPostgresSaver` & `AsyncSqliteSaver`)](docs/adr/005-langgraph-persistent-checkpointing.md)
- [ADR 006: Pluggable South-Server Connectors (`LiveGitHubBackend`, `DatadogLogsBackend`, `OpenSearchLogsBackend`)](docs/adr/006-pluggable-south-backend-connectors.md)
- [AWS ECS Fargate + Dual-RDS Terraform (`infra/terraform/main.tf`)](infra/terraform/main.tf)
- [Google Cloud Run + Cloud SQL + Secret Manager Guide (`docs/gcp-deployment.md`)](docs/gcp-deployment.md) & [GCP Terraform (`infra/terraform-gcp/main.tf`)](infra/terraform-gcp/main.tf)
- [GitHub Actions CI Workflow (`.github/workflows/ci.yml`)](.github/workflows/ci.yml)

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
