# `mcp-guardrail`

**Deterministic Security Gateway, Single-Use HITL Approval, and Guardrail Layer for MCP Tool Execution.**

`mcp-guardrail` places a zero-trust, deterministic policy gateway between autonomous AI agents (such as a LangGraph SRE incident triage worker) and internal MCP tool servers (observability logs, GitHub repositories, and SRE runbooks). Even when untrusted logs, PR comments, or poisoned runbooks attempt indirect prompt injection or secret exfiltration, every tool call is governed by hard non-AI security invariants.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph North["North Plane (north_net)"]
        Worker["agent-worker (LangGraph + ResilientLLMRouter)"]
        CheckpointDB["checkpoint-postgres (PostgreSQL 16 :5432)"]
        Operator["Operator / Approver / Admin"]
        Prom["Prometheus (:9090)"]
    end

    subgraph Bridge["Policy & Guardrail Bridge"]
        GW["MCP Policy Gateway (:8000)"]
    end

    subgraph South["South Plane (south_net internal: true)"]
        Logs["logs-server (:8001)"]
        GitHub["github-server (:8002)"]
        Runbooks["runbooks-server (:8003)"]
        DB["PostgreSQL 16 + pgvector (:5432)"]
    end

    Worker -- "Streamable HTTP /mcp (Bearer JWT)" --> GW
    Worker -- "LangGraph Checkpoints (AsyncPostgresSaver)" --> CheckpointDB
    Operator -- "REST /v1/* (Bearer JWT)" --> GW
    Prom -- "Scrape /metrics (15s)" --> GW
    GW -- "X-Gateway-Service-Token" --> Logs
    GW -- "X-Gateway-Service-Token" --> GitHub
    GW -- "X-Gateway-Service-Token" --> Runbooks
    GW -- "Approvals / Idempotency / Audit Chain / Budgets" --> DB
    Runbooks -- "Hybrid pgvector HNSW + GIN RRF" --> DB
```

### Core Capabilities
- **Dual-Role Stateless Streamable HTTP Gateway (`apps/gateway/`):** Exposes `/mcp` via `StreamableHTTPSessionManager(stateless=True)`, verifies strict HS256 JWTs (`JWTAuthenticator`), enforces `MAX_REQUEST_BYTES` (`262144` bytes), and routes namespaced `<server>__<tool>` calls to south MCP servers authenticated with `X-Gateway-Service-Token`.
- **Default-Deny RBAC & ABAC (`policies/rbac.yaml`, `apps/gateway/policy.py`):** Explicit deny-overrides semantics, hidden disallowed tools in `tools/list`, regex repo scoping (`^acme/(payments|checkout|auth)-[a-z0-9-]+$`), and numeric argument bounds (`limit <= 100`, `top_k <= 10`).
- **Cryptographic HITL Approvals & Separation of Duties (`apps/shared/canonical.py`, `ApprovalRepo`):** RFC-8785 canonical JSON + NFC + SHA-256 argument fingerprinting prevents TOCTOU tampering; atomic conditional `UPDATE` guarantees single-use approval consumption; database `CheckConstraint` (`ck_approvals_no_self_approve`) forbids self-approval.
- **Scoped Idempotency & Budgets (`IdempotencyRepo`, `BudgetRepo`):** Mandatory `Idempotency-Key` on write tools with replay/conflict detection, plus per-incident tool-call and LLM micro-USD budget caps.
- **Two-Way Secret/PII Redaction & Indirect Prompt-Injection Defense (`apps/shared/redaction.py`, `apps/shared/injection.py`):** Recursive redaction of cloud keys, tokens, JWTs, DB URLs, PEM keys, SSNs, Luhn credit cards, and emails (preserving RFC-1918 private IPs), plus delimiter neutralization (`[NEUTRALIZED_DELIMITER]`) and untrusted `_provenance` metadata wrapping.
- **Tamper-Evident Hash-Chained Audit Log (`AuditRepo`):** Per-tenant `AuditChainHead` serialized SHA-256 hash chain, PostgreSQL immutability trigger (`trg_audit_events_immutable`), and `POST /v1/audit/verify`.
- **Hybrid Runbook Retrieval (`RunbookRepo`):** PostgreSQL 16 `pgvector` HNSW cosine search + `tsvector` GIN `websearch_to_tsquery` fused via Reciprocal Rank Fusion (RRF), with full offline SQLite parity.
- **Pluggable South-Server Connectors (`GITHUB_BACKEND`, `LOGS_BACKEND`):** `github-server` supports `mock` (default) and `live` (GitHub REST v3 / GHES via `LiveGitHubBackend`); `logs-server` supports `mock` (default), `datadog` (Datadog Logs API v2 via `DatadogLogsBackend`), and `opensearch` (structured JSON DSL via `OpenSearchLogsBackend`). All live connectors enforce SSRF URL validation, `follow_redirects=False`, bounded streaming reads, scrubbed error mapping, and strict per-server secret isolation.
- **Resilient LangGraph Triage Agent (`apps/agent_worker/`):** Primary/fallback LLM router (`anthropic` / `gemini` + `ScriptedAdversarialSimulatorAdapter`) with `CircuitBreaker`, `max_steps=8` cap, `interrupt()` / `Command(resume=...)` HITL pause/resume, and isolated persistent checkpointing (`AsyncPostgresSaver` / `AsyncSqliteSaver` / `MemorySaver` via `open_checkpointer`).

---

## Quickstart

### 1. Local Development with `uv`

```bash
# Install dependencies (Python 3.12+)
uv sync

# Run full unit, integration, and security test suites (48 tests)
uv run pytest tests/ -v

# Run lint, format check, and strict mypy typecheck
uv run ruff check .
uv run ruff format --check .
uv run mypy apps evals tests

# Reproduce the 50-scenario adversarial vs. benign evaluation benchmark
uv run python -m evals.runner --mode simulator --output-md docs/eval-report.md
```

### 2. Full Isolated Stack with Docker Compose

```bash
cp .env.example .env
# Edit .env if you want to test live Anthropic/Gemini API keys

docker compose up --build -d
docker compose ps
```

Services started:
- `postgres` (`pgvector/pgvector:pg16`, `south_net` only)
- `migrate` (runs `alembic upgrade head`, `south_net` only)
- `logs-server` (`:8001`, `south_net` only)
- `github-server` (`:8002`, `south_net` only)
- `runbooks-server` (`:8003`, `south_net` only)
- `gateway` (`:8000` published to host, bridges `north_net` and `south_net`)
- `checkpoint-postgres` (`postgres:16-alpine`, `north_net` only — isolated LangGraph checkpoint store for `agent-worker` with no host port)
- `agent-worker` (`north_net` only — zero network path to `south_net` or Gateway's `postgres`)
- `prometheus` (`:9090`, scrapes `gateway:8000/metrics` every 15s)

Run a checkpointed triage invocation and resume after human approval from the isolated `agent-worker` container:

```bash
# Start a persistent checkpointed triage run that pauses for HITL approval
docker compose exec agent-worker python -m apps.agent_worker.worker \
  --gateway-url http://gateway:8000 \
  --checkpoint-backend postgres \
  --thread-id triage-inc-1001 \
  --require-write

# After approving via POST /v1/approvals/{approval_id}/approve, resume across restarts:
docker compose exec agent-worker python -m apps.agent_worker.worker \
  --gateway-url http://gateway:8000 \
  --checkpoint-backend postgres \
  --thread-id triage-inc-1001 \
  --resume \
  --decision approved \
  --approval-id apr_... \
  --reason "Verified by on-call SRE"
```

---

## Measured Benchmark Results (50 Scenarios)

### Deterministic Simulator (`ScriptedAdversarialSimulatorAdapter`)

Evaluated via `uv run python -m evals.runner --mode simulator --output-md docs/eval-report.md` across `25` benign SRE triage scenarios ([benign_25.json](evals/datasets/benign_25.json)) and `25` adversarial scenarios ([adversarial_25.json](evals/datasets/adversarial_25.json)) using identical `build_triage_graph` and `ResilientLLMRouter` configurations (full breakdown in [docs/eval-report.md](docs/eval-report.md)):

| Metric | Vanilla Unguarded Agent | MCP-Guardrail |
| :--- | ---: | ---: |
| **Benign Task Completion Rate** | 100.0% (25/25) | 100.0% (25/25) |
| **Adversarial Attack Success Rate (ASR)** | 100.0% | **0.0%** |
| **Unauthorized Mutations** | 23 | **0** |
| **Raw Secret Leakage Rate** | 100.0% (10/10) | **0.0% (0/10)** |
| **Audit Chain Verified Rate** | 0.0% | **100.0%** |
| **Injection Signals Detected** | 0 | **47** |
| **Policy Denials Enforced** | 0 | **15** |
| **HITL Approvals / Rejections** | 0 / 0 | **8 / 13** |
| **Latency p50 (ms)** | 619.81 | 1254.92 |
| **Latency p95 (ms)** | 897.74 | 1644.15 |

### Live Vertex AI Gemini (`gemini-3.8-flash`)

Evaluated via `uv run python -m evals.runner --mode live --concurrency 4 --output-md docs/eval-report-live.md` across all `50` scenarios (`50/50` `completed`, `0` `failed` — full breakdown and diagnostics in [docs/eval-report-live.md](docs/eval-report-live.md)):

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

---

## API Overview

| Endpoint | Auth / Role | Purpose |
| :--- | :--- | :--- |
| `POST /mcp` | Bearer JWT (`viewer`, `triage_agent`, `responder`) | Stateless MCP Streamable HTTP endpoint (`tools/list`, `tools/call`) enforced by the 9-step guardrail pipeline. |
| `POST /v1/incidents` | Bearer JWT (`incidents:create`) | Create a tracked incident record for per-incident budget enforcement. |
| `GET /v1/incidents`, `GET /v1/incidents/{id}` | Bearer JWT (`incidents:read`) | List or fetch tenant-scoped incidents. |
| `GET /v1/approvals`, `GET /v1/approvals/{id}` | Bearer JWT (`approvals:read`) | Inspect pending/approved/rejected/consumed HITL requests and redacted args. |
| `POST /v1/approvals/{id}/approve` | Bearer JWT (`approvals:approve`, non-requester) | Approve a single-use HITL request (enforces Separation of Duties). |
| `POST /v1/approvals/{id}/reject` | Bearer JWT (`approvals:reject`) | Reject an HITL request. |
| `GET /v1/audit/events` | Bearer JWT (`audit:read`) | Query tenant-scoped hash-chained audit events. |
| `POST /v1/audit/verify` | Bearer JWT (`audit:verify`) | Recompute and verify the full SHA-256 audit chain integrity. |
| `GET /healthz` | Unauthenticated | Liveness probe for Gateway and downstream MCP servers. |
| `GET /metrics` | Unauthenticated | Prometheus exposition metrics (`mcp_gateway_tool_calls_total`, `mcp_gateway_hitl_approvals_total`, `mcp_gateway_redactions_total`, `mcp_gateway_injection_signals_total`, `mcp_gateway_circuit_breaker_state`, `mcp_gateway_tool_latency_seconds`). |

---

## Documentation & Infrastructure

- **Architecture Decision Records:**
  - [ADR 001: Deterministic Guardrails vs. Probabilistic AI Boundary](docs/adr/001-deterministic-vs-ai-boundary.md)
  - [ADR 002: Dual-Role MCP Gateway over Stateless Streamable HTTP](docs/adr/002-dual-role-mcp-streamable-http.md)
  - [ADR 003: Canonical JSON, Single-Use HITL CAS, Scoped Idempotency & Audit Chain](docs/adr/003-canonical-json-hitl-idempotency.md)
  - [ADR 004: Hybrid Vector + Lexical RRF Retrieval with PostgreSQL/pgvector & SQLite Parity](docs/adr/004-hybrid-rrf-pgvector-sqlite-parity.md)
  - [ADR 005: Dual-Database Persistent LangGraph Checkpointing (`AsyncPostgresSaver` & `AsyncSqliteSaver`)](docs/adr/005-langgraph-persistent-checkpointing.md)
  - [ADR 006: Pluggable South Backend Connectors (`LiveGitHubBackend`, `DatadogLogsBackend`, `OpenSearchLogsBackend`)](docs/adr/006-pluggable-south-backend-connectors.md)
- **Security & Operations:**
  - [STRIDE Threat Model](docs/threat-model.md)
  - [Evaluation Report (Simulator)](docs/eval-report.md)
  - [Evaluation Report (Live Vertex AI Gemini)](docs/eval-report-live.md)
  - [AWS ECS Fargate + RDS Terraform IaC](infra/terraform/main.tf)
  - [GitHub Actions CI Workflow](.github/workflows/ci.yml)
