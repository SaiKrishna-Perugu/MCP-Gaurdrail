# ADR 005: Dual-Database Persistent LangGraph Checkpointing (`AsyncPostgresSaver` & `AsyncSqliteSaver`)

- **Status:** Accepted
- **Date:** 2026-12-21
- **Owners:** Agent Runtime & Security Engineering

## Context

`TriageAgentWorker` pauses mid-graph at `await_hitl` (`langgraph.types.interrupt`) whenever the Policy Gateway returns `APPROVAL_REQUIRED` for a state-changing tool call. Previously, `TriageAgentWorker` defaulted strictly to LangGraph's in-memory `MemorySaver`, meaning any worker container restart, crash, or rolling deployment between `start_triage()` and human approval erased the suspended graph state and prevented `resume_hitl()` from completing.

However, persisting LangGraph checkpoints into the Gateway's PostgreSQL database (`postgres` in `south_net`) would violate `mcp-guardrail`'s fundamental trust boundary: `agent-worker` is an untrusted north-plane process running LLM reasoning over untrusted external data and **must never** hold network reachability or credentials to `south_net` or the Gateway's `approvals`, `idempotency_keys`, `audit_events`, and `runbook_chunks` tables.

## Decision

1. **Dual-Database Trust-Boundary Isolation:**
   - **Gateway & Runbooks DB (`postgres` on `south_net`):** Remains strictly isolated in `south_net` (`south_isolated` subnets in Terraform) and holds security control-plane state (`incidents`, `approvals`, `idempotency_keys`, `audit_events`, `runbook_chunks`).
   - **Worker Checkpoint DB (`checkpoint-postgres` on `north_net`):** Dedicated PostgreSQL 16 instance (`north_private` subnets in Terraform, `checkpoint-postgres` in `docker-compose.yml` with no published host port) accessible **only** by `agent-worker` for LangGraph thread checkpoints (`checkpoints`, `checkpoint_blobs`, `checkpoint_writes`, `checkpoint_migrations`). `agent-worker` IAM policies and environment never include `DATABASE_URL`, `JWT_SECRET`, or south service tokens.

2. **Unified Checkpointer Lifecycle Factory (`apps/agent_worker/checkpointer.py`):**
   - `open_checkpointer()` provides a single async context manager supporting three backends configured via `CHECKPOINT_BACKEND`:
     - `memory`: `MemorySaver()` for ephemeral unit/simulator runs.
     - `sqlite`: `AsyncSqliteSaver.from_conn_string(...)` with automatic parent directory creation and `await saver.setup()` for single-node local persistence.
     - `postgres`: `AsyncConnectionPool` (`autocommit=True`, `prepare_threshold=0`, `row_factory=dict_row`) wrapping `AsyncPostgresSaver(pool)` with `await saver.setup()`.
   - `normalize_postgres_checkpoint_url()` normalizes `postgresql+asyncpg://`, `postgresql+psycopg://`, and `postgres://` URLs to `postgresql://` while preserving query parameters (e.g., `?sslmode=require`) and rejecting missing hostnames or non-PostgreSQL schemes.
   - `_sanitize_checkpoint_target()` strips `username:password@` credentials before structured logging so DSN secrets are never emitted to logs.
   - On Windows (`sys.platform == "win32"`), `open_checkpointer` enforces `SelectorEventLoop` / `WindowsSelectorEventLoopPolicy` because `psycopg`'s async pool is incompatible with `ProactorEventLoop`.

3. **Safe Cross-Restart Resume & CLI (`apps/agent_worker/worker.py`):**
   - `TriageAgentWorker.resume_hitl()` checks `await self.graph.aget_state(config)` before calling `Command(resume=...)` and raises `ValueError` if no persisted checkpoint exists for `thread_id`.
   - The worker CLI supports `--checkpoint-backend`, `--checkpoint-database-url`, `--checkpoint-sqlite-path`, `--thread-id`, `--resume`, `--decision`, `--approval-id`, and `--reason`, rejecting `--resume` on `memory` or without required HITL parameters.

## Consequences

### Positive
- HITL-paused triage runs survive worker restarts, container replacements, and multi-hour human review delays without losing graph state or duplicating side effects (protected jointly with Gateway `IdempotencyRepo` and single-use `ApprovalRepo`).
- Even full compromise of `agent-worker` or `checkpoint-postgres` yields zero access to Gateway `audit_events`, `approvals`, `runbook_chunks`, or south MCP servers.
- Zero changes to `build_triage_graph` nodes or Gateway guardrails are required when switching between `memory`, `sqlite`, and `postgres`.

### Negative / Trade-offs
- Production deployments operate a second managed PostgreSQL 16 RDS instance (`checkpoint_postgres`) alongside the south-plane `postgres` instance, adding modest infrastructure footprint in exchange for strict north/south database isolation.
