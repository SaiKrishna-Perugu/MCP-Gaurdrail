# ADR 003: Canonical JSON Fingerprinting, Single-Use HITL CAS, Scoped Idempotency, and Hash-Chained Audit Log

- **Status:** Accepted
- **Date:** 2026-12-14
- **Owners:** Security & Persistence Engineering

## Context

When an AI agent proposes a state-changing action (e.g., `github__post_pr_comment` or `github__merge_pr`), a human approver reviews the redacted parameters and grants approval. Without cryptographic binding between the approved request and the executed request, three classic vulnerabilities arise:
1. **TOCTOU Parameter Tampering:** An attacker approves benign arguments (`body="LGTM"`), or swaps JSON key order / Unicode normalization / `-0.0` vs `0` / float representations, and executes a different payload under the same `approval_id`.
2. **Approval Replay:** A single `approval_id` is reused across multiple calls or incidents.
3. **Self-Approval & Audit Repudiation:** An agent with elevated claims approves its own request, or historical audit logs are silently altered after an incident.

## Decision

1. **RFC-8785-Inspired Canonical JSON + NFC + SHA-256 Fingerprinting (`apps/shared/canonical.py`):**
   - `normalize_canonical_value` checks `bool` strictly before `int`/`float`, rejects `NaN`/`Infinity`/`-Infinity`, normalizes `-0.0` and integer-valued floats to `int`, rejects null bytes (`\x00`), applies Unicode `NFC` normalization to all strings and keys, rejects duplicate keys introduced by NFC normalization, and sorts dictionary keys lexicographically.
   - `compute_args_fingerprint(tenant_id, tool_name, tool_schema_hash, arguments)` hashes the canonical UTF-8 JSON envelope `{"v": 1, "tenant_id": ..., "tool": ..., "tool_schema_hash": ..., "arguments": ...}` with SHA-256.

2. **Atomic CAS Single-Use HITL Approval + Separation of Duties (`ApprovalRepo` in `apps/shared/db/repositories.py`):**
   - `ApprovalRepo.approve` enforces `approver_sub != approval.requested_by` (`SELF_APPROVAL_FORBIDDEN`, HTTP `403`), backed by a database-level `CheckConstraint("approved_by IS NULL OR approved_by <> requested_by", name="ck_approvals_no_self_approve")` in `apps/shared/db/models.py`.
   - `ApprovalRepo.consume_approved_atomic` executes a single conditional `UPDATE approvals SET status='consumed', consumed_at=:now WHERE id=:id AND tenant_id=:tenant_id AND requested_by=:sub AND tool_name=:tool_name AND args_hash=:args_hash AND status='approved' AND consumed_at IS NULL AND expires_at > :now`.
   - Exactly one concurrent caller can observe `rowcount == 1`; any argument/tool/actor mismatch raises `APPROVAL_TAMPERED` (`403`), any reuse raises `APPROVAL_ALREADY_CONSUMED` (`409`), and elapsed TTL raises `APPROVAL_EXPIRED` (`409`).

3. **Post-HITL Scoped Idempotency Ledger (`IdempotencyRepo` in `apps/shared/db/repositories.py`):**
   - Write tools require `Idempotency-Key` (`IDEMPOTENCY_KEY_REQUIRED`).
   - A non-mutating pre-check (`_peek_idempotency`) detects key conflicts (`IDEMPOTENCY_CONFLICT`) or already-completed replays before consuming an approval.
   - New execution claims (`IdempotencyRepo.claim_or_get`, unique over `(tenant_id, idempotency_key)`) transition `in_progress -> completed | failed` with cached `response_payload` so network retries replay safely without double-executing downstream mutations.

4. **Tamper-Evident Hash-Chained Append-Only Audit Log (`AuditRepo` in `apps/shared/db/repositories.py`):**
   - Each tenant maintains an `AuditChainHead` row (`last_seq`, `last_hash` initialized to `GENESIS_HASH = "0" * 64`). On PostgreSQL, `_acquire_head` uses `INSERT ... ON CONFLICT DO NOTHING` followed by `SELECT ... FOR UPDATE` to serialize sequence assignment safely across Gateway replicas.
   - `compute_audit_event_hash` hashes `prev_hash`, `seq`, `tenant_id`, `event_type`, `actor_sub`, `tool_name`, `args_hash`, `decision`, `policy_rule_id`, `correlation_id`, `payload_redacted`, and `created_at` using `canonical_json_bytes`.
   - PostgreSQL migration `0001_initial_schema.py` installs trigger `trg_audit_events_immutable` (`BEFORE UPDATE OR DELETE ON audit_events`) raising an exception on any mutation attempt. `POST /v1/audit/verify` recomputes the entire chain and returns `{valid, checked_count, broken_seq, tenant_id}`.

## Consequences

### Positive
- Cryptographic and transactional guarantees prevent TOCTOU tampering, double-spend replay, and self-approval races under concurrency.
- Any post-hoc modification or deletion of `audit_events` immediately breaks hash-chain verification at the exact `broken_seq`.

### Negative / Trade-offs
- Per-tenant `AuditChainHead` row locking (`SELECT ... FOR UPDATE`) serializes audit writes within a single tenant, trading peak single-tenant write throughput for strict linear hash ordering (acceptable for incident-triage tool rates).
- Callers retrying an already-completed HITL-gated call must supply the matching `Idempotency-Key` and `X-Approval-Id` so the Gateway can verify binding before returning the cached response.
