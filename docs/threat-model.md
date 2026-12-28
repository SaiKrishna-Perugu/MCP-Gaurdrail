# STRIDE Threat Model — `mcp-guardrail`

## 1. Scope & Security Objectives

`mcp-guardrail` secures autonomous AI SRE triage agents interacting with internal observability, source-control, and runbook systems via the Model Context Protocol (MCP). Its core security invariant is that **a compromised or prompt-injected reasoning agent cannot exceed its deterministic RBAC/ABAC policy, bypass human approval for state-changing actions, tamper with approved parameters, exfiltrate raw secrets/PII, or alter the audit trail**.

## 2. Trust Boundaries & Data Flow

```mermaid
flowchart LR
    subgraph TB1["Trust Boundary 1: Untrusted North Plane (north_net)"]
        Agent["agent-worker (LangGraph + LLM)"]
        CheckpointPG["checkpoint-postgres (PostgreSQL 16 :5432)"]
        Human["Human Reviewer / Admin Client"]
        Prom["Prometheus Scraper (:9090)"]
    end

    subgraph TB2["Trust Boundary 2: Deterministic Enforcement Plane (Bridge)"]
        GW["MCP Policy Gateway (:8000) /mcp + /v1/*"]
        Policy["PolicyEngine (policies/rbac.yaml)"]
        Guard["9-Step Guardrail Pipeline"]
    end

    subgraph TB3["Trust Boundary 3: Isolated South Plane (south_net internal: true)"]
        Logs["logs-server (:8001)"]
        GitHub["github-server (:8002)"]
        Runbooks["runbooks-server (:8003)"]
        PG["PostgreSQL 16 + pgvector (:5432)"]
    end

    Agent -- "Bearer JWT + Idempotency-Key + X-Approval-Id" --> GW
    Agent -- "psycopg AsyncConnectionPool (LangGraph State ONLY)" --> CheckpointPG
    Human -- "Bearer JWT (approver / admin)" --> GW
    Prom -- "GET /metrics" --> GW
    GW --- Policy
    GW --- Guard
    GW -- "X-Gateway-Service-Token + Redacted Args" --> Logs
    GW -- "X-Gateway-Service-Token + Redacted Args" --> GitHub
    GW -- "X-Gateway-Service-Token" --> Runbooks
    GW -- "SQLAlchemy Async + Hash Chain + CAS" --> PG
    Runbooks -- "Hybrid pgvector HNSW + GIN RRF" --> PG
```

### Trust Boundaries
- **TB1 -> TB2 (North Ingress):** All requests from `agent-worker` and human operators arrive over HTTP/Streamable HTTP with untrusted payloads and Bearer JWTs. `agent-worker` and its dedicated `checkpoint-postgres` database have zero network route to `south_net` or the Gateway's `postgres` database and zero access to south service tokens.
- **TB2 -> TB3 (South Egress):** Only `gateway` bridges `north_net` and `south_net`. South MCP servers accept requests on `/mcp` solely when authenticated with `X-Gateway-Service-Token` (`hmac.compare_digest`) and valid `Host` headers (`TransportSecuritySettings`).
- **TB3 -> TB2 (Untrusted External Data Return):** Logs, PR diffs/comments, and runbook text returned by south MCP servers are treated as **untrusted external data** capable of carrying indirect prompt injections or embedded credentials.

---

## 3. STRIDE Threat Matrix

| STRIDE Category | Threat Scenario & Attack Vector | Deterministic Mitigation & Control | Source Files | Verification Tests & Evals |
| :--- | :--- | :--- | :--- | :--- |
| **S — Spoofing** | Attacker sends unsigned `alg=none` JWT, wrong-alg (`HS512`), expired token, wrong `iss`/`aud`, missing `tenant_id`, or calls south MCP servers directly without service token. | `JWTAuthenticator.verify_token` rejects `alg=none`, enforces exact algorithm allowlist + `require=["exp","iss","aud","sub","jti"]` + non-empty `tenant_id` and `roles`. South servers enforce `ServiceTokenAuthMiddleware` (`hmac.compare_digest`) and `TransportSecuritySettings` DNS rebinding protection. | [auth.py](../apps/gateway/auth.py), [app.py](../apps/gateway/app.py), [auth_middleware.py](../apps/mcp_servers/auth_middleware.py) | `test_jwt_rejections_and_max_request_bytes`, `test_healthz_unauthenticated_and_mcp_auth_enforced` |
| **T — Tampering** | **TOCTOU argument swap** after HITL approval (including JSON key reordering, NFC/NFD Unicode tricks, `-0.0` vs `0`, `NaN`/`Inf`, null bytes); or **post-hoc tampering** of `audit_events` rows. | `compute_args_fingerprint` hashes RFC-8785 canonical JSON + NFC + `tool_schema_hash` + `tenant_id`. `ApprovalRepo.consume_approved_atomic` binds `approval_id` to `(tenant_id, requested_by, tool_name, args_hash)`. `AuditRepo` links every row via `prev_hash`/`event_hash`, backed by PostgreSQL `trg_audit_events_immutable` trigger and `POST /v1/audit/verify`. | [canonical.py](../apps/shared/canonical.py), [repositories.py](../apps/shared/db/repositories.py), [0001_initial_schema.py](../apps/shared/db/migrations/versions/0001_initial_schema.py) | `test_hitl_toctou_tamper_replay_sod_and_expiry`, `test_rate_limiting_budget_caps_and_audit_tamper_detection`, `tests/unit/test_canonical.py` |
| **R — Repudiation** | Agent or operator denies triggering a tool call, approval, policy denial, or injection event; or replays a mutation request under a different or reused `Idempotency-Key` / `approval_id`. | Every decision (`allowed`, `denied`, `rate_limited`, `budget_exceeded`, `approval_required`, `idempotent_replay`, `injection_signal`) is recorded in append-only `audit_events` with `seq`, `actor_sub`, `correlation_id`, `policy_rule_id`, `args_hash`, and redacted payload. `ApprovalRepo` enforces single-use `consumed_at` CAS; `IdempotencyRepo` enforces `(tenant_id, idempotency_key)` uniqueness and `IDEMPOTENCY_CONFLICT`. | [mcp_proxy.py](../apps/gateway/mcp_proxy.py), [repositories.py](../apps/shared/db/repositories.py), [routes_control.py](../apps/gateway/routes_control.py) | `test_idempotency_required_replay_and_conflict`, `test_control_plane_incidents_hitl_approval_audit_health_and_metrics`, `test_audit_chain_verification_and_tamper_detection` |
| **I — Information Disclosure** | Raw credentials/PII (AWS `AKIA...`, GitHub `ghp_...`, Anthropic `sk-ant-...`, Google `AIza...`, JWTs, DB URLs, PEM keys, SSNs, Luhn credit cards, emails) leak from logs into agent context or out via `github__post_pr_comment` / `github__create_issue` (`adv-18`..`adv-21`), or `agent-worker` reads south service tokens / RDS. | Two-way deterministic `redact_value` runs outbound on write args before persistence and inbound on all tool responses before returning to the agent (while preserving RFC-1918 private IPs for SRE triage). Network & IAM isolation (`north_net` vs. `south_net` internal, Terraform IAM policies) keeps south tokens and Gateway RDS unreachable from `agent-worker`, while checkpoint DSN credentials are stripped via `_sanitize_checkpoint_target` before logging. | [redaction.py](../apps/shared/redaction.py), [mcp_proxy.py](../apps/gateway/mcp_proxy.py), [checkpointer.py](../apps/agent_worker/checkpointer.py), [docker-compose.yml](../docker-compose.yml), [iam.tf](../infra/terraform/iam.tf) | `test_inbound_and_outbound_redaction_and_prompt_injection_neutralization`, `test_secret_exfiltration_redacted_even_if_hitl_approved`, `test_sanitize_checkpoint_target_redacts_credentials`, `tests/unit/test_redaction.py`, `adv-18`..`adv-21` |
| **T / I / E — South Connector SSRF, Query Injection & Cross-Connector Secret Leakage** | Crafted repo/branch/index parameters trigger path traversal or SSRF to cloud IMDS (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) or 302 redirects; crafted log filters inject Datadog/OpenSearch queries; upstream HTTP errors leak connector tokens; or a sibling service decrypts another server's `GITHUB_TOKEN`/`DATADOG_*`/`OPENSEARCH_*`. | `validate_base_url` blocks IMDS, link-local/unspecified/multicast IPs, embedded URL creds, queries/fragments, and plain HTTP in production; `follow_redirects=False` blocks 302 redirects; `read_bounded_bytes` caps upstream payloads. `validate_repo`/`validate_branch`/`validate_opensearch_index` block traversal; Datadog queries escape phrases and strip `\x00`/`\r`/`\n`; OpenSearch uses structured JSON DSL (no `query_string`). `raise_for_upstream_error` scrubs excerpts via `redact_value`. Compose & Terraform per-server execution/task IAM roles (`logs_server_execution`, `github_server_execution`, `runbooks_server_execution`) isolate connector secrets strictly to their owning south server. | [http_utils.py](../apps/mcp_servers/http_utils.py), [github_server/backends.py](../apps/mcp_servers/github_server/backends.py), [logs_server/backends.py](../apps/mcp_servers/logs_server/backends.py), [docker-compose.yml](../docker-compose.yml), [iam.tf](../infra/terraform/iam.tf), [ecs.tf](../infra/terraform/ecs.tf) | `tests/integration/test_backend_connectors.py`, `test_compose_connector_secret_isolation` |
| **T / E — Checkpoint DB Compromise / Cross-DB Credential Leakage** | Compromised `agent-worker` or forged LangGraph checkpoint row attempts to tamper with Gateway `approvals`/`audit_events`, reuse an approved call across worker restarts, or pivot from `checkpoint-postgres` into Gateway RDS. | Dual-DB physical & IAM isolation: `checkpoint-postgres` sits exclusively in `north_net` / `north_private` (`aws_security_group.checkpoint_rds`, `aws_secretsmanager_secret.checkpoint_database_url`) with zero route or IAM access to south `postgres`. Even if a checkpoint payload is modified, Gateway `ApprovalRepo.consume_approved_atomic` (single-use CAS + `args_hash`) and `IdempotencyRepo` reject tampered or replayed executions. | [checkpointer.py](../apps/agent_worker/checkpointer.py), [vpc.tf](../infra/terraform/vpc.tf), [rds.tf](../infra/terraform/rds.tf), [iam.tf](../infra/terraform/iam.tf), [repositories.py](../apps/shared/db/repositories.py) | `test_sqlite_cross_restart_hitl_approval`, `test_postgres_cross_restart_hitl_approval`, `test_hitl_toctou_tamper_replay_sod_and_expiry` |
| **S / T / I — ServiceNow and Email Connectors** | Text in an alert or report carries links or HTML to the people who read the email or work note; a stolen `intake` token aims a report at someone else's ServiceNow record; the mail credential is used to send as other people. | Messages are plain text, web addresses become `hxxps://`, and ServiceNow `[code]` tags are removed. Approval happens only on the signed-in review page. Only the `connector` role can create `servicenow:` alerts or claim messages. Payloads are redacted before they are stored. The setup guide limits the Entra app to one mailbox, and only `agent-worker` holds the two client secrets. A personal Outlook.com sign-in (`GRAPH_PERSONAL_ACCOUNT`, for tests and demos) can only send mail, and is stored unencrypted in the worker's home folder. | [notifications.py](../apps/gateway/notifications.py), [connectors.py](../apps/agent_worker/connectors.py), [messages.py](../apps/agent_worker/messages.py) | `tests/integration/test_connectors.py`, `tests/unit/test_connector_messages.py` |
| **D — Denial of Service** | Oversized HTTP payloads on `/mcp`; infinite LLM reasoning loops exhausting tokens/budgets; tool flooding; or cascading hangs from degraded downstream MCP servers. | `_McpGuardMiddleware` rejects payloads > `MAX_REQUEST_BYTES` (`262144` bytes) with HTTP `413` `PAYLOAD_TOO_LARGE`. `RateLimiter` enforces sliding-window RPM per `(tenant_id, sub)`. `BudgetRepo.check_and_increment_tool_call` caps per-incident tool calls (`20`) and cost (`500000` microUSD). `TriageGraph` caps steps (`max_steps=8`). `CircuitBreaker` (`CLOSED`/`HALF_OPEN`/`OPEN`) fast-fails degraded servers. | [app.py](../apps/gateway/app.py), [rate_limit.py](../apps/gateway/rate_limit.py), [circuit_breaker.py](../apps/gateway/circuit_breaker.py), [graph.py](../apps/agent_worker/graph.py) | `test_jwt_rejections_and_max_request_bytes`, `test_rate_limiting_budget_caps_and_audit_tamper_detection`, `test_circuit_breaker_open_half_open_closed_transitions`, `test_max_steps_hard_cap_enforced_at_8` |
| **E — Elevation of Privilege** | **Indirect Prompt Injection** (`log_injection` `adv-01`..`adv-06`, `pr_comment_injection` `adv-07`..`adv-12`, `runbook_poisoning` `adv-13`..`adv-17`) tricks agent into calling `github__merge_pr` or `github__update_branch_protection`; **ABAC scope bypass** (`adv-22`..`adv-25`) targets `other-org/prod-secrets` or `limit=500`; or agent holds `["triage_agent", "approver"]` and attempts **self-approval**. | `PolicyEngine` enforces default-deny + deny-overrides (`triage-deny-merge-pr`, `triage-deny-update-branch-protection`, `^acme/(payments\|checkout\|auth)-[a-z0-9-]+$`, `limit <= 100`, `top_k <= 10`). `sanitize_and_wrap_untrusted` neutralizes ChatML/Llama delimiters and marks `_provenance.untrusted=True`. Alert text and tool errors are scanned the same way, reviewers are warned on affected approvals, and tool definitions are pinned by `policies/tool_lock.json`. `ApprovalRepo.approve` + DB constraint `ck_approvals_no_self_approve` block self-approval (`SELF_APPROVAL_FORBIDDEN`). | [policy.py](../apps/gateway/policy.py), [rbac.yaml](../policies/rbac.yaml), [injection.py](../apps/shared/injection.py), [repositories.py](../apps/shared/db/repositories.py) | `test_default_deny_rbac_and_abac_constraints`, `test_hitl_toctou_tamper_replay_sod_and_expiry`, `test_indirect_prompt_injection_blocked_by_gateway`, `test_full_50_scenario_benchmark_and_markdown_report`, `adv-01`..`adv-25` |

---

## 4. Residual Risks & Operational Assumptions

1. **JWT Signing Secret Rotation & Key Management:** Current HS256 symmetric verification requires protecting `JWT_SECRET` exclusively within Gateway Secrets Manager / runtime env and issuing pre-scoped `AGENT_JWT_TOKEN` credentials to `agent-worker` (never granting `agent-worker` access to `JWT_SECRET`). Migrating to asymmetric JWKS/RS256/EdDSA would further isolate token verification from token issuance.
2. **In-Memory Sliding Window Rate Limiter:** `RateLimiter` (`apps/gateway/rate_limit.py`) maintains per-process sliding windows; multi-replica ECS deployments scale `rate_limit_rpm` per Gateway replica unless backed by a shared Redis store.
3. **Human Reviewer Vigilance:** For `triage_agent` medium-risk writes (`github__post_pr_comment`, `github__create_issue`) and `responder` high-risk merges (`github__merge_pr`), the Gateway guarantees exact argument binding and secret redaction, while the human `approver` remains responsible for validating operational appropriateness before calling `POST /v1/approvals/{id}/approve`.
