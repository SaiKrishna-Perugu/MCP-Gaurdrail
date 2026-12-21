# ADR 006: Pluggable South Backend Connectors (`LiveGitHubBackend`, `DatadogLogsBackend`, `OpenSearchLogsBackend`)

- **Status:** Accepted
- **Date:** 2026-12-21
- **Owners:** Platform Security & Integrations Engineering

## Context

`mcp-guardrail` originally backed `github-server` and `logs-server` solely with deterministic in-memory stores (`GitHubStore` and `LogsStore`). While ideal for repeatable unit tests, adversarial eval benchmarks, and offline demos, real SRE triage deployments need to connect to production GitHub / GitHub Enterprise Server (GHES) repositories and observability platforms (Datadog Logs API v2 or OpenSearch) without weakening the Gateway's trust boundaries or introducing SSRF, query-injection, or secret-leakage risks.

## Decision

1. **Protocol-Driven Pluggable Backends (`Mock` Default):**
   - `github_server` defines `GitHubBackend` (`MockGitHubBackend` wrapping `GitHubStore`, and `LiveGitHubBackend` over async `httpx.AsyncClient`) in `apps/mcp_servers/github_server/backends.py`.
   - `logs_server` defines `LogsBackend` (`MockLogsBackend` wrapping `LogsStore`, `DatadogLogsBackend`, and `OpenSearchLogsBackend`) in `apps/mcp_servers/logs_server/backends.py`.
   - Both servers default to `mock` (`GITHUB_BACKEND=mock`, `LOGS_BACKEND=mock`), preserving 100% backward compatibility for `GitHubStore` and `LogsStore` callers, existing tests, and the 50-scenario eval harness.
   - `create_app(..., backend=...)` manages HTTP client lifecycle cleanly via Starlette's `shutdown_hook` (`await active_backend.aclose()`).

2. **SSRF, Path-Traversal & Redirect Hardening (`apps/mcp_servers/http_utils.py`):**
   - `validate_base_url(..., allow_http=...)` enforces `https://` in `production`, rejects embedded URL credentials, query strings, fragments, cloud IMDS hosts (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `metadata.google.internal`, `metadata`), and link-local/unspecified/multicast IP literals, while permitting RFC-1918 private IPs for internal GHES and VPC OpenSearch clusters.
   - All connector `httpx.AsyncClient` instances enforce `follow_redirects=False` and bounded streaming reads (`read_bounded_bytes`) to prevent redirect SSRF and memory exhaustion (`GITHUB_MAX_DIFF_BYTES` truncated safely; JSON responses rejected above `*_MAX_RESPONSE_BYTES`).
   - GitHub `repo`, `pr_number`, and `branch` inputs and OpenSearch `index` patterns undergo strict allowlist validation and URL-encoding (`quote(..., safe="")` / `quote(..., safe="*")`) to eliminate path traversal.

3. **Query-Injection Prevention:**
   - `DatadogLogsBackend` strictly validates `service`, `trace_id`, and `level`, strips `\x00`/`\r`/`\n` from free-text queries, and escapes backslashes/quotes via `escape_datadog_phrase`.
   - `OpenSearchLogsBackend` constructs structured JSON DSL (`bool.filter` with `term` on `.keyword` fields and optional `multi_match`) and **never** uses `query_string`.

4. **Per-Server Secret & Network Isolation:**
   - Upstream connector credentials (`GITHUB_TOKEN`, `DATADOG_API_KEY`, `DATADOG_APP_KEY`, `OPENSEARCH_USERNAME`, `OPENSEARCH_PASSWORD`) are injected strictly into their owning south MCP server (`github-server` or `logs-server`) — never into `gateway`, `agent-worker`, or `runbooks-server`.
   - In Terraform (`infra/terraform/iam.tf`, `ecs.tf`, `secrets.tf`), the shared `mcp_execution` role is split into dedicated per-server execution roles (`logs_server_execution`, `github_server_execution`, `runbooks_server_execution`) so each south server can decrypt only its own service token and connector secrets, and connector Secrets Manager ARNs are wired into ECS task definitions only when that backend is enabled.
   - Upstream HTTP error messages are scrubbed through `redact_value` and truncated before raising, ensuring upstream credentials and request headers never leak into Gateway responses, agent context, or audit logs.

## Consequences

### Positive
- Real GitHub, GHES, Datadog, and OpenSearch integrations plug directly behind the existing 9-step Gateway guardrail pipeline (`RBAC/ABAC`, `HITL CAS`, `Idempotency`, `Two-Way Redaction`, `Injection Neutralization`, `Hash-Chained Audit`).
- Compromise of `agent-worker` or `gateway` yields zero access to upstream GitHub/Datadog/OpenSearch credentials; compromise of one south server cannot decrypt another south server's secrets.

### Negative / Trade-offs
- Enabling live SaaS connectors (`api.github.com`, `api.datadoghq.com`) requires allowing outbound HTTPS egress specifically for `github-server` or `logs-server` (e.g., via NAT Gateway in VPC or a compose egress overlay), whereas `mock` mode runs on a completely `internal: true` south network.
