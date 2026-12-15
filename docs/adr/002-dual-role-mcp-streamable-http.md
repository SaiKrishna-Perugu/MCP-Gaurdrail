# ADR 002: Dual-Role MCP Gateway over Stateless Streamable HTTP

- **Status:** Accepted
- **Date:** 2026-12-14
- **Owners:** Gateway & Protocol Architecture

## Context

`mcp-guardrail` acts simultaneously as an **MCP Server** to north-side AI agent workers (`agent-worker`) and as an **MCP Client** to south-side tool servers (`logs-server`, `github-server`, `runbooks-server`). Production deployments on ECS Fargate or Docker Compose require horizontal scaling behind an Application Load Balancer without sticky sessions, strict identity propagation per HTTP request, collision-free tool routing across multiple MCP servers, and fast in-process integration tests without binding TCP sockets.

## Decision

1. **Stateless `StreamableHTTPSessionManager` on North `/mcp`:**
   - `apps/gateway/app.py` mounts `mcp.server.streamable_http_manager.StreamableHTTPSessionManager` with `stateless=True`, `json_response=True`, and `max_request_body_size=cfg.MAX_REQUEST_BYTES`.
   - Each HTTP request is self-contained and load-balanceable across multiple Gateway replicas with no in-memory session affinity.

2. **ASGI Middleware + Per-Request `ContextVar` Identity Propagation:**
   - `_McpGuardMiddleware` (`apps/gateway/app.py`) intercepts `/mcp` and `/mcp/*`, enforces `MAX_REQUEST_BYTES` on both `Content-Length` and streamed body chunks, extracts and verifies the Bearer JWT (`JWTAuthenticator`), and populates `request_context_var` (`ContextVar[RequestContext | None]` in `apps/gateway/auth.py`) and `correlation_id_var` (`apps/shared/telemetry.py`) for the duration of `session_manager.handle_request(...)`, resetting both in `finally`.
   - `handle_list_tools` and `handle_call_tool` in `apps/gateway/mcp_proxy.py` read `request_context_var.get()` so every MCP handler executes strictly under the verified caller's `Principal`, `Idempotency-Key`, `X-Approval-Id`, and `X-Incident-Id`.

3. **`__` Tool Namespacing & Schema Hashing:**
   - `DownstreamClientManager.discover_tools` (`apps/gateway/downstream/client.py`) connects to each configured downstream server, rejects any server name or raw tool name containing `__`, and registers tools under `<server_name>__<raw_tool_name>` (e.g., `logs__query_logs`, `github__post_pr_comment`, `runbooks__search_runbooks`), alongside `compute_schema_hash(input_schema)`.
   - This prevents cross-server tool name collisions and ambiguity during RBAC evaluation.

4. **South Service-Token Isolation & DNS Rebinding Protection:**
   - South-facing FastMCP servers (`logs-server`, `github-server`, `runbooks-server`) are wrapped with `build_tool_server_app` (`apps/mcp_servers/auth_middleware.py`), enforcing `ServiceTokenAuthMiddleware` (`hmac.compare_digest` on `X-Gateway-Service-Token`) and `TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=...)`.
   - Only `gateway` holds `MCP_LOGS_SERVICE_TOKEN`, `MCP_GITHUB_SERVICE_TOKEN`, and `MCP_RUNBOOKS_SERVICE_TOKEN`; `agent-worker` has neither network reachability (`south_net` is `internal: true` in Docker Compose; isolated subnets + Security Groups in AWS) nor IAM/Secrets Manager access to south service tokens.

5. **`httpx.ASGITransport` In-Process Testing Strategy:**
   - Both `McpGatewayClient` (`apps/agent_worker/mcp_client.py`) and `DownstreamClientManager` (`apps/gateway/downstream/client.py`) accept an optional `asgi_app` and wire `httpx_client_factory=make_asgi_client_factory(app)` (`tests/conftest.py`) into `mcp.client.streamable_http.streamablehttp_client`.
   - Combined with explicit Starlette/FastAPI lifespan management in test fixtures, the full Streamable HTTP MCP protocol stack runs deterministically in-process without ephemeral port conflicts.

## Consequences

### Positive
- Horizontal scaling of `gateway` behind an ALB requires zero sticky sessions or shared session store.
- Full protocol fidelity in tests: `ASGITransport` exercises real JSON-RPC framing, `_McpGuardMiddleware`, `ServiceTokenAuthMiddleware`, headers, and error envelopes.
- Strict credential isolation prevents north-side compromised workers from bypassing the Gateway directly to south MCP servers.

### Negative / Trade-offs
- Stateless `StreamableHTTPSessionManager` foregoes long-lived server-initiated SSE push notifications across tool calls; HITL waits use explicit Control Plane polling / LangGraph `Command(resume=...)` instead.
- `DEFAULT_ALLOWED_HOSTS` in `apps/mcp_servers/auth_middleware.py` must include internal service hostnames (e.g., `logs-server`, `github-server`, `runbooks-server`) when DNS rebinding protection is active.
