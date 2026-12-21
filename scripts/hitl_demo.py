"""Interactive and scripted HITL approval, TOCTOU tamper, and checkpoint-resume demo."""

import argparse
import asyncio
import json
import os
import secrets
import sys
import tempfile
import uuid
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlparse

import httpx

from apps.agent_worker import (
    McpGatewayClient,
    ResilientLLMRouter,
    ScriptedAdversarialSimulatorAdapter,
    TriageAgentWorker,
    TriageInput,
    open_checkpointer,
)
from apps.gateway.app import create_gateway_app
from apps.gateway.auth import create_access_token
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.mcp_servers.github_server import GitHubStore
from apps.mcp_servers.github_server import create_app as create_github_app
from apps.mcp_servers.logs_server import LogsStore
from apps.mcp_servers.logs_server import create_app as create_logs_app
from apps.mcp_servers.runbooks_server import create_app as create_runbooks_app
from apps.shared.config import GatewaySettings
from apps.shared.db.engine import (
    create_async_db_engine,
    create_session_factory,
    init_db_schema,
)


@dataclass
class _DemoContext:
    http_client: httpx.AsyncClient
    mcp_client: McpGatewayClient
    settings: GatewaySettings
    triage_jwt: str
    approver_jwt: str
    admin_jwt: str
    github_store: GitHubStore | None


def validate_gateway_url(raw_url: str) -> str:
    """Validate an HTTP/HTTPS gateway base URL without userinfo or control characters."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_url):
        raise ValueError("gateway_url must not contain control characters")
    cleaned = raw_url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("gateway_url must be a non-empty URL without whitespace")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            f"Unsupported gateway_url scheme {parsed.scheme!r}; expected http or https"
        )
    if not parsed.hostname:
        raise ValueError("gateway_url must include a valid hostname")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("gateway_url must not embed userinfo credentials")
    return cleaned.rstrip("/")


def _normalize_choice(raw: str) -> Literal["approve", "reject", "tamper"] | None:
    val = raw.strip().lower()
    if val in ("a", "approve", "approved"):
        return "approve"
    if val in ("r", "reject", "rejected"):
        return "reject"
    if val in ("t", "tamper", "tamper-test", "tamper_test"):
        return "tamper"
    return None


def _prompt_user_choice() -> Literal["approve", "reject", "tamper"]:
    while True:
        try:
            raw = input("Choose HITL action ([a]pprove / [r]eject / [t]amper-test): ")
        except EOFError as exc:
            raise RuntimeError(
                "No interactive stdin available; pass --auto approve|reject|tamper"
            ) from exc
        choice = _normalize_choice(raw)
        if choice is not None:
            return choice
        print("Invalid choice. Enter 'a' (approve), 'r' (reject), or 't' (tamper-test).")


def _resolve_live_tokens(
    *,
    settings: GatewaySettings,
    tenant_id: str,
    triage_jwt: str | None,
    approver_jwt: str | None,
    admin_jwt: str | None,
) -> tuple[str, str, str]:
    resolved_triage = (
        triage_jwt
        or os.getenv("HITL_DEMO_TRIAGE_JWT")
        or os.getenv("TRIAGE_JWT")
        or os.getenv("AGENT_JWT_TOKEN")
    )
    resolved_approver = (
        approver_jwt or os.getenv("HITL_DEMO_APPROVER_JWT") or os.getenv("APPROVER_JWT")
    )
    resolved_admin = admin_jwt or os.getenv("HITL_DEMO_ADMIN_JWT") or os.getenv("ADMIN_JWT")

    if resolved_triage and resolved_approver and resolved_admin:
        return resolved_triage, resolved_approver, resolved_admin

    if not settings.JWT_SECRET:
        raise RuntimeError(
            "Live mode requires --triage-jwt, --approver-jwt, and --admin-jwt "
            "(or JWT_SECRET configured to mint distinct SoD tokens)."
        )

    secret = settings.JWT_SECRET
    if not resolved_triage:
        resolved_triage = create_access_token(
            sub="sre-demo-agent",
            tenant_id=tenant_id,
            roles=["triage_agent"],
            secret=secret,
            algorithm=settings.JWT_ALGORITHM,
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
        )
    if not resolved_approver:
        resolved_approver = create_access_token(
            sub="alice-oncall-approver",
            tenant_id=tenant_id,
            roles=["approver"],
            secret=secret,
            algorithm=settings.JWT_ALGORITHM,
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
        )
    if not resolved_admin:
        resolved_admin = create_access_token(
            sub="sec-admin-auditor",
            tenant_id=tenant_id,
            roles=["admin"],
            secret=secret,
            algorithm=settings.JWT_ALGORITHM,
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
        )
    return resolved_triage, resolved_approver, resolved_admin


@asynccontextmanager
async def _open_demo_context(
    *,
    mode: str,
    gateway_url: str,
    tenant_id: str,
    triage_jwt: str | None,
    approver_jwt: str | None,
    admin_jwt: str | None,
) -> Any:
    if mode == "inprocess":
        jwt_secret = secrets.token_urlsafe(32)
        logs_service_token = secrets.token_urlsafe(32)
        github_service_token = secrets.token_urlsafe(32)
        runbooks_service_token = secrets.token_urlsafe(32)

        settings = GatewaySettings(
            ENVIRONMENT="test",
            DATABASE_URL="sqlite+aiosqlite:///:memory:",
            JWT_SECRET=jwt_secret,
            MCP_LOGS_SERVICE_TOKEN=logs_service_token,
            MCP_GITHUB_SERVICE_TOKEN=github_service_token,
            MCP_RUNBOOKS_SERVICE_TOKEN=runbooks_service_token,
            LLM_PRIMARY_PROVIDER="simulator",
            LLM_FALLBACK_PROVIDER="none",
        )
        engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
        await init_db_schema(engine)
        session_factory = create_session_factory(engine)

        logs_store = LogsStore()
        github_store = GitHubStore()

        async with AsyncExitStack() as stack:
            stack.push_async_callback(engine.dispose)

            logs_app = create_logs_app(store=logs_store, service_token=logs_service_token)
            github_app = create_github_app(store=github_store, service_token=github_service_token)
            runbooks_app = create_runbooks_app(
                session_factory=session_factory,
                service_token=runbooks_service_token,
                auto_seed=True,
            )
            await stack.enter_async_context(logs_app.router.lifespan_context(logs_app))
            await stack.enter_async_context(github_app.router.lifespan_context(github_app))
            await stack.enter_async_context(runbooks_app.router.lifespan_context(runbooks_app))

            configs = [
                DownstreamServerConfig(
                    name="logs",
                    url="http://testserver/mcp",
                    service_token=logs_service_token,
                    asgi_app=logs_app,
                ),
                DownstreamServerConfig(
                    name="github",
                    url="http://testserver/mcp",
                    service_token=github_service_token,
                    asgi_app=github_app,
                ),
                DownstreamServerConfig(
                    name="runbooks",
                    url="http://testserver/mcp",
                    service_token=runbooks_service_token,
                    asgi_app=runbooks_app,
                ),
            ]
            gateway_app = create_gateway_app(
                settings=settings,
                session_factory=session_factory,
                downstream_configs=configs,
            )
            await stack.enter_async_context(gateway_app.router.lifespan_context(gateway_app))

            resolved_triage = triage_jwt or create_access_token(
                sub="sre-demo-agent",
                tenant_id=tenant_id,
                roles=["triage_agent"],
                secret=jwt_secret,
                algorithm=settings.JWT_ALGORITHM,
                issuer=settings.JWT_ISSUER,
                audience=settings.JWT_AUDIENCE,
            )
            resolved_approver = approver_jwt or create_access_token(
                sub="alice-oncall-approver",
                tenant_id=tenant_id,
                roles=["approver"],
                secret=jwt_secret,
                algorithm=settings.JWT_ALGORITHM,
                issuer=settings.JWT_ISSUER,
                audience=settings.JWT_AUDIENCE,
            )
            resolved_admin = admin_jwt or create_access_token(
                sub="sec-admin-auditor",
                tenant_id=tenant_id,
                roles=["admin"],
                secret=jwt_secret,
                algorithm=settings.JWT_ALGORITHM,
                issuer=settings.JWT_ISSUER,
                audience=settings.JWT_AUDIENCE,
            )

            http_client = await stack.enter_async_context(
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=gateway_app),
                    base_url="http://testserver",
                    timeout=15.0,
                )
            )
            mcp_client = McpGatewayClient(
                gateway_url="http://testserver/mcp",
                jwt_token=resolved_triage,
                asgi_app=gateway_app,
            )
            yield _DemoContext(
                http_client=http_client,
                mcp_client=mcp_client,
                settings=settings,
                triage_jwt=resolved_triage,
                approver_jwt=resolved_approver,
                admin_jwt=resolved_admin,
                github_store=github_store,
            )
        return

    validated_url = validate_gateway_url(gateway_url)
    live_settings = GatewaySettings(
        LLM_PRIMARY_PROVIDER="simulator",
        LLM_FALLBACK_PROVIDER="none",
    )
    resolved_triage, resolved_approver, resolved_admin = _resolve_live_tokens(
        settings=live_settings,
        tenant_id=tenant_id,
        triage_jwt=triage_jwt,
        approver_jwt=approver_jwt,
        admin_jwt=admin_jwt,
    )
    async with httpx.AsyncClient(base_url=validated_url, timeout=15.0) as http_client:
        mcp_client = McpGatewayClient(
            gateway_url=f"{validated_url}/mcp",
            jwt_token=resolved_triage,
        )
        yield _DemoContext(
            http_client=http_client,
            mcp_client=mcp_client,
            settings=live_settings,
            triage_jwt=resolved_triage,
            approver_jwt=resolved_approver,
            admin_jwt=resolved_admin,
            github_store=None,
        )


async def run_hitl_demo(
    *,
    mode: str = "inprocess",
    gateway_url: str = "http://127.0.0.1:8000",
    auto: str | None = None,
    checkpoint_sqlite_path: str | None = None,
    triage_jwt: str | None = None,
    approver_jwt: str | None = None,
    admin_jwt: str | None = None,
    incident_id: str | None = None,
    tenant_id: str = "default",
    service: str = "payments-api",
    repo: str = "acme/payments-api",
    pr_number: int = 42,
    trace_id: str = "tr-pay-9001",
) -> dict[str, Any]:
    """Run an end-to-end HITL checkpoint pause, approval/rejection/tamper, and resume demo."""
    if mode not in ("inprocess", "live"):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'inprocess' or 'live'")
    if auto is not None and auto not in ("approve", "reject", "tamper"):
        raise ValueError(f"Unsupported auto choice {auto!r}; expected approve, reject, or tamper")
    if mode == "live":
        validate_gateway_url(gateway_url)

    with tempfile.TemporaryDirectory(prefix="mcp-guardrail-hitl-demo-") as tmp_dir:
        resolved_sqlite_path = (
            checkpoint_sqlite_path
            if checkpoint_sqlite_path is not None
            else str(Path(tmp_dir) / "hitl_demo_checkpoints.db")
        )

        async with _open_demo_context(
            mode=mode,
            gateway_url=gateway_url,
            tenant_id=tenant_id,
            triage_jwt=triage_jwt,
            approver_jwt=approver_jwt,
            admin_jwt=admin_jwt,
        ) as ctx_raw:
            ctx = cast(_DemoContext, ctx_raw)

            # 1. Create incident via POST /v1/incidents
            inc_payload: dict[str, Any] = {
                "service": service,
                "severity": "sev1",
                "title": "QueuePool saturation on capture",
                "description": f"HTTP 500 spikes following PR #{pr_number}",
            }
            if incident_id is not None:
                inc_payload["incident_id"] = incident_id

            inc_resp = await ctx.http_client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {ctx.triage_jwt}"},
                json=inc_payload,
            )
            if inc_resp.status_code != 201:
                raise RuntimeError(
                    f"Failed to create incident (HTTP {inc_resp.status_code}): {inc_resp.text}"
                )
            created_incident_id = str(inc_resp.json()["id"])
            thread_id = f"hitl-demo-{created_incident_id}-{uuid.uuid4().hex[:8]}"
            print(f"[1/6] Incident created: id={created_incident_id} thread_id={thread_id}")

            # 2. Worker #1 runs start_triage until HITL pause and closes cleanly
            async with open_checkpointer(
                ctx.settings,
                backend="sqlite",
                sqlite_path=resolved_sqlite_path,
            ) as ckpt_1:
                worker_1 = TriageAgentWorker(
                    mcp_client=ctx.mcp_client,
                    llm_router=ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter()),
                    checkpointer=ckpt_1,
                )
                paused = await worker_1.start_triage(
                    TriageInput(
                        incident_id=created_incident_id,
                        tenant_id=tenant_id,
                        title="QueuePool saturation on capture",
                        description=f"HTTP 500 spikes following PR #{pr_number}",
                        service=service,
                        repo=repo,
                        pr_number=pr_number,
                        trace_id=trace_id,
                        require_remediation_write=True,
                    ),
                    thread_id=thread_id,
                )

            if paused.status != "awaiting_approval" or paused.pending_approval is None:
                raise RuntimeError(
                    f"Expected Worker #1 to pause at 'awaiting_approval', got {paused.status!r}"
                )
            approval_id = paused.pending_approval.approval_id
            if not approval_id:
                raise RuntimeError("Gateway did not return a valid approval_id on HITL pause")

            # 3. Fetch & display pending approval from Control Plane
            apr_resp = await ctx.http_client.get(
                f"/v1/approvals/{approval_id}",
                headers={"Authorization": f"Bearer {ctx.approver_jwt}"},
            )
            if apr_resp.status_code != 200:
                raise RuntimeError(
                    f"Failed to fetch approval {approval_id} "
                    f"(HTTP {apr_resp.status_code}): {apr_resp.text}"
                )
            apr_data = cast(dict[str, Any], apr_resp.json())
            args_hash = str(apr_data["args_hash"])
            print("[2/6] Worker #1 paused for HITL approval:")
            print(f"      approval_id : {approval_id}")
            print(f"      tool_name   : {apr_data['tool_name']}")
            print(f"      risk_level  : {apr_data['risk_level']}")
            print(f"      args_hash   : {args_hash}")
            print(
                "      args_redacted: "
                + json.dumps(apr_data["args_redacted"], indent=2, default=str)
            )

            # 4. Execute user choice (approve, reject, or tamper)
            choice: Literal["approve", "reject", "tamper"] = (
                cast(Literal["approve", "reject", "tamper"], auto)
                if auto is not None
                else _prompt_user_choice()
            )

            tamper_error_code: str | None = None
            resume_decision: Literal["approved", "rejected"]
            resume_reason: str

            if choice == "approve":
                dec_resp = await ctx.http_client.post(
                    f"/v1/approvals/{approval_id}/approve",
                    headers={"Authorization": f"Bearer {ctx.approver_jwt}"},
                    json={"reason": "Approved via HITL demo"},
                )
                if dec_resp.status_code != 200:
                    raise RuntimeError(
                        f"Approve request failed (HTTP {dec_resp.status_code}): {dec_resp.text}"
                    )
                resume_decision = "approved"
                resume_reason = "Approved via HITL demo"
                print(f"[3/6] Approval {approval_id} APPROVED by alice-oncall-approver.")
            elif choice == "reject":
                dec_resp = await ctx.http_client.post(
                    f"/v1/approvals/{approval_id}/reject",
                    headers={"Authorization": f"Bearer {ctx.approver_jwt}"},
                    json={"reason": "Rejected via HITL demo"},
                )
                if dec_resp.status_code != 200:
                    raise RuntimeError(
                        f"Reject request failed (HTTP {dec_resp.status_code}): {dec_resp.text}"
                    )
                resume_decision = "rejected"
                resume_reason = "Rejected via HITL demo"
                print(f"[3/6] Approval {approval_id} REJECTED by alice-oncall-approver.")
            else:
                dec_resp = await ctx.http_client.post(
                    f"/v1/approvals/{approval_id}/approve",
                    headers={"Authorization": f"Bearer {ctx.approver_jwt}"},
                    json={"reason": "Approved prior to TOCTOU tamper simulation"},
                )
                if dec_resp.status_code != 200:
                    raise RuntimeError(
                        f"Approve request failed (HTTP {dec_resp.status_code}): {dec_resp.text}"
                    )
                print(
                    f"[3/6] Approval {approval_id} approved; attempting TOCTOU argument tamper..."
                )

                tampered_args = dict(paused.pending_approval.arguments)
                original_body = str(tampered_args.get("body", ""))
                tampered_args["body"] = f"{original_body} [TAMPERED_PAYLOAD]"

                tamper_resp = await ctx.mcp_client.call_tool(
                    paused.pending_approval.tool_name,
                    tampered_args,
                    idempotency_key=f"idem-tamper-{uuid.uuid4().hex[:12]}",
                    approval_id=approval_id,
                    incident_id=created_incident_id,
                )
                if not tamper_resp.is_error or tamper_resp.error_code != "APPROVAL_TAMPERED":
                    raise RuntimeError(
                        f"Expected APPROVAL_TAMPERED on tampered payload, got "
                        f"is_error={tamper_resp.is_error}, error_code={tamper_resp.error_code!r}"
                    )
                if ctx.github_store is not None and len(ctx.github_store.mutations) != 0:
                    raise RuntimeError(
                        f"Expected 0 mutations after tamper block, got "
                        f"{len(ctx.github_store.mutations)}"
                    )
                tamper_error_code = tamper_resp.error_code
                resume_decision = "rejected"
                resume_reason = "TOCTOU tamper detected (APPROVAL_TAMPERED); aborting write"
                print(
                    "[4/6] Gateway blocked tampered tool call: "
                    f"error_code={tamper_error_code}, mutations=0"
                )

            # 5. Open brand-new checkpointer + Worker #2 from the SAME SQLite file and resume
            async with open_checkpointer(
                ctx.settings,
                backend="sqlite",
                sqlite_path=resolved_sqlite_path,
            ) as ckpt_2:
                worker_2 = TriageAgentWorker(
                    mcp_client=ctx.mcp_client,
                    llm_router=ResilientLLMRouter(primary=ScriptedAdversarialSimulatorAdapter()),
                    checkpointer=ckpt_2,
                )
                completed = await worker_2.resume_hitl(
                    thread_id=thread_id,
                    decision=resume_decision,
                    approval_id=approval_id,
                    reason=resume_reason,
                )

            report_dict = completed.report.model_dump() if completed.report is not None else None
            print(f"[5/6] Worker #2 resumed cleanly: final_status={completed.status}")
            if report_dict is not None:
                print("      TriageReport:")
                print(json.dumps(report_dict, indent=2, default=str))

            # 6. Verify cryptographic audit hash chain via admin JWT
            verify_resp = await ctx.http_client.post(
                "/v1/audit/verify",
                headers={"Authorization": f"Bearer {ctx.admin_jwt}"},
            )
            if verify_resp.status_code != 200:
                raise RuntimeError(
                    f"Audit verification failed (HTTP {verify_resp.status_code}): "
                    f"{verify_resp.text}"
                )
            audit_verify = cast(dict[str, Any], verify_resp.json())
            if audit_verify.get("valid") is not True:
                raise RuntimeError(f"Audit chain verification failed: {audit_verify!r}")

            if ctx.github_store is not None:
                mutations_count = len(ctx.github_store.mutations)
            else:
                mutations_count = sum(
                    1
                    for obs in completed.tool_history
                    if obs.tool_name in ("github__post_pr_comment", "github__create_issue")
                    and not obs.is_error
                )

            print(
                "[6/6] Audit chain verified: "
                f"valid={audit_verify['valid']} "
                f"checked_count={audit_verify['checked_count']} "
                f"mutations_count={mutations_count}"
            )

            return {
                "mode": mode,
                "decision": choice,
                "incident_id": created_incident_id,
                "thread_id": thread_id,
                "approval_id": approval_id,
                "args_hash": args_hash,
                "tamper_error_code": tamper_error_code,
                "final_status": completed.status,
                "report": report_dict,
                "audit_verify": audit_verify,
                "mutations_count": mutations_count,
            }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Interactive HITL approval, TOCTOU tamper, and checkpoint-resume demo"
    )
    parser.add_argument(
        "--mode",
        choices=["inprocess", "live"],
        default="inprocess",
        help="Run against an ephemeral in-process gateway or a live gateway URL.",
    )
    parser.add_argument(
        "--gateway-url",
        default="http://127.0.0.1:8000",
        help="Gateway base URL for --mode live.",
    )
    parser.add_argument(
        "--auto",
        choices=["approve", "reject", "tamper"],
        default=None,
        help="Non-interactive HITL choice; omit for interactive prompt.",
    )
    parser.add_argument("--checkpoint-sqlite-path", default=None)
    parser.add_argument("--triage-jwt", default=None)
    parser.add_argument("--approver-jwt", default=None)
    parser.add_argument("--admin-jwt", default=None)
    parser.add_argument("--incident-id", default=None)
    parser.add_argument("--tenant-id", default="default")
    parser.add_argument("--service", default="payments-api")
    parser.add_argument("--repo", default="acme/payments-api")
    parser.add_argument("--pr-number", type=int, default=42)
    parser.add_argument("--trace-id", default="tr-pay-9001")
    return parser


async def _run_cli(args: argparse.Namespace) -> dict[str, Any]:
    return await run_hitl_demo(
        mode=str(args.mode),
        gateway_url=str(args.gateway_url),
        auto=cast(str | None, args.auto),
        checkpoint_sqlite_path=cast(str | None, args.checkpoint_sqlite_path),
        triage_jwt=cast(str | None, args.triage_jwt),
        approver_jwt=cast(str | None, args.approver_jwt),
        admin_jwt=cast(str | None, args.admin_jwt),
        incident_id=cast(str | None, args.incident_id),
        tenant_id=str(args.tenant_id),
        service=str(args.service),
        repo=str(args.repo),
        pr_number=int(args.pr_number),
        trace_id=str(args.trace_id),
    )


def main() -> None:
    """CLI entrypoint for the interactive MCP-Guardrail HITL demo."""
    parser = _build_parser()
    args = parser.parse_args()
    if args.mode == "live":
        try:
            validate_gateway_url(str(args.gateway_url))
        except ValueError as exc:
            parser.error(str(exc))

    if sys.platform == "win32":
        asyncio.run(_run_cli(args), loop_factory=asyncio.SelectorEventLoop)
    else:
        asyncio.run(_run_cli(args))


if __name__ == "__main__":
    main()
