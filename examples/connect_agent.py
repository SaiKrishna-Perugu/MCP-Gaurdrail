"""Connect any agent to the gateway, using only httpx and the official MCP client.

Copy this file into your own project; it imports nothing from this repository.

    python examples/connect_agent.py --incident-id inc_... --repo acme/payments-api --pr 42

Set GATEWAY_URL, AGENT_CLIENT_ID, and AGENT_CLIENT_SECRET first.
"""

import argparse
import asyncio
import json
import os
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client


class GuardedTools:
    """The agent's only way to reach tools. It never holds a GitHub or logging credential."""

    def __init__(
        self,
        gateway_url: str,
        client_id: str,
        client_secret: str,
        *,
        client_factory: Any = httpx.AsyncClient,
    ) -> None:
        self._url = gateway_url.rstrip("/")
        self._credentials = {"client_id": client_id, "client_secret": client_secret}
        self._client_factory = client_factory
        self._token = ""
        self._renew_at = 0.0

    async def _headers(self) -> dict[str, str]:
        """Exchange the agent's ID and secret for a short-lived token, and reuse it."""
        if time.monotonic() < self._renew_at:
            return {"Authorization": f"Bearer {self._token}"}
        async with self._client_factory(timeout=30.0) as http:
            resp = await http.post(
                f"{self._url}/v1/auth/token",
                json={"grant_type": "client_credentials", **self._credentials},
            )
        resp.raise_for_status()
        body = resp.json()
        self._token = body["access_token"]
        self._renew_at = time.monotonic() + body["expires_in"] / 2
        return {"Authorization": f"Bearer {self._token}"}

    async def list_tools(self) -> list[str]:
        """Return only the tools this agent's role may use."""
        async with (
            streamablehttp_client(
                f"{self._url}/mcp",
                headers=await self._headers(),
                httpx_client_factory=self._client_factory,
            ) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            return [tool.name for tool in (await session.list_tools()).tools]

    async def call(
        self,
        tool: str,
        arguments: dict[str, Any],
        *,
        incident_id: str,
        idempotency_key: str | None = None,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        """Call one tool. A refusal comes back as {"code": ..., "message": ..., "details": ...}."""
        headers = await self._headers()
        headers["X-Incident-Id"] = incident_id
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if approval_id:
            headers["X-Approval-Id"] = approval_id
        async with (
            streamablehttp_client(
                f"{self._url}/mcp", headers=headers, httpx_client_factory=self._client_factory
            ) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            result = await session.call_tool(tool, arguments)
        text = "".join(getattr(block, "text", "") for block in result.content)
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = {"text": text}
        if not isinstance(payload, dict):
            payload = {"result": payload}
        if result.isError:
            payload.setdefault("code", "TOOL_ERROR")
        return payload

    async def write_with_approval(
        self,
        tool: str,
        arguments: dict[str, Any],
        *,
        incident_id: str,
        poll_seconds: float = 5.0,
        max_wait_seconds: float = 900.0,
        on_waiting: Callable[[str], Awaitable[None]] | None = None,
    ) -> dict[str, Any]:
        """Ask for a write, wait for a person to decide, then run exactly what they approved.

        Use on_waiting to tell the approvers, for example with a chat message.
        """
        # One key for both attempts, so a retry can never post twice.
        key = f"agent-{uuid.uuid4().hex}"
        first = await self.call(tool, arguments, incident_id=incident_id, idempotency_key=key)
        if first.get("code") != "APPROVAL_REQUIRED":
            return first

        approval_id = str(first["details"]["approval_id"])
        give_up_at = time.monotonic() + max_wait_seconds
        print(f"Waiting for a person to decide on {approval_id} at {self._url}/ui")
        if on_waiting is not None:
            await on_waiting(approval_id)
        while True:
            async with self._client_factory(timeout=30.0) as http:
                resp = await http.get(
                    f"{self._url}/v1/approvals/{approval_id}", headers=await self._headers()
                )
            resp.raise_for_status()
            status = resp.json()["status"]
            if status == "approved":
                return await self.call(
                    tool,
                    arguments,
                    incident_id=incident_id,
                    idempotency_key=key,
                    approval_id=approval_id,
                )
            if status != "pending":
                return {"code": "NOT_APPROVED", "message": f"The request was {status}."}
            if time.monotonic() >= give_up_at:
                return {"code": "NOT_APPROVED", "message": "Nobody decided in time."}
            await asyncio.sleep(poll_seconds)


async def _main(args: argparse.Namespace) -> None:
    tools = GuardedTools(
        os.environ["GATEWAY_URL"],
        os.environ["AGENT_CLIENT_ID"],
        os.environ["AGENT_CLIENT_SECRET"],
    )
    print("Tools this agent may use:", ", ".join(await tools.list_tools()))

    target = {"repo": args.repo, "pr_number": args.pr}
    pull_request = await tools.call("github__get_pr", target, incident_id=args.incident_id)
    print("Read, no approval needed:", json.dumps(pull_request)[:300])

    outcome = await tools.write_with_approval(
        "github__post_pr_comment",
        {**target, "body": "This change may be related to the incident."},
        incident_id=args.incident_id,
    )
    print("Write result:", json.dumps(outcome)[:300])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Connect an agent to the gateway")
    parser.add_argument("--incident-id", required=True)
    parser.add_argument("--repo", default="acme/payments-api")
    parser.add_argument("--pr", type=int, default=42)
    asyncio.run(_main(parser.parse_args()))
