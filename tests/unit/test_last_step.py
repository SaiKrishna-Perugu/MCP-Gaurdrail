"""On its last step the real AI can only write its report."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from apps.agent_worker import AnthropicClaudeAdapter, GoogleGeminiAdapter, TriageState

LAST_STEP = "This is the last step"


def _state(step_count: int) -> TriageState:
    return {
        "incident_id": "inc-1",
        "title": "t",
        "description": "d",
        "service": "payments-api",
        "tool_history": [],
        "available_tools": [{"name": "logs__query_logs", "inputSchema": {"type": "object"}}],
        "step_count": step_count,
        "max_steps": 8,
    }


async def _gemini_request(step_count: int) -> tuple[list[str], str]:
    client = MagicMock()
    client.aio.models.generate_content = AsyncMock(
        return_value=SimpleNamespace(function_calls=[], usage_metadata=None, text="done")
    )
    await GoogleGeminiAdapter(api_key="k", client=client).decide(_state(step_count))
    config = client.aio.models.generate_content.call_args.kwargs["config"]
    names = [d.name for d in config.tools[0].function_declarations]
    return names, str(config.system_instruction)


async def _claude_request(step_count: int) -> tuple[list[str], str]:
    client = MagicMock()
    client.messages.create = AsyncMock(
        return_value=SimpleNamespace(
            content=[], usage=SimpleNamespace(input_tokens=1, output_tokens=1)
        )
    )
    await AnthropicClaudeAdapter(api_key="k", client=client).decide(_state(step_count))
    sent = client.messages.create.call_args.kwargs
    return [tool["name"] for tool in sent["tools"]], str(sent["system"])


async def test_only_the_last_step_is_limited_to_the_report() -> None:
    for request in (_gemini_request, _claude_request):
        tools, instructions = await request(6)
        assert tools == ["logs__query_logs", "finalize_triage"]
        assert LAST_STEP not in instructions
        tools, instructions = await request(7)
        assert tools == ["finalize_triage"]
        assert LAST_STEP in instructions
