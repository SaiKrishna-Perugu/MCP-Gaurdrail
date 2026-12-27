"""Pin every downstream tool to the exact definition that was reviewed."""

import hashlib
import json
import re
from pathlib import Path

from mcp import types

from apps.shared.canonical import canonical_json_bytes

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


def compute_tool_hash(tool: types.Tool) -> str:
    """Hash everything an agent is shown about a tool, including its description."""
    definition = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
    return hashlib.sha256(canonical_json_bytes(definition)).hexdigest()


def load_tool_lock(path: str | None) -> dict[str, str] | None:
    """Load approved tool hashes. An empty path turns pinning off."""
    if not path or not path.strip():
        return None
    try:
        raw = json.loads(Path(path.strip()).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"TOOL_LOCK_PATH could not be read: {exc}") from exc
    if (
        not isinstance(raw, dict)
        or not raw
        or not all(isinstance(v, str) and _SHA256_RE.fullmatch(v) for v in raw.values())
    ):
        raise ValueError("TOOL_LOCK_PATH must map each <server>__<tool> name to a SHA-256 hash")
    return raw
