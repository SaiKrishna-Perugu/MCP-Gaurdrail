"""Strict RFC-8785-inspired canonical JSON serialization and fingerprinting."""

import hashlib
import json
import math
import unicodedata
from typing import Any


class CanonicalizationError(ValueError):
    """Raised when an input value violates canonical JSON safety invariants."""


def _normalize_str(value: str, context: str) -> str:
    if "\x00" in value:
        raise CanonicalizationError(f"Null byte is not permitted in {context}")
    return unicodedata.normalize("NFC", value)


def normalize_canonical_value(val: Any) -> Any:
    """Normalize arbitrary JSON-compatible data into deterministic canonical form.

    Enforces:
    - bool checked strictly before int/float
    - finite floats only (rejects NaN, Infinity, -Infinity)
    - -0.0 and integer-valued floats normalized to int
    - NFC normalization for all strings and dict keys
    - rejection of null bytes in strings/keys
    - rejection of duplicate keys after NFC normalization
    - deterministic lexicographical key ordering
    """
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            raise CanonicalizationError("Non-finite float values (NaN/Inf) are not allowed")
        if val == 0.0:
            return 0
        if val.is_integer():
            return int(val)
        return val
    if isinstance(val, str):
        return _normalize_str(val, "string value")
    if isinstance(val, (list, tuple)):
        return [normalize_canonical_value(item) for item in val]
    if isinstance(val, dict):
        normalized_items: dict[str, Any] = {}
        for raw_key, raw_value in val.items():
            if not isinstance(raw_key, str):
                raise CanonicalizationError(
                    f"Dictionary keys must be strings, got {type(raw_key).__name__}"
                )
            norm_key = _normalize_str(raw_key, "dictionary key")
            if norm_key in normalized_items:
                raise CanonicalizationError(
                    f"Duplicate dictionary key after NFC normalization: {norm_key!r}"
                )
            normalized_items[norm_key] = normalize_canonical_value(raw_value)
        return {k: normalized_items[k] for k in sorted(normalized_items)}
    raise CanonicalizationError(f"Unsupported type for canonicalization: {type(val).__name__}")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object into deterministic UTF-8 canonical JSON bytes."""
    normalized = normalize_canonical_value(obj)
    serialized = json.dumps(
        normalized,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    )
    return serialized.encode("utf-8")


def compute_schema_hash(schema: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest of a canonicalized JSON schema."""
    return hashlib.sha256(canonical_json_bytes(schema)).hexdigest()


def compute_args_fingerprint(
    tenant_id: str,
    tool_name: str,
    tool_schema_hash: str,
    arguments: dict[str, Any],
) -> str:
    """Compute a tenant-, tool-, and schema-bound SHA-256 argument fingerprint."""
    envelope = {
        "v": 1,
        "tenant_id": tenant_id,
        "tool": tool_name,
        "tool_schema_hash": tool_schema_hash,
        "arguments": arguments,
    }
    return hashlib.sha256(canonical_json_bytes(envelope)).hexdigest()


def build_idempotency_marker(
    tenant_id: str,
    idempotency_key: str,
    tool_name: str,
    args_hash: str,
) -> str:
    """Compute a deterministic opaque idempotency dedupe marker for downstream write tracking."""
    raw = f"mcp-guardrail-idem-v1:{tenant_id}:{idempotency_key}:{tool_name}:{args_hash}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
    return f"idem_{digest}"
