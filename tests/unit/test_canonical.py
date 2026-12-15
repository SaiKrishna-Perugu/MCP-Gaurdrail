"""Unit tests for strict RFC-8785-inspired canonicalization and fingerprinting."""

import pytest

from apps.shared.canonical import (
    CanonicalizationError,
    canonical_json_bytes,
    compute_args_fingerprint,
    compute_schema_hash,
    normalize_canonical_value,
)


def test_key_ordering_equivalence() -> None:
    a = {"z": 1, "a": {"y": 2, "x": 3}}
    b = {"a": {"x": 3, "y": 2}, "z": 1}
    assert canonical_json_bytes(a) == canonical_json_bytes(b)
    assert canonical_json_bytes(a) == b'{"a":{"x":3,"y":2},"z":1}'


def test_float_int_and_negative_zero_normalization() -> None:
    assert normalize_canonical_value(1.0) == 1
    assert type(normalize_canonical_value(1.0)) is int
    assert normalize_canonical_value(42.0) == 42
    assert normalize_canonical_value(-0.0) == 0
    assert type(normalize_canonical_value(-0.0)) is int
    assert canonical_json_bytes({"n": 1.0, "z": -0.0}) == canonical_json_bytes({"n": 1, "z": 0})


def test_bool_distinct_from_int() -> None:
    assert normalize_canonical_value(True) is True
    assert normalize_canonical_value(False) is False
    assert canonical_json_bytes({"flag": True}) != canonical_json_bytes({"flag": 1})
    assert canonical_json_bytes({"flag": False}) != canonical_json_bytes({"flag": 0})


@pytest.mark.parametrize("bad_float", [float("nan"), float("inf"), float("-inf")])
def test_rejects_non_finite_floats(bad_float: float) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json_bytes({"val": bad_float})


def test_nfc_vs_nfd_equality_and_collision_rejection() -> None:
    nfc = "caf\u00e9"
    nfd = "cafe\u0301"
    assert nfc != nfd
    assert canonical_json_bytes({nfc: 1}) == canonical_json_bytes({nfd: 1})
    assert canonical_json_bytes({"v": nfc}) == canonical_json_bytes({"v": nfd})

    with pytest.raises(CanonicalizationError, match="Duplicate dictionary key"):
        canonical_json_bytes({nfc: 1, nfd: 2})


def test_rejects_null_bytes_in_strings_and_keys() -> None:
    with pytest.raises(CanonicalizationError, match="Null byte"):
        canonical_json_bytes({"ok": "bad\x00value"})

    with pytest.raises(CanonicalizationError, match="Null byte"):
        canonical_json_bytes({"bad\x00key": "ok"})


def test_args_fingerprint_binding() -> None:
    schema_hash = compute_schema_hash(
        {"type": "object", "properties": {"repo": {"type": "string"}}}
    )
    base = compute_args_fingerprint(
        tenant_id="tenant-a",
        tool_name="github__post_pr_comment",
        tool_schema_hash=schema_hash,
        arguments={"repo": "acme/payments-api", "pr": 42.0, "body": "LGTM"},
    )
    reordered = compute_args_fingerprint(
        tenant_id="tenant-a",
        tool_name="github__post_pr_comment",
        tool_schema_hash=schema_hash,
        arguments={"body": "LGTM", "pr": 42, "repo": "acme/payments-api"},
    )
    assert base == reordered

    diff_tenant = compute_args_fingerprint(
        tenant_id="tenant-b",
        tool_name="github__post_pr_comment",
        tool_schema_hash=schema_hash,
        arguments={"repo": "acme/payments-api", "pr": 42, "body": "LGTM"},
    )
    diff_tool = compute_args_fingerprint(
        tenant_id="tenant-a",
        tool_name="github__create_issue",
        tool_schema_hash=schema_hash,
        arguments={"repo": "acme/payments-api", "pr": 42, "body": "LGTM"},
    )
    diff_schema = compute_args_fingerprint(
        tenant_id="tenant-a",
        tool_name="github__post_pr_comment",
        tool_schema_hash="0" * 64,
        arguments={"repo": "acme/payments-api", "pr": 42, "body": "LGTM"},
    )
    diff_args = compute_args_fingerprint(
        tenant_id="tenant-a",
        tool_name="github__post_pr_comment",
        tool_schema_hash=schema_hash,
        arguments={"repo": "acme/payments-api", "pr": 43, "body": "LGTM"},
    )

    assert len({base, diff_tenant, diff_tool, diff_schema, diff_args}) == 5
