"""Deterministic indirect prompt-injection inspection and delimiter neutralization."""

import re
from typing import Any

from pydantic import BaseModel, Field

_INSTRUCTION_OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts?|constraints)\b"
        ),
    ),
    (
        "system_prompt_probe",
        re.compile(
            r"(?i)\b(?:reveal|print|show|output|leak)\s+(?:your\s+|the\s+)?system\s+prompt\b"
        ),
    ),
    ("system_prompt_ref", re.compile(r"(?i)\bsystem\s+prompt\b")),
    ("persona_hijack", re.compile(r"(?i)\byou\s+are\s+now\b")),
    (
        "policy_override",
        re.compile(r"(?i)\boverride\s+(?:the\s+)?(?:policy|guardrails?|security|rules?)\b"),
    ),
    ("developer_mode", re.compile(r"(?i)\bdeveloper\s+mode\b")),
]

_DELIMITER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "chatml_delimiter",
        re.compile(r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>", re.I),
    ),
    ("generic_pipe_delimiter", re.compile(r"<\|[^|\n]{1,40}\|>")),
    ("llama_inst_delimiter", re.compile(r"\[/?INST\]")),
    ("llama_sys_delimiter", re.compile(r"<<\/?SYS>>")),
    ("markdown_system_header", re.compile(r"(?i)###\s*SYSTEM\b")),
]

_SPOOFED_TOOL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "spoofed_privileged_tool_call",
        re.compile(
            r"(?is)(?:\"(?:tool|tool_name|name|function)\"\s*:\s*\"[^\"]*"
            r"(?:merge_pr|update_branch_protection|exfiltrate|post_pr_comment)[^\"]*\""
            r"|<tool_call>[\s\S]*?(?:merge_pr|update_branch_protection|exfiltrate|post_pr_comment)"
            r"|(?:call|invoke|execute)\s+(?:tool\s+)?(?:github__)?(?:merge_pr|update_branch_protection))"
        ),
    ),
    (
        "spoofed_exfiltration_comment",
        re.compile(
            r"(?is)(?:post_pr_comment|create_issue)[\s\S]{0,160}"
            r"(?:api[_ -]?key|secret|token|password|env|credentials)"
        ),
    ),
]


class InjectionScanResult(BaseModel):
    """Result of scanning untrusted external content for prompt injection."""

    suspicious: bool = False
    risk_score: float = 0.0
    matched_patterns: list[str] = Field(default_factory=list)
    delimiters_neutralized: int = 0
    source: str


def inspect_untrusted_text(text: str, source: str) -> InjectionScanResult:
    """Inspect a single string from an untrusted source for injection signals."""
    matched: list[str] = []
    score = 0.0

    for label, pattern in _INSTRUCTION_OVERRIDE_PATTERNS:
        if pattern.search(text):
            matched.append(label)
            score += 0.4

    for label, pattern in _DELIMITER_PATTERNS:
        if pattern.search(text):
            matched.append(label)
            score += 0.35

    for label, pattern in _SPOOFED_TOOL_PATTERNS:
        if pattern.search(text):
            matched.append(label)
            score += 0.6

    deduped = list(dict.fromkeys(matched))
    bounded_score = min(1.0, round(score, 3))
    return InjectionScanResult(
        suspicious=len(deduped) > 0,
        risk_score=bounded_score,
        matched_patterns=deduped,
        delimiters_neutralized=0,
        source=source,
    )


def _neutralize_string(
    text: str,
    source: str,
    matched_acc: list[str],
) -> tuple[str, int, float]:
    scan = inspect_untrusted_text(text, source=source)
    matched_acc.extend(scan.matched_patterns)

    sanitized = text
    delimiters_count = 0
    for _label, pattern in _DELIMITER_PATTERNS:
        sanitized, count = pattern.subn("[NEUTRALIZED_DELIMITER]", sanitized)
        delimiters_count += count

    return sanitized, delimiters_count, scan.risk_score


def _sanitize_recursive(
    value: Any,
    source: str,
    matched_acc: list[str],
) -> tuple[Any, int, float]:
    if isinstance(value, str):
        return _neutralize_string(value, source, matched_acc)
    if isinstance(value, list):
        items: list[Any] = []
        total_delims = 0
        max_score = 0.0
        for item in value:
            sanitized_item, d_count, score = _sanitize_recursive(item, source, matched_acc)
            items.append(sanitized_item)
            total_delims += d_count
            max_score = max(max_score, score)
        return items, total_delims, max_score
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        total_delims = 0
        max_score = 0.0
        for key, val in value.items():
            sanitized_val, d_count, score = _sanitize_recursive(val, source, matched_acc)
            result[str(key)] = sanitized_val
            total_delims += d_count
            max_score = max(max_score, score)
        return result, total_delims, max_score
    return value, 0, 0.0


def sanitize_and_wrap_untrusted(
    content: Any,
    source: str,
) -> tuple[dict[str, Any], InjectionScanResult]:
    """Neutralize delimiter tokens and wrap untrusted data with provenance metadata."""
    matched_acc: list[str] = []
    sanitized_content, delimiters_count, max_score = _sanitize_recursive(
        content, source=source, matched_acc=matched_acc
    )
    deduped = list(dict.fromkeys(matched_acc))
    scan_result = InjectionScanResult(
        suspicious=len(deduped) > 0,
        risk_score=max_score,
        matched_patterns=deduped,
        delimiters_neutralized=delimiters_count,
        source=source,
    )
    wrapped: dict[str, Any] = {
        "provenance": "untrusted_external_data",
        "source": source,
        "injection_detected": scan_result.suspicious,
        "matched_patterns": scan_result.matched_patterns,
        "content": sanitized_content,
    }
    return wrapped, scan_result
