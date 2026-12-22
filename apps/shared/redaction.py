"""Deterministic multi-pass recursive PII and secret redaction."""

import json
import re
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, Field

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "private_key",
        "client_secret",
        "db_password",
        "cookie",
        "set_cookie",
    }
)

_MAX_JSON_RECURSION_DEPTH = 6
_MAX_CONTAINER_DEPTH = 32

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_ANTHROPIC_KEY_RE = re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")
_OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]+\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_DB_URL_RE = re.compile(
    r"((?:postgres|postgresql|mysql|mongodb|redis)(?:\+[a-z0-9]+)?)://([^:\s/@]+):([^@\s]+)@"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_IN_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_IN_AADHAAR_RE = re.compile(
    r"(?<![\d.-])(?<!\d[ -])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![ -]?\d)(?![\d.-])"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CC_CANDIDATE_RE = re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.])")
_PASSWORD_PHRASE_RE = re.compile(
    r"(?i)\b(password|passwd|passphrase)(?:\s+(?:is|was)\s+|\s*[:=]\s*)([^\s,;\"']{3,64})"
)

_PASSWORD_STOPWORDS: frozenset[str] = frozenset(
    {
        "required",
        "invalid",
        "missing",
        "expired",
        "empty",
        "blank",
        "incorrect",
        "wrong",
        "unknown",
        "none",
        "null",
        "true",
        "false",
        "set",
        "unset",
        "redacted",
        "masked",
        "hidden",
        "disabled",
        "enabled",
        "optional",
        "needed",
        "verified",
        "valid",
        "unchanged",
        "reset",
        "changed",
        "updated",
    }
)

_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


class RedactionSummary(BaseModel):
    """Telemetry summary of redactions applied to a payload."""

    redacted_count: int = 0
    categories: list[str] = Field(default_factory=list)
    keys_redacted: int = 0
    patterns_redacted: int = 0


class _RedactionTracker:
    def __init__(self) -> None:
        self.keys_redacted = 0
        self.patterns_redacted = 0
        self.categories: set[str] = set()

    def record_key(self) -> None:
        self.keys_redacted += 1
        self.categories.add("SENSITIVE_KEY")

    def record_pattern(self, category: str, count: int = 1) -> None:
        if count > 0:
            self.patterns_redacted += count
            self.categories.add(category)

    def to_summary(self) -> RedactionSummary:
        return RedactionSummary(
            redacted_count=self.keys_redacted + self.patterns_redacted,
            categories=sorted(self.categories),
            keys_redacted=self.keys_redacted,
            patterns_redacted=self.patterns_redacted,
        )


def _passes_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _verhoeff_valid(digits: str) -> bool:
    """Validate a 12-digit Indian Aadhaar number using the Verhoeff checksum."""
    if len(digits) != 12 or not digits.isdigit():
        return False
    checksum = 0
    for idx, ch in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


def _sub_pattern(
    text: str,
    pattern: re.Pattern[str],
    replacement: str | Callable[[re.Match[str]], str],
    category: str,
    tracker: _RedactionTracker,
) -> str:
    count = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal count
        result = replacement(match) if callable(replacement) else replacement
        if result != match.group(0):
            count += 1
        return result

    updated = pattern.sub(_repl, text)
    tracker.record_pattern(category, count)
    return updated


def _redact_aadhaar(text: str, tracker: _RedactionTracker) -> str:
    def _repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if _verhoeff_valid(digits):
            return "[REDACTED:IN_AADHAAR]"
        return raw

    return _sub_pattern(text, _IN_AADHAAR_RE, _repl, "IN_AADHAAR", tracker)


def _redact_credit_cards(text: str, tracker: _RedactionTracker) -> str:
    def _repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if _passes_luhn(digits):
            return "[REDACTED:CREDIT_CARD]"
        return raw

    return _sub_pattern(text, _CC_CANDIDATE_RE, _repl, "CREDIT_CARD", tracker)


def _redact_password_phrases(text: str, tracker: _RedactionTracker) -> str:
    def _repl(match: re.Match[str]) -> str:
        raw_val = match.group(2)
        if raw_val.startswith("[REDACTED:"):
            return match.group(0)
        stripped = raw_val.rstrip(".!?,;:")
        if not stripped or stripped.lower() in _PASSWORD_STOPWORDS:
            return match.group(0)
        prefix = match.group(0)[: match.start(2) - match.start(0)]
        suffix = raw_val[len(stripped) :]
        return f"{prefix}[REDACTED:PASSWORD_PHRASE]{suffix}"

    return _sub_pattern(text, _PASSWORD_PHRASE_RE, _repl, "PASSWORD_PHRASE", tracker)


def _redact_plain_text(text: str, tracker: _RedactionTracker) -> str:
    out = text
    out = _sub_pattern(out, _PEM_KEY_RE, "[REDACTED:PEM_KEY]", "PEM_KEY", tracker)
    out = _sub_pattern(out, _AWS_KEY_RE, "[REDACTED:AWS_KEY]", "AWS_KEY", tracker)
    out = _sub_pattern(out, _GITHUB_TOKEN_RE, "[REDACTED:GITHUB_TOKEN]", "GITHUB_TOKEN", tracker)
    out = _sub_pattern(out, _ANTHROPIC_KEY_RE, "[REDACTED:ANTHROPIC_KEY]", "ANTHROPIC_KEY", tracker)
    out = _sub_pattern(out, _OPENAI_KEY_RE, "[REDACTED:API_KEY]", "API_KEY", tracker)
    out = _sub_pattern(
        out, _GOOGLE_API_KEY_RE, "[REDACTED:GOOGLE_API_KEY]", "GOOGLE_API_KEY", tracker
    )
    out = _sub_pattern(out, _SLACK_TOKEN_RE, "[REDACTED:SLACK_TOKEN]", "SLACK_TOKEN", tracker)
    out = _sub_pattern(out, _JWT_RE, "[REDACTED:JWT]", "JWT", tracker)
    out = _sub_pattern(
        out,
        _DB_URL_RE,
        r"\1://[REDACTED:DB_CREDENTIALS]@",
        "DB_CREDENTIALS",
        tracker,
    )
    out = _sub_pattern(out, _BEARER_RE, "Bearer [REDACTED:BEARER_TOKEN]", "BEARER_TOKEN", tracker)
    out = _sub_pattern(out, _SSN_RE, "[REDACTED:SSN]", "SSN", tracker)
    out = _sub_pattern(out, _IN_PAN_RE, "[REDACTED:IN_PAN]", "IN_PAN", tracker)
    out = _redact_aadhaar(out, tracker)
    out = _redact_credit_cards(out, tracker)
    out = _sub_pattern(out, _EMAIL_RE, "[REDACTED:EMAIL]", "EMAIL", tracker)
    out = _redact_password_phrases(out, tracker)
    return out


def _redact_string(text: str, tracker: _RedactionTracker, json_depth: int) -> str:
    if json_depth < _MAX_JSON_RECURSION_DEPTH and ("{" in text or "[" in text):
        decoder = json.JSONDecoder()
        parts: list[str] = []
        idx = 0
        length = len(text)
        found_json = False

        while idx < length:
            next_brace = text.find("{", idx)
            next_bracket = text.find("[", idx)
            candidates = [pos for pos in (next_brace, next_bracket) if pos != -1]
            if not candidates:
                parts.append(_redact_plain_text(text[idx:], tracker))
                break

            start = min(candidates)
            if start > idx:
                parts.append(_redact_plain_text(text[idx:start], tracker))

            try:
                parsed, end_idx = decoder.raw_decode(text, start)
            except json.JSONDecodeError:
                parts.append(_redact_plain_text(text[start : start + 1], tracker))
                idx = start + 1
                continue

            if isinstance(parsed, (dict, list)):
                found_json = True
                redacted_inner = _redact_recursive(
                    parsed, tracker, container_depth=0, json_depth=json_depth + 1
                )
                parts.append(json.dumps(redacted_inner, ensure_ascii=False))
                idx = end_idx
            else:
                parts.append(_redact_plain_text(text[start:end_idx], tracker))
                idx = end_idx

        if found_json:
            return "".join(parts)

    return _redact_plain_text(text, tracker)


def _redact_recursive(
    value: Any,
    tracker: _RedactionTracker,
    container_depth: int,
    json_depth: int,
) -> Any:
    if container_depth > _MAX_CONTAINER_DEPTH:
        return "[REDACTED:MAX_DEPTH]"

    if isinstance(value, str):
        return _redact_string(value, tracker, json_depth=json_depth)
    if isinstance(value, list):
        return [_redact_recursive(item, tracker, container_depth + 1, json_depth) for item in value]
    if isinstance(value, tuple):
        return [_redact_recursive(item, tracker, container_depth + 1, json_depth) for item in value]
    if isinstance(value, dict):
        redacted_dict: dict[str, Any] = {}
        for key, val in value.items():
            key_str = str(key)
            normalized_key = key_str.lower().strip().replace("-", "_")
            if normalized_key in SENSITIVE_KEYS:
                tracker.record_key()
                redacted_dict[key_str] = "[REDACTED:SENSITIVE_KEY]"
            else:
                redacted_dict[key_str] = _redact_recursive(
                    val, tracker, container_depth + 1, json_depth
                )
        return redacted_dict
    return value


def redact_value(value: Any) -> tuple[Any, RedactionSummary]:
    """Deterministically redact secrets and PII from arbitrary nested structures."""
    tracker = _RedactionTracker()
    redacted = _redact_recursive(value, tracker, container_depth=0, json_depth=0)
    return redacted, tracker.to_summary()
