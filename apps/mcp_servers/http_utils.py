"""Shared SSRF validation, bounded HTTP reading, and error mapping for south connectors."""

from typing import NoReturn

import httpx

from apps.shared.http_utils import _BLOCKED_HOSTS as _BLOCKED_HOSTS
from apps.shared.http_utils import validate_base_url as validate_base_url
from apps.shared.redaction import redact_value


async def read_bounded_bytes(
    response: httpx.Response,
    max_bytes: int,
    *,
    truncate: bool = False,
) -> tuple[bytes, bool]:
    """Stream an httpx.Response body with a strict byte ceiling.

    When ``truncate=False`` (default), raises ``RuntimeError`` if Content-Length or
    streamed bytes exceed ``max_bytes``. When ``truncate=True``, returns up to
    ``max_bytes`` bytes along with a boolean indicating whether truncation occurred.
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")

    raw_content_length = response.headers.get("content-length")
    if raw_content_length is not None:
        try:
            content_length = int(raw_content_length)
        except ValueError:
            content_length = -1
        if not truncate and content_length > max_bytes:
            raise RuntimeError(
                f"Upstream response Content-Length ({content_length}) exceeds limit ({max_bytes})"
            )

    buf = bytearray()
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue
        if truncate:
            remaining = max_bytes - len(buf)
            if remaining <= 0:
                return bytes(buf), True
            if len(chunk) > remaining:
                buf.extend(chunk[:remaining])
                return bytes(buf), True
            buf.extend(chunk)
        else:
            if len(buf) + len(chunk) > max_bytes:
                raise RuntimeError(f"Upstream response exceeded max_bytes limit ({max_bytes})")
            buf.extend(chunk)

    return bytes(buf), False


def extract_retry_after(headers: httpx.Headers) -> str | None:
    """Extract Retry-After or X-RateLimit-Reset header value if present."""
    for header_name in ("Retry-After", "X-RateLimit-Reset"):
        value = headers.get(header_name)
        if isinstance(value, str):
            stripped = value.strip()
            if stripped:
                return stripped
    return None


def raise_for_upstream_error(
    service: str,
    operation: str,
    response: httpx.Response,
    *,
    rate_limit_header: str | None = None,
    body_excerpt: str = "",
) -> NoReturn:
    """Map upstream HTTP >= 400 responses into scrubbed domain exceptions."""
    status = response.status_code
    if status == 404:
        raise ValueError(f"{service} {operation}: resource not found (HTTP 404)")

    if status == 429 or (status == 403 and rate_limit_header == "0"):
        retry_after = extract_retry_after(response.headers)
        retry_suffix = f" (retry_after={retry_after})" if retry_after else ""
        raise RuntimeError(
            f"{service} {operation}: upstream rate limit exceeded (HTTP {status}){retry_suffix}"
        )

    redacted_body, _summary = redact_value(body_excerpt[:512])
    safe_excerpt = str(redacted_body).replace("\r", " ").replace("\n", " ").strip()[:256]
    if safe_excerpt:
        raise RuntimeError(f"{service} {operation}: upstream HTTP {status}: {safe_excerpt}")
    raise RuntimeError(f"{service} {operation}: upstream HTTP {status}")
