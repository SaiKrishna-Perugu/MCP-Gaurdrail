"""Shared SSRF validation, bounded HTTP reading, and error mapping for south connectors."""

import ipaddress
from typing import NoReturn
from urllib.parse import urlsplit, urlunsplit

import httpx

from apps.shared.redaction import redact_value

_BLOCKED_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
    }
)


def validate_base_url(raw_url: str, *, allow_http: bool = False) -> str:
    """Validate and normalize an upstream connector base URL with SSRF protections.

    Blocks cloud IMDS hostnames, link-local/unspecified/multicast IPs, embedded
    credentials, query strings, and fragments while allowing RFC-1918 private IPs
    for internal GitHub Enterprise Server and VPC-hosted OpenSearch clusters.
    """
    candidate = raw_url.strip()
    if not candidate:
        raise ValueError("Upstream base URL must not be empty")

    parsed = urlsplit(candidate)
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise ValueError(
            f"Unsupported URL scheme '{parsed.scheme}'; allowed: {sorted(allowed_schemes)}"
        )

    if not parsed.netloc or not parsed.hostname:
        raise ValueError("Upstream base URL must include a valid hostname")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Upstream base URL must not contain embedded credentials")

    if parsed.query or parsed.fragment:
        raise ValueError("Upstream base URL must not contain query parameters or fragments")

    host = parsed.hostname.lower().rstrip(".")
    if not host or host in _BLOCKED_HOSTS:
        raise ValueError(f"Blocked upstream host '{parsed.hostname}'")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise ValueError(f"Blocked IP literal '{parsed.hostname}'")
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None and (
            mapped.is_link_local
            or mapped.is_unspecified
            or mapped.is_multicast
            or str(mapped) in _BLOCKED_HOSTS
        ):
            raise ValueError(f"Blocked IP literal '{parsed.hostname}'")

    normalized_path = parsed.path.rstrip("/")
    return urlunsplit((scheme, parsed.netloc, normalized_path, "", ""))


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
