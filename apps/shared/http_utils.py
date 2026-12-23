"""Shared SSRF-safe base URL validation and bounded HTTP reads."""

import ipaddress
from urllib.parse import urlsplit, urlunsplit

import httpx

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
    """Validate and normalize an upstream base URL with SSRF protections.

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


async def read_bounded_response(
    response: httpx.Response,
    *,
    max_bytes: int = 262_144,
    label: str = "response",
) -> bytes:
    """Stream an httpx.Response body enforcing a strict byte ceiling."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")

    raw_len = response.headers.get("content-length")
    if raw_len is not None:
        try:
            if int(raw_len) > max_bytes:
                raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
        except ValueError as exc:
            if "exceeds maximum" in str(exc):
                raise

    buf = bytearray()
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
        buf.extend(chunk)
    return bytes(buf)
