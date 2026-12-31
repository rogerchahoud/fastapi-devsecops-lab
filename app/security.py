"""Security middleware and SSRF outbound URL validation."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Awaitable, Callable
from urllib.parse import urlparse

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app import config


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply baseline defensive HTTP headers to all API responses."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"
        return response


def _is_disallowed_ip(raw_ip: str) -> bool:
    """Return True if an IP address is non-public or special-purpose."""
    addr = ipaddress.ip_address(raw_ip)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_webhook_url(
    raw_url: str,
    allowed_hosts: frozenset[str] = config.ALLOWED_WEBHOOK_HOSTS,
) -> str:
    """Validate an outbound webhook URL against strict SSRF protections.

    Controls enforced:
    1. HTTPS scheme only.
    2. Reject embedded credentials (userinfo).
    3. Exact hostname allowlist check.
    4. DNS resolution check rejecting private, loopback, link-local, and reserved IPs.
    """
    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS webhook URLs are allowed")

    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in webhook URLs are not allowed")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise ValueError("Webhook URL must include a valid hostname")

    if hostname not in allowed_hosts:
        raise ValueError(f"Host '{hostname}' is not in the webhook allowlist")

    port = parsed.port if parsed.port is not None else 443
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("Failed to resolve webhook hostname") from exc

    if not addr_info:
        raise ValueError("Webhook hostname did not resolve to any address")

    for entry in addr_info:
        ip_str = str(entry[4][0])
        if _is_disallowed_ip(ip_str):
            raise ValueError("Webhook hostname resolves to a disallowed IP range")

    return raw_url.strip()
