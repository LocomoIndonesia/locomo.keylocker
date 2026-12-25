"""Strict Anti-SSRF URL & Domain Allowlist Validator for HTTP/API Secret Proxy."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class SSRFBlockedError(Exception):
    """Raised when an outbound URL violates HTTPS, IP safety, or domain allowlist policy."""


def _is_forbidden_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    # Check IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_outbound_url(
    url: str,
    allowed_domains: list[str] | tuple[str, ...] = (),
    resolve_dns: bool = True,
) -> str:
    """Validate URL is strict HTTPS, matches item domain allowlist, and resolves only to public IPs."""
    raw = (url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise SSRFBlockedError("Only strict 'https://' outbound URLs are permitted.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded credentials in URL are forbidden.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("URL missing hostname.")
    if hostname in ("localhost", "localhost.localdomain") or hostname.endswith(".local") or hostname.endswith(".internal"):
        raise SSRFBlockedError(f"Blocked internal hostname '{hostname}'.")

    # Reject raw IP literals that are non-public immediately
    try:
        if _is_forbidden_ip(hostname):
            raise SSRFBlockedError(f"Blocked non-public IP address '{hostname}'.")
    except ValueError:
        pass  # Not an IP literal; proceed to domain allowlist & DNS check

    # Enforce strict domain allowlist bound to the vault item
    norm_allowed = [d.strip().lower().rstrip(".") for d in allowed_domains if d and d.strip()]
    if not norm_allowed:
        raise SSRFBlockedError(
            "Vault item must define 'endpoint' or 'meta_public.allowed_domains' before HTTP proxy use (fail-closed)."
        )
    if not any(hostname == d or hostname.endswith(f".{d}") for d in norm_allowed):
        raise SSRFBlockedError(
            f"Target host '{hostname}' is not in the vault item's allowed domains ({', '.join(norm_allowed)})."
        )

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SSRFBlockedError(f"DNS resolution failed for '{hostname}'.") from exc
        if not infos:
            raise SSRFBlockedError(f"No IP addresses resolved for '{hostname}'.")
        for info in infos:
            ip_addr = info[4][0]
            if _is_forbidden_ip(ip_addr):
                raise SSRFBlockedError(f"Hostname '{hostname}' resolved to forbidden private/metadata IP '{ip_addr}'.")

    return raw
