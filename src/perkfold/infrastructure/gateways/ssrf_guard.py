"""Shared outbound URL SSRF guard for Perkfold HTTP gateways and webhook notifiers."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


def _parse_ip_or_none(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_unsafe_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def assert_safe_outbound_url(
    url: str,
    *,
    resolve_dns: bool = True,
    error_cls: type[Exception] = ValueError,
    label: str = "outbound",
) -> None:
    """Block SSRF targets (non-HTTP, localhost, private/loopback/link-local/metadata IPs)."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise error_cls(f"Blocked unsupported {label} target URL: {url!r}")
    host = parsed.hostname.strip().lower().rstrip(".")
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
        raise error_cls(f"Blocked SSRF {label} target host: {host!r}")
    if _parse_ip_or_none(host) is not None:
        if _is_unsafe_ip(host):
            raise error_cls(f"Blocked SSRF {label} private/internal IP: {host!r}")
        return

    if not resolve_dns:
        return

    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise error_cls(f"Unable to resolve {label} host {host!r}: {exc}") from exc
    for info in infos:
        sockaddr = info[4]
        if sockaddr and _is_unsafe_ip(str(sockaddr[0])):
            raise error_cls(
                f"Blocked SSRF {label} target {host!r} resolving to internal IP {sockaddr[0]!r}"
            )
