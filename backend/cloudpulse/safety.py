"""SSRF protection and input validation.

CloudPulse fetches URLs that strangers type in. Without these checks someone
could make our server call internal addresses, for example the Azure instance
metadata endpoint (169.254.169.254), which can leak cloud credentials.

Rules:
  * only http/https, only ports 80 and 443, no "user:password@" in the URL
  * the hostname is resolved and EVERY returned IP must be a public address
  * this is repeated for every redirect hop, and after connecting we confirm
    the IP we actually talked to (see checker.py) to defeat DNS rebinding

This module uses only the standard library so it is easy to unit-test.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http": 80, "https": 443}
ALLOWED_PORTS = {80, 443}

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.azure.com",
}

# Public-looking addresses that are still internal to cloud platforms.
BLOCKED_NETWORKS = [
    ipaddress.ip_network("168.63.129.16/32"),  # Azure platform "wireserver"
]

WEBHOOK_RULES = {
    "discord": ({"discord.com", "discordapp.com"}, "/api/webhooks/"),
    "slack": ({"hooks.slack.com"}, "/services/"),
}

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")


class UnsafeTargetError(ValueError):
    """The URL is invalid or points somewhere we refuse to call."""


def normalize_url(raw: str) -> str:
    """Clean up what the user typed and reject anything we won't fetch.

    "Example.com" -> "https://example.com/"
    """
    if not isinstance(raw, str):
        raise UnsafeTargetError("Please enter a URL.")
    url = raw.strip()
    if not url:
        raise UnsafeTargetError("Please enter a URL.")
    if len(url) > MAX_URL_LENGTH:
        raise UnsafeTargetError("That URL is too long.")
    if "://" not in url:
        url = "https://" + url

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeTargetError("Only http:// and https:// links can be checked.")
    if parts.username or parts.password:
        raise UnsafeTargetError("Links containing a username or password are not allowed.")

    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise UnsafeTargetError("That doesn't look like a valid link.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise UnsafeTargetError("That hostname isn't valid.") from exc

    try:
        port = parts.port
    except ValueError as exc:
        raise UnsafeTargetError("That port number isn't valid.") from exc
    if port is not None and port not in ALLOWED_PORTS:
        raise UnsafeTargetError("Only standard web ports (80 and 443) can be checked.")

    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".internal"):
        raise UnsafeTargetError("Internal addresses can't be monitored.")

    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != ALLOWED_SCHEMES[scheme]:
        netloc = f"{netloc}:{port}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def is_public_ip(ip: str) -> bool:
    """True only for normal internet addresses."""
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr.sixtofour is not None:
            addr = addr.sixtofour
    if any(addr in net for net in BLOCKED_NETWORKS if net.version == addr.version):
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def target_port(url: str) -> int:
    parts = urlsplit(url)
    return parts.port or ALLOWED_SCHEMES[parts.scheme]


def resolve_and_validate(host: str, port: int, allow_private: bool = False) -> list[str]:
    """Resolve a hostname and make sure every IP it points to is public."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise LookupError(f"Could not find the domain {host!r} (DNS lookup failed).") from exc

    ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise LookupError(f"Could not find the domain {host!r} (DNS lookup failed).")
    if not allow_private:
        for ip in ips:
            if not is_public_ip(ip):
                raise UnsafeTargetError("That link points to a private or internal address, so it can't be checked.")
    return ips


def validate_webhook_url(kind: str, url: str) -> str:
    """Webhooks are also outbound requests, so only known chat services are allowed."""
    if kind not in WEBHOOK_RULES:
        raise UnsafeTargetError("Unsupported alert type.")
    hosts, path_prefix = WEBHOOK_RULES[kind]
    parts = urlsplit((url or "").strip())
    if parts.scheme != "https" or (parts.hostname or "").lower() not in hosts or parts.port not in (None, 443):
        raise UnsafeTargetError(f"Please paste a valid {kind.title()} webhook URL.")
    if not parts.path.startswith(path_prefix) or parts.username or parts.password:
        raise UnsafeTargetError(f"Please paste a valid {kind.title()} webhook URL.")
    return urlunsplit(("https", parts.hostname.lower(), parts.path, parts.query, ""))


def validate_email(address: str) -> str:
    address = (address or "").strip()
    if not EMAIL_RE.match(address):
        raise UnsafeTargetError("Please enter a valid email address.")
    return address
