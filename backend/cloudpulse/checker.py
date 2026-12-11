"""Runs one uptime check against a URL.

Measures DNS time, response time, status code and SSL certificate expiry.
Every redirect hop is validated against the SSRF rules in safety.py.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import httpx

from . import config
from .safety import UnsafeTargetError, is_public_ip, normalize_url, resolve_and_validate, target_port


@dataclass
class CheckResult:
    url: str
    final_url: str | None = None
    is_up: bool = False
    status_code: int | None = None
    response_ms: float | None = None
    dns_ms: float | None = None
    ip: str | None = None
    ssl_days_left: int | None = None
    ssl_expires_at: str | None = None
    redirects: int = 0
    error: str | None = None
    region: str = field(default_factory=lambda: config.REGION)
    checked_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def to_dict(self) -> dict:
        return asdict(self)


def _connected_ip(response: httpx.Response) -> str | None:
    """The IP address httpx actually connected to (protects against DNS rebinding)."""
    try:
        stream = response.extensions.get("network_stream")
        if stream is None:
            return None
        server_addr = stream.get_extra_info("server_addr")
        return server_addr[0] if server_addr else None
    except Exception:  # extension not available in every transport
        return None


def ssl_expiry(host: str, ip: str, port: int, timeout: float) -> tuple[int | None, str | None, str | None]:
    """Connect to the already-validated IP and read the certificate's expiry date.

    Returns (days_left, expires_at_iso, error).
    """
    context = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        expires_ts = ssl.cert_time_to_seconds(cert["notAfter"])
        expires_at = datetime.fromtimestamp(expires_ts, tz=timezone.utc)
        days_left = (expires_at - datetime.now(timezone.utc)).days
        return days_left, expires_at.isoformat(timespec="seconds"), None
    except ssl.SSLCertVerificationError as exc:
        return None, None, f"SSL certificate problem: {exc.verify_message}"
    except (OSError, ssl.SSLError, KeyError, ValueError) as exc:
        return None, None, f"Could not read SSL certificate ({exc.__class__.__name__})"


def run_check(raw_url: str, timeout: float | None = None, allow_private: bool | None = None) -> CheckResult:
    """Check a URL once. Raises UnsafeTargetError if the URL must not be fetched."""
    timeout = timeout or config.CHECK_TIMEOUT_SECONDS
    allow_private = config.ALLOW_PRIVATE_TARGETS if allow_private is None else allow_private

    url = normalize_url(raw_url)
    result = CheckResult(url=url)
    current = url
    started = time.perf_counter()

    with httpx.Client(
        follow_redirects=False,
        timeout=httpx.Timeout(timeout),
        headers={"User-Agent": config.USER_AGENT, "Accept": "*/*"},
    ) as client:
        for hop in range(config.MAX_REDIRECTS + 1):
            parts = urlsplit(current)
            host, port = parts.hostname or "", target_port(current)

            dns_start = time.perf_counter()
            try:
                ips = resolve_and_validate(host, port, allow_private=allow_private)
            except LookupError as exc:
                result.error = str(exc)
                return result
            if hop == 0:
                result.dns_ms = round((time.perf_counter() - dns_start) * 1000, 1)
            result.ip = ips[0]

            try:
                with client.stream("GET", current) as response:
                    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
                    connected = _connected_ip(response)
                    if connected and not allow_private and not is_public_ip(connected):
                        raise UnsafeTargetError("That link points to a private or internal address, so it can't be checked.")
                    status = response.status_code
                    location = response.headers.get("location")
            except httpx.TimeoutException:
                result.error = f"Timed out after {timeout:g} seconds"
                return result
            except httpx.ConnectError as exc:
                message = str(exc)
                if "CERTIFICATE_VERIFY_FAILED" in message or "certificate" in message.lower():
                    result.error = "SSL certificate problem (the certificate is invalid or expired)"
                else:
                    result.error = "Could not connect to the server"
                return result
            except httpx.HTTPError as exc:
                result.error = f"Request failed ({exc.__class__.__name__})"
                return result

            if status in (301, 302, 303, 307, 308) and location and hop < config.MAX_REDIRECTS:
                current = normalize_url(urljoin(current, location))
                result.redirects += 1
                continue

            result.final_url = current
            result.status_code = status
            result.response_ms = elapsed_ms
            result.is_up = 200 <= status < 400
            if not result.is_up:
                result.error = f"HTTP {status}"
            break

    final = urlsplit(result.final_url or url)
    if final.scheme == "https" and result.ip:
        days, expires, ssl_error = ssl_expiry(final.hostname or "", result.ip, target_port(result.final_url or url), timeout)
        result.ssl_days_left, result.ssl_expires_at = days, expires
        if ssl_error and result.is_up:
            result.error = ssl_error
    return result
