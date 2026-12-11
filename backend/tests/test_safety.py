import socket

import pytest

from cloudpulse import safety
from cloudpulse.safety import (
    UnsafeTargetError,
    is_public_ip,
    normalize_url,
    resolve_and_validate,
    validate_email,
    validate_webhook_url,
)


@pytest.mark.parametrize("raw, expected", [
    ("example.com", "https://example.com/"),
    ("  HTTPS://Example.COM/path?q=1#frag ", "https://example.com/path?q=1"),
    ("http://example.com:80/", "http://example.com/"),
    ("https://example.com:443", "https://example.com/"),
    ("http://example.com:443/x", "http://example.com:443/x"),
])
def test_normalize_url_accepts_normal_links(raw, expected):
    assert normalize_url(raw) == expected


@pytest.mark.parametrize("raw", [
    "",
    "ftp://example.com",
    "file:///etc/passwd",
    "gopher://example.com",
    "https://user:pass@example.com",
    "https://example.com:22",
    "https://example.com:8080",
    "http://localhost",
    "http://localhost:80/admin",
    "http://app.localhost",
    "http://metadata.google.internal",
    "http://something.internal",
    "https://" + "a" * 3000 + ".com",
])
def test_normalize_url_rejects_unsafe_links(raw):
    with pytest.raises(UnsafeTargetError):
        normalize_url(raw)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_ips_allowed(ip):
    assert is_public_ip(ip)


@pytest.mark.parametrize("ip", [
    "127.0.0.1",          # loopback
    "10.0.0.5",           # private
    "172.16.3.4",         # private
    "192.168.1.1",        # private
    "169.254.169.254",    # cloud metadata (link-local)
    "168.63.129.16",      # Azure wireserver
    "100.64.0.1",         # carrier-grade NAT
    "0.0.0.0",            # unspecified
    "224.0.0.1",          # multicast
    "::1",                # IPv6 loopback
    "fe80::1",            # IPv6 link-local
    "fd00::1",            # IPv6 private
    "::ffff:127.0.0.1",   # IPv4-mapped loopback
    "::ffff:169.254.169.254",
    "not-an-ip",
])
def test_internal_ips_blocked(ip):
    assert not is_public_ip(ip)


def _fake_dns(monkeypatch, *ips):
    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]
    monkeypatch.setattr(safety.socket, "getaddrinfo", fake_getaddrinfo)


def test_resolve_allows_public(monkeypatch):
    _fake_dns(monkeypatch, "93.184.216.34")
    assert resolve_and_validate("example.com", 443) == ["93.184.216.34"]


def test_resolve_blocks_domain_pointing_at_metadata(monkeypatch):
    _fake_dns(monkeypatch, "169.254.169.254")
    with pytest.raises(UnsafeTargetError):
        resolve_and_validate("evil.example", 80)


def test_resolve_blocks_if_any_ip_is_private(monkeypatch):
    _fake_dns(monkeypatch, "93.184.216.34", "10.0.0.1")
    with pytest.raises(UnsafeTargetError):
        resolve_and_validate("mixed.example", 443)


def test_resolve_private_allowed_only_when_explicit(monkeypatch):
    _fake_dns(monkeypatch, "10.0.0.1")
    assert resolve_and_validate("intranet.example", 80, allow_private=True) == ["10.0.0.1"]


def test_resolve_unknown_domain(monkeypatch):
    def boom(*args, **kwargs):
        raise socket.gaierror("nope")
    monkeypatch.setattr(safety.socket, "getaddrinfo", boom)
    with pytest.raises(LookupError):
        resolve_and_validate("does-not-exist.invalid", 443)


def test_webhooks_only_known_services():
    good = "https://discord.com/api/webhooks/123/abc"
    assert validate_webhook_url("discord", good) == good
    assert validate_webhook_url("slack", "https://hooks.slack.com/services/T/B/X")
    for bad in [
        "http://discord.com/api/webhooks/1/a",            # not https
        "https://evil.com/api/webhooks/1/a",              # wrong host
        "https://discord.com.evil.com/api/webhooks/1/a",  # look-alike host
        "https://discord.com/other/path",                 # wrong path
        "https://169.254.169.254/api/webhooks/1/a",
    ]:
        with pytest.raises(UnsafeTargetError):
            validate_webhook_url("discord", bad)


def test_email_validation():
    assert validate_email(" astha@example.com ") == "astha@example.com"
    for bad in ["", "no-at-sign", "a@b", "two@@example.com", "spaces in@example.com"]:
        with pytest.raises(UnsafeTargetError):
            validate_email(bad)
