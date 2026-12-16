"""Tests for safe URL validation and normalization."""

from __future__ import annotations

import pytest

from backend.app.ml.url_validator import URLValidationError, validate_and_normalize_url


@pytest.mark.parametrize(
    "raw_url",
    [
        "",
        "   ",
        "not-a-url",
        "example.com/login",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "ftp://files.example.com/archive.zip",
        "http://",
        "https://",
        "http://localhost/login",
        "https://singlelabel/path",
        "http://exa mple.com/login",
        "https://example.com/\nlogin",
        "http://bad..example.com/test",
        "http://-invalid.example.com/",
        "https://example.com:99999/test",
        "https://123.456.789.012/login",
        "http://123/login",
        "http://0999.0.0.1/login",
        "https://" + ("a" * 2050) + ".com/",
    ],
)
def test_invalid_urls_rejected(raw_url: str) -> None:
    """Malformed, non-HTTP(S), single-label, or oversized URLs must raise URLValidationError."""
    with pytest.raises(URLValidationError):
        validate_and_normalize_url(raw_url)


def test_non_string_url_rejected() -> None:
    """Non-string inputs must fail validation cleanly."""
    with pytest.raises(URLValidationError):
        validate_and_normalize_url(None)  # type: ignore[arg-type]


def test_valid_url_normalization() -> None:
    """Scheme/hostname should be lowercased, default ports stripped, and empty path normalized."""
    norm = validate_and_normalize_url("  HTTPS://Example.COM:443#section  ")
    assert norm.normalized_url == "https://example.com/"
    assert norm.scheme == "https"
    assert norm.hostname == "example.com"
    assert norm.port is None
    assert norm.is_ip_hostname is False


def test_valid_ipv4_and_ipv6_urls() -> None:
    """IPv4 and bracketed IPv6 literal hosts are accepted and flagged accurately."""
    v4 = validate_and_normalize_url("http://192.0.2.10:8080/login")
    assert v4.is_ip_hostname is True
    assert v4.hostname == "192.0.2.10"
    assert v4.port == 8080

    v6 = validate_and_normalize_url("https://[2001:db8::1]/verify")
    assert v6.is_ip_hostname is True
    assert v6.hostname == "2001:db8::1"


def test_unicode_idn_converts_to_punycode() -> None:
    """Internationalized domains with non-ASCII characters normalize to xn-- Punycode."""
    # Uses Cyrillic small 'a' (\u0430) in place of ASCII 'a'
    norm = validate_and_normalize_url("https://p\u0430ypal.com/signin")
    assert norm.hostname.startswith("xn--")
    assert "xn--" in norm.normalized_url


@pytest.mark.parametrize(
    ("raw_url", "expected_ip"),
    [
        ("http://3325256714/login", "198.51.100.10"),
        ("http://0xc633640a/login", "198.51.100.10"),
        ("http://0xc6.0x33.0x64.0x0a/signin", "198.51.100.10"),
        ("http://0306.0063.0144.0012/verify", "198.51.100.10"),
    ],
)
def test_obfuscated_ipv4_hostnames_normalized(raw_url: str, expected_ip: str) -> None:
    """Decimal, hex, and octal obfuscated IPv4 hostnames normalize to canonical IPv4."""
    norm = validate_and_normalize_url(raw_url)
    assert norm.is_ip_hostname is True
    assert norm.hostname == expected_ip

