"""Safe, offline URL validation and normalization utilities.

This module strictly parses and normalizes HTTP/HTTPS URLs using lexical rules.
It never performs DNS lookups, socket connections, or outbound HTTP requests.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = frozenset({"http", "https"})
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f]")


class URLValidationError(ValueError):
    """Raised when an input URL is malformed, unsafe, or unsupported."""


@dataclass(frozen=True)
class NormalizedURL:
    """Validated and normalized URL components."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int | None
    path: str
    query: str
    is_ip_hostname: bool


def _is_valid_ip(hostname: str) -> bool:
    """Return True if hostname is a valid IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _parse_obfuscated_ipv4(hostname: str) -> str | None:
    """Detect and canonicalize decimal, hex, or octal obfuscated IPv4 hostnames.

    Supports:
    - 32-bit decimal integer (e.g. '3325256714' -> '198.51.100.10', >= 1.0.0.0)
    - 32-bit hex integer (e.g. '0xc633640a' -> '198.51.100.10', >= 1.0.0.0)
    - 4-part dotted decimal/octal/hex (e.g. '0xc6.0x33.0x64.0x0a', '0306.0063.0144.0012')
    """
    if re.fullmatch(r"\d+", hostname):
        val = int(hostname, 10)
        if 0x01000000 <= val <= 0xFFFFFFFF:
            return str(ipaddress.IPv4Address(val))
        return None

    if re.fullmatch(r"0x[0-9a-f]+", hostname):
        val = int(hostname, 16)
        if 0x01000000 <= val <= 0xFFFFFFFF:
            return str(ipaddress.IPv4Address(val))
        return None

    parts = hostname.split(".")
    if len(parts) == 4:
        # Only treat as obfuscated IPv4 when at least one part uses hex or leading-zero octal.
        has_hex_or_octal = any(
            part.startswith("0x") or (len(part) > 1 and part.startswith("0") and part.isdigit())
            for part in parts
        )
        if not has_hex_or_octal:
            return None
        octets: list[int] = []
        for part in parts:
            try:
                if part.startswith("0x"):
                    octet = int(part, 16)
                elif len(part) > 1 and part.startswith("0"):
                    if not all(ch in "01234567" for ch in part):
                        return None
                    octet = int(part, 8)
                elif part.isdigit():
                    octet = int(part, 10)
                else:
                    return None
            except ValueError:
                return None
            if not (0 <= octet <= 255):
                return None
            octets.append(octet)
        return ".".join(str(o) for o in octets)

    return None


def _normalize_hostname(raw_hostname: str) -> tuple[str, bool]:
    """Validate and normalize a hostname (ASCII, IDNA punycode, or IP literal)."""
    cleaned = raw_hostname.strip().rstrip(".").lower()
    if not cleaned:
        raise URLValidationError("URL hostname cannot be empty.")

    if _is_valid_ip(cleaned):
        canonical_ip = str(ipaddress.ip_address(cleaned))
        return canonical_ip, True

    obfuscated_ip = _parse_obfuscated_ipv4(cleaned)
    if obfuscated_ip is not None:
        return obfuscated_ip, True

    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError("URL contains an invalid internationalized hostname.") from exc

    if len(ascii_host) > 253:
        raise URLValidationError("URL hostname exceeds maximum length of 253 characters.")

    if ".." in ascii_host:
        raise URLValidationError("URL hostname contains empty labels.")

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise URLValidationError("URL hostname must include a valid domain and top-level domain.")

    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            raise URLValidationError(f"URL hostname contains invalid label: '{label}'.")

    # TLD must not be purely numeric for domain names.
    if labels[-1].isdigit():
        raise URLValidationError("URL top-level domain cannot be purely numeric.")

    return ascii_host, False


def validate_and_normalize_url(raw_url: str) -> NormalizedURL:
    """Validate and normalize a URL without making any network requests.

    Rules enforced:
    - Must be a non-empty string up to 2048 characters.
    - Must not contain spaces or ASCII control characters.
    - Scheme must be explicitly ``http`` or ``https``.
    - Hostname must be a valid IPv4/IPv6 literal or a valid multi-label domain.
    - Port (if specified) must be within 1..65535; default ports (80/443) are stripped.
    """
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")

    stripped = raw_url.strip()
    if not stripped:
        raise URLValidationError("URL cannot be empty.")

    if len(stripped) > MAX_URL_LENGTH:
        raise URLValidationError(f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters.")

    if _CONTROL_OR_SPACE_RE.search(stripped):
        raise URLValidationError("URL must not contain whitespace or control characters.")

    try:
        parsed = urlsplit(stripped)
    except ValueError as exc:
        raise URLValidationError(f"Malformed URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        if not scheme:
            raise URLValidationError("URL must include an explicit 'http://' or 'https://' scheme.")
        raise URLValidationError(f"Unsupported URL scheme '{scheme}'. Only http and https are allowed.")

    if not parsed.netloc:
        raise URLValidationError("URL is missing a host.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError(f"Invalid URL port: {exc}") from exc

    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError("URL port must be between 1 and 65535.")

    raw_hostname = parsed.hostname
    if not raw_hostname:
        raise URLValidationError("URL is missing a valid hostname.")

    hostname, is_ip = _normalize_hostname(raw_hostname)

    # Rebuild netloc preserving userinfo if present (common phishing obfuscation)
    # while normalizing hostname and stripping default ports.
    host_for_netloc = f"[{hostname}]" if (is_ip and ":" in hostname) else hostname
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port_for_netloc = None
    else:
        port_for_netloc = port

    userinfo = ""
    if parsed.username is not None:
        userinfo = parsed.username
        if parsed.password is not None:
            userinfo = f"{userinfo}:{parsed.password}"
        userinfo = f"{userinfo}@"

    netloc = f"{userinfo}{host_for_netloc}"
    if port_for_netloc is not None:
        netloc = f"{netloc}:{port_for_netloc}"

    path = parsed.path if parsed.path else "/"
    query = parsed.query
    normalized = urlunsplit((scheme, netloc, path, query, ""))

    return NormalizedURL(
        original_url=raw_url,
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        port=port_for_netloc,
        path=path,
        query=query,
        is_ip_hostname=is_ip,
    )
