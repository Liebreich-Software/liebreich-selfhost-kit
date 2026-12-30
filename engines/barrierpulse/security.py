"""SSRF protection, IPv4/IPv6 validation, IDN/punycode normalization, and safe URL checks."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlparse

import httpx

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)

_BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".localdomain",
    ".arpa",
    ".onion",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
)

# Common two-level public suffixes for accurate apex domain extraction without external PSL files.
_TWO_LEVEL_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "net.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "ac.jp",
        "go.jp",
        "com.br",
        "org.br",
        "net.br",
        "com.mx",
        "org.mx",
        "co.nz",
        "org.nz",
        "co.za",
        "org.za",
        "co.in",
        "org.in",
        "net.in",
        "com.sg",
        "org.sg",
        "com.hk",
        "com.tr",
        "org.tr",
        "com.pl",
        "co.il",
        "co.kr",
        "com.tw",
        "com.ar",
        "com.cn",
        "org.cn",
        "net.cn",
        "edu.cn",
        "gov.cn",
        "co.id",
        "com.my",
        "com.ph",
        "com.vn",
        "co.th",
        "com.ua",
        "co.at",
        "or.at",
        "gv.at",
        "ac.at",
        "com.es",
        "org.es",
        "com.pt",
    }
)

_EXTRA_BLOCKED_V4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT RFC 6598
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local & cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)


class SSRFBlockedError(ValueError):
    """Raised when a target domain, URL, or resolved IP violates public-network SSRF policy."""


class InvalidDomainError(ValueError):
    """Raised when a domain input cannot be normalized to a valid DNS hostname."""


def is_ip_public_and_safe(ip_str: str) -> bool:
    """Return True strictly for globally routable public unicast IPv4/IPv6 addresses."""
    cleaned = ip_str.strip().strip("[]").split("%")[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address):
        # Unwrap IPv4-mapped (::ffff:127.0.0.1), 6to4, and Teredo addresses to prevent SSRF bypasses.
        if addr.ipv4_mapped is not None:
            return is_ip_public_and_safe(str(addr.ipv4_mapped))
        if addr.sixtofour is not None and not is_ip_public_and_safe(str(addr.sixtofour)):
            return False
        if addr.teredo is not None:
            client_ip, server_ip = addr.teredo
            if not is_ip_public_and_safe(str(client_ip)) or not is_ip_public_and_safe(str(server_ip)):
                return False

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return False

    if isinstance(addr, ipaddress.IPv4Address):
        for net in _EXTRA_BLOCKED_V4_NETS:
            if addr in net:
                return False

    return True


def normalize_domain(raw_input: str) -> str:
    """Normalize a domain, URL, or email address into lowercase ASCII punycode DNS hostname.

    Rejects internal hostnames, disallowed schemes, credentials in URLs, and IP literals.
    """
    text = (raw_input or "").strip()
    if not text:
        raise InvalidDomainError("Empty domain input")

    if "://" in text:
        parsed = urlparse(text)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise SSRFBlockedError(f"Blocked URL scheme: {parsed.scheme!r}")
        if parsed.username or parsed.password:
            raise SSRFBlockedError("Blocked credentials in URL")
        host = parsed.hostname or ""
    else:
        # Handle plain email address like security@stripe.com, or domain/path like stripe.com/docs
        if "@" in text and "/" not in text.split("@", 1)[0]:
            text = text.rsplit("@", 1)[-1]
        parsed = urlparse("https://" + text)
        if parsed.username or parsed.password:
            raise SSRFBlockedError("Blocked credentials in host string")
        host = parsed.hostname or ""

    host = host.strip().lower().rstrip(".")
    if not host:
        raise InvalidDomainError(f"Could not extract hostname from {raw_input!r}")

    # Block IP literals directly (keep ip_address parsing separate from SSRFBlockedError, which subclasses ValueError)
    is_ip_literal = False
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip_literal = True
    except ValueError:
        pass

    if is_ip_literal:
        raise SSRFBlockedError(f"IP literals are not allowed as domain targets: {host!r}")

    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal/reserved hostname: {host!r}")

    # Convert Unicode IDN (e.g. münchen.de) to ASCII punycode (xn--mnchen-3ya.de)
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidDomainError(f"Invalid IDN domain {host!r}: {exc}") from exc

    if len(ascii_host) > 253 or "." not in ascii_host:
        raise InvalidDomainError(f"Invalid DNS domain {ascii_host!r}")

    labels = ascii_host.split(".")
    if any(not _LABEL_RE.match(lbl) for lbl in labels):
        raise InvalidDomainError(f"Invalid DNS label in {ascii_host!r}")

    # TLD cannot be purely numeric (blocks octal/decimal IP tricks like 2130706433 or 0x7f.1)
    if labels[-1].isdigit():
        raise SSRFBlockedError(f"Numeric TLD / obfuscated IP blocked: {ascii_host!r}")

    return ascii_host


def extract_apex_domain(domain: str) -> str:
    """Extract the registrable apex domain from a normalized ASCII hostname."""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)

    last_two = ".".join(parts[-2:])
    if last_two in _TWO_LEVEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def resolve_public_ips(host: str, port: int = 443) -> list[str]:
    """Resolve hostname via system DNS and require EVERY returned IP to be globally public.

    Returns deduplicated public IPs in resolution order. Raises SSRFBlockedError if any
    returned IP is private, loopback, link-local, metadata, or non-global.
    """
    clean_host = host.strip().lower().rstrip(".")
    if clean_host in _BLOCKED_HOSTNAMES or clean_host.endswith(_BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal hostname: {clean_host!r}")

    clean_ip = clean_host.strip("[]")
    is_ip_literal = False
    try:
        ipaddress.ip_address(clean_ip)
        is_ip_literal = True
    except ValueError:
        pass

    if is_ip_literal:
        if not is_ip_public_and_safe(clean_ip):
            raise SSRFBlockedError(f"Blocked non-public IP literal: {clean_host!r}")
        return [clean_ip]

    try:
        infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {clean_host!r}: {exc}") from exc

    if not infos:
        raise SSRFBlockedError(f"No DNS A/AAAA records resolved for {clean_host!r}")

    public_ips: list[str] = []
    seen: set[str] = set()
    for family, _, _, _, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip_str = str(sockaddr[0]).split("%")[0]
        if not is_ip_public_and_safe(ip_str):
            raise SSRFBlockedError(
                f"Blocked host {clean_host!r}: resolved to non-public IP {ip_str!r}"
            )
        if ip_str not in seen:
            seen.add(ip_str)
            public_ips.append(ip_str)

    if not public_ips:
        raise SSRFBlockedError(f"No valid public IPv4/IPv6 addresses found for {clean_host!r}")
    return public_ips


def validate_public_url(raw_url: str, *, resolve_dns: bool = True) -> tuple[str, list[str]]:
    """Validate URL scheme, credentials, port, host, and resolved public IPs (for redirects & HTTP)."""
    candidate = (raw_url or "").strip()
    if not candidate:
        raise SSRFBlockedError("Empty URL")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate) or "\\" in candidate:
        raise SSRFBlockedError("Blocked control characters or backslashes in URL")
    if "://" not in candidate:
        candidate = "https://" + candidate

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Blocked URL scheme: {parsed.scheme!r}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Blocked credentials or userinfo in URL")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid port in URL: {exc}") from exc
    if explicit_port is not None and explicit_port not in {80, 443}:
        raise SSRFBlockedError(f"Blocked non-standard HTTP(S) port: {explicit_port}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFBlockedError("Missing hostname in URL")
    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal hostname: {host!r}")

    port = explicit_port or (443 if scheme == "https" else 80)

    clean_ip = host.strip("[]")
    is_ip_literal = False
    try:
        ipaddress.ip_address(clean_ip)
        is_ip_literal = True
    except ValueError:
        pass

    if is_ip_literal:
        if not is_ip_public_and_safe(clean_ip):
            raise SSRFBlockedError(f"Blocked non-public IP literal: {host!r}")
        return candidate, [clean_ip]

    is_obfuscated_ipv4 = False
    try:
        socket.inet_aton(clean_ip)
        is_obfuscated_ipv4 = True
    except OSError:
        pass
    if is_obfuscated_ipv4:
        raise SSRFBlockedError(f"Blocked non-canonical IPv4 literal: {host!r}")

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise SSRFBlockedError(f"Invalid IDN hostname {host!r}: {exc}") from exc

    if ascii_host.split(".")[-1].isdigit():
        raise SSRFBlockedError(f"Blocked numeric TLD / obfuscated IP: {ascii_host!r}")

    if resolve_dns:
        ips = resolve_public_ips(ascii_host, port=port)
        return candidate, ips
    return candidate, []


def client_supports_ip_pinning(client: Any) -> bool:
    """True only for a real httpx network transport (mock transports cannot pin sockets)."""
    transport = getattr(client, "_transport", None)
    return isinstance(transport, httpx.AsyncHTTPTransport)


def pinned_request_args(
    url: str,
    pinned_ip: str | None,
    base_headers: dict[str, str] | None = None,
) -> tuple[str, dict[str, str], dict[str, str]]:
    """Build (request_url, headers, extensions) that connect to `pinned_ip` while
    preserving the original `Host` header and TLS SNI/hostname verification.

    DNS-rebinding (C-02) defence: the socket connects ONLY to an IP that already
    passed `resolve_public_ips`, so a hostile re-resolution between validation and
    connect cannot redirect the request to 127.0.0.1 / 169.254.169.254 / RFC1918.
    Returns the URL unchanged when `pinned_ip` is None.
    """
    headers = dict(base_headers or {})
    if not pinned_ip:
        return url, headers, {}

    u = httpx.URL(url)
    scheme = u.scheme.lower()
    default_port = 443 if scheme == "https" else 80
    try:
        explicit_port = u.port
    except Exception:
        explicit_port = None
    port = explicit_port or default_port

    host = (u.host or "").strip("[]").lower()
    ip_literal = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    authority = ip_literal if port == default_port else f"{ip_literal}:{port}"

    path = u.path or "/"
    raw_query = u.query
    if isinstance(raw_query, bytes):
        raw_query = raw_query.decode("ascii", "replace")
    query = f"?{raw_query}" if raw_query else ""
    pinned_url = f"{scheme}://{authority}{path}{query}"

    # Preserve virtual-host routing + certificate hostname verification on the real domain.
    host_header = host if port == default_port or explicit_port is None else f"{host}:{port}"
    headers["Host"] = host_header
    extensions: dict[str, str] = {}
    if scheme == "https":
        extensions["sni_hostname"] = host
    return pinned_url, headers, extensions
