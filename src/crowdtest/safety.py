"""Refuse targets and request URLs that point at real or dangerous hosts."""

import ipaddress
import re
import socket
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from urllib.parse import urlparse

from urllib3.exceptions import LocationParseError
from urllib3.util import connection, parse_url

NO_PROXIES = {"http": None, "https": None}  # targets are local, so never go through HTTP(S)_PROXY from the environment
HOST_HINT = ("crowdtest runs outside your app's container and talks to a published port: use http://localhost:<port>. "
             "If crowdtest itself runs in a container, use the compose service name (http://web:8000) on a shared network, "
             "or http://host.docker.internal:<port>.")


def in_docker() -> bool:
    """True when crowdtest runs inside a Docker container."""
    return Path("/.dockerenv").exists()


def container_hint(url: str) -> str:
    """A sentence for a localhost URL seen from inside a container (where localhost is the container itself), else empty."""
    if in_docker() and urlparse(url).hostname in ("localhost", "127.0.0.1", "::1"):
        return f" You are inside a container, where `localhost` is the container itself. {HOST_HINT}"
    return ""


class SafetyRefusal(ValueError):
    """Raised when a URL is not a local or private host."""


class UnresolvedHost(SafetyRefusal):
    """Raised when a host name does not resolve (yet); a compose service may still be starting."""


def hide_credentials(text: str) -> str:
    """Drop the user:password@ part of any URL in the text, so a message never prints a password."""
    return re.sub(r"(?<=://)[^/\s]*@", "", text)


# Per-process cache: a host is resolved again (and so validated again) after this many seconds.
RESOLVE_TTL = 60
_resolved: dict[str, list[str]] = {}
_resolved_at: dict[str, float] = {}
_METADATA = ipaddress.ip_address("fd00:ec2::254")  # AWS IPv6 metadata, not flagged as link-local
_EMBEDS_IPV4 = (ipaddress.ip_network("2002::/16"), ipaddress.ip_network("64:ff9b::/96"))  # 6to4 and NAT64 can carry 169.254.169.254
_DOCKER_BRIDGES = ipaddress.ip_network("172.16.0.0/12")


def _is_local_name(host: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for a private address that is plainly this machine's docker setup: a bridge address, a single-label compose name or host.docker.internal."""
    if address in _DOCKER_BRIDGES:
        return True
    try:
        ipaddress.ip_address(host)
        return False  # any other private literal is a real LAN host
    except ValueError:
        return "." not in host or host == "host.docker.internal"


def _addresses(host: str) -> list[str]:
    """Resolve a host to its IP addresses, caching the answer for RESOLVE_TTL seconds."""
    if host not in _resolved or time.monotonic() - _resolved_at.get(host, float("-inf")) > RESOLVE_TTL:
        try:
            infos = socket.getaddrinfo(host, None)
        except (socket.gaierror, UnicodeError) as error:
            raise UnresolvedHost(
                f"Cannot resolve host '{host}' ({error}). Check the spelling of the target URL in crowdtest.yaml."
            ) from error
        _resolved[host] = sorted({info[4][0].split("%")[0] for info in infos})
        _resolved_at[host] = time.monotonic()
    return _resolved[host]


_real_create_connection = connection.create_connection


def _pinned_create_connection(address: tuple[str, int], *args, **kwargs):
    """Connect to the addresses check_url validated for this host, so the HTTP client never resolves it again."""
    host, port = address
    last_error: OSError | None = None
    for ip in _resolved.get(host.strip("[]").lower(), [host]):  # a host never checked (e.g. the OTLP exporter) connects as normal
        try:
            return _real_create_connection((ip, port), *args, **kwargs)
        except OSError as error:
            last_error = error
    raise last_error or OSError(f"no address for {host}")


def pin_connections() -> None:
    """Make every urllib3 (so requests) connection use the validated addresses; the Host header and TLS server name stay the host name."""
    connection.create_connection = _pinned_create_connection


def _ips(host: str) -> Iterator[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """The host's addresses as ip objects; an IPv4-mapped IPv6 address counts as the IPv4 one."""
    for text in _addresses(host):
        address = ipaddress.ip_address(text)
        yield getattr(address, "ipv4_mapped", None) or address


def check_url(url: str, allow: Iterable[str] = ()) -> None:
    """Raise SafetyRefusal unless the URL is http(s) and its host is loopback or private (or in allow, never link-local)."""
    try:
        parsed = urlparse(url)
        parsed.port  # noqa: B018  (reading it raises ValueError for a bad port)
        connects_to = (parse_url(url).host or "").strip("[]").lower()
    except (ValueError, LocationParseError) as error:
        raise SafetyRefusal(f"'{hide_credentials(url)}' is not a valid URL ({hide_credentials(str(error))}). Use a full URL such as http://localhost:8000.") from error
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SafetyRefusal(f"'{hide_credentials(url)}' is not an http or https URL. Use a full URL such as http://localhost:8000.")
    host = parsed.hostname
    if host.lower() != connects_to:
        raise SafetyRefusal(f"'{hide_credentials(url)}' is ambiguous: the host is read differently by the safety check and by the HTTP client, so it is refused.")
    allowed = {entry.lower() for entry in allow}
    for address in _ips(host):
        if address.is_link_local or address == _METADATA:
            raise SafetyRefusal(
                f"'{host}' resolves to the link-local address {address} (cloud metadata lives there). "
                "This is never allowed, even in allow:."
            )
        if any(address in network for network in _EMBEDS_IPV4):
            raise SafetyRefusal(f"'{host}' resolves to {address}, a 6to4 or NAT64 address that can reach cloud metadata. This is never allowed, even in allow:.")
        if address.is_loopback or host.lower() in allowed:
            continue
        if address.is_private and _is_local_name(host.lower(), address):
            continue
        what = "a private address on a shared network" if address.is_private else "not a local or private address, so it may be a real site"
        raise SafetyRefusal(
            f"'{host}' resolves to {address}, which is {what}. "
            f"Add '{host}' to allow: in crowdtest.yaml (or pass --i-know for the target) only if you are sure it is not a real or shared system."
        )


def is_local(host: str) -> bool:
    """True when the host resolves only to loopback or private addresses (no DNS answer counts as not local)."""
    try:
        return all(address.is_loopback or address.is_private for address in _ips(host))
    except SafetyRefusal:
        return False


def scrub_query(text: str) -> str:
    """Cut the query string from every URL-ish piece of text (a token may sit there), keeping the path."""
    return re.sub(r"\?[^\s)'\"]*", "", hide_credentials(text))


def check_tls(url: str, verify_tls: bool) -> None:
    """Raise SafetyRefusal if TLS checks are off and the target is not only loopback or private."""
    if verify_tls:
        return
    for address in _ips(urlparse(url).hostname or ""):
        if not (address.is_loopback or address.is_private):
            raise SafetyRefusal("verify_tls: false is only allowed against a local or private target.")
