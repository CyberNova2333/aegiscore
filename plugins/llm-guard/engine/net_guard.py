# SPDX-License-Identifier: AGPL-3.0-only
"""Strict SSRF, DNS pinning, hybrid TLS 1.3, no-redirect, and bounded-response HTTP helper using Python stdlib only."""

from __future__ import annotations

import http.client
import ipaddress
import math
import os
import re
import socket
import ssl
import time
import threading
import urllib.parse
from contextlib import contextmanager
from contextvars import ContextVar
from concurrent.futures import Future, TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple


class SecurityPolicyError(ValueError):
    """Raised when an outbound URL or redirect violates SSRF / TLS security boundaries."""


HYBRID_TLS_GROUP = "X25519MLKEM768"
# Scoped interoperability exception approved 2026-12-09: Aliyun Green
# green-cip(-vpc).<region>.aliyuncs.com and exact OSS bucket endpoints reject
# X25519MLKEM768 with a TLS handshake_failure while supporting TLS 1.3 +
# classical X25519. Green/VPC host matching and the OSS bucket policy are
# explicit; the exception is never used by the LLM upstream, OTLP, or alerts.
ALIYUN_GREEN_TLS_POLICY = "aliyun-green-x25519"
ALIYUN_OSS_TLS_POLICY = "aliyun-oss-x25519"
ALIYUN_COMPAT_TLS_GROUP = "X25519"
ALIYUN_REGION_LABEL = r"(?:cn|ap|eu|us|me|af|sa)-[a-z0-9-]+"
ALIYUN_GREEN_HOST_RE = re.compile(rf"^green-cip(?:-vpc)?\.{ALIYUN_REGION_LABEL}\.aliyuncs\.com$")
ALIYUN_GREEN_VPC_HOST_RE = re.compile(rf"^green-cip-vpc\.{ALIYUN_REGION_LABEL}\.aliyuncs\.com$")
ALIYUN_OSS_REGION_LABEL = r"oss-(?:cn-shanghai|cn-beijing|cn-hangzhou|cn-shenzhen|cn-chengdu)"
ALIYUN_OSS_HOST_RE = re.compile(rf"^[a-z0-9][a-z0-9-]{{1,61}}[a-z0-9]\.{ALIYUN_OSS_REGION_LABEL}\.aliyuncs\.com$")
# OSS policy is only passed by upload_aliyun_image after it validates the exact
# target host against the STS-issued bucket and endpoint.


def _outbound_tls_group(url: str, tls_policy: Optional[str]) -> str:
    if tls_policy is None:
        return HYBRID_TLS_GROUP
    if tls_policy not in (ALIYUN_GREEN_TLS_POLICY, ALIYUN_OSS_TLS_POLICY):
        raise SecurityPolicyError("Unsupported outbound TLS interoperability policy.")
    mode = os.environ.get("AEGIS_ALIYUN_TLS_MODE", "required")
    if mode != "x25519":
        raise SecurityPolicyError(
            "Aliyun classical X25519 egress requires AEGIS_ALIYUN_TLS_MODE=x25519."
        )
    hostname = (urllib.parse.urlsplit(url).hostname or "").lower()
    if hostname.endswith("."):
        hostname = hostname[:-1]
    host_re = ALIYUN_GREEN_HOST_RE if tls_policy == ALIYUN_GREEN_TLS_POLICY else ALIYUN_OSS_HOST_RE
    if not host_re.fullmatch(hostname):
        raise SecurityPolicyError(
            "Classical X25519 egress is restricted to the approved Aliyun service host."
        )
    return ALIYUN_COMPAT_TLS_GROUP


def create_outbound_tls_context(group: str = HYBRID_TLS_GROUP, *, allow_aliyun_compat: bool = False) -> ssl.SSLContext:
    if group == ALIYUN_COMPAT_TLS_GROUP and not allow_aliyun_compat:
        raise SecurityPolicyError(
            "Classical X25519 TLS contexts are restricted to the scoped Aliyun egress path."
        )
    if group not in (HYBRID_TLS_GROUP, ALIYUN_COMPAT_TLS_GROUP):
        raise SecurityPolicyError("Unsupported outbound TLS group.")
    context = ssl.create_default_context()
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        context.set_groups(group)
    except (AttributeError, NotImplementedError, ValueError, ssl.SSLError) as exc:
        raise SecurityPolicyError(
            "Outbound HTTPS requires Python SSLContext.set_groups and native TLS 1.3/"
            f"{group} support (loaded {ssl.OPENSSL_VERSION}). "
            "Select a compatible interpreter with AEGIS_PYTHON_PATH or pythonPath."
        ) from exc
    return context


@dataclass
class UpstreamError(RuntimeError):
    """Raised when an upstream moderation model or cloud API fails or rate-limits."""

    message: str
    status_code: Optional[int] = None
    retryable: bool = True

    def __str__(self) -> str:
        return self.message


@dataclass(frozen=True)
class PinnedTarget:
    parsed: urllib.parse.ParseResult
    hostname: str
    port: int
    host_header: str
    request_target: str
    scheme: str
    pinned_addrs: Tuple[Tuple[int, str], ...]


MAX_PINNED_ADDRS = 8
MAX_PENDING_DNS = 16
_DNS_LOCK = threading.Lock()
_PENDING_DNS: Dict[tuple, Future] = {}
_DNS_THREADS = 0
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_HEADER_INJECT_RE = re.compile(r"[\r\n\x00]")
_BLOCKED_ORIGINS: ContextVar[tuple] = ContextVar("aegis_blocked_origins", default=())

_IPV6_UNSPECIFIED = ipaddress.IPv6Address("::")
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
_IPV6_COMPAT_NET = ipaddress.IPv6Network("::/96")
_IPV6_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_IPV6_6TO4_NET = ipaddress.IPv6Network("2002::/16")
_IPV6_ULA_NET = ipaddress.IPv6Network("fc00::/7")

_ALWAYS_BLOCKED_V6 = (
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fec0::/10"),
    ipaddress.IPv6Network("ff00::/8"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("2001::/32"),  # Teredo 2001:0000::/32
    ipaddress.IPv6Network("0:0:0:0:ffff:0::/96"),  # SIIT ::ffff:0:0/96
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # RFC 8215 local-use NAT64
)


def _unwrap_mapped_ipv4(ip_obj: ipaddress.IPv6Address) -> Optional[ipaddress.IPv4Address]:
    if ip_obj.ipv4_mapped:
        return ip_obj.ipv4_mapped
    if ip_obj in _IPV6_COMPAT_NET and ip_obj not in (_IPV6_UNSPECIFIED, _IPV6_LOOPBACK):
        return ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
    if ip_obj in _IPV6_NAT64_WELL_KNOWN:
        return ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
    if ip_obj in _IPV6_6TO4_NET:
        return ipaddress.IPv4Address((int(ip_obj) >> 80) & 0xFFFFFFFF)
    return None


def _is_loopback_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip_obj.is_loopback:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address):
        mapped = _unwrap_mapped_ipv4(ip_obj)
        if mapped is not None:
            return mapped.is_loopback
    return False


_ALWAYS_BLOCKED_V4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

_PRIVATE_LAN_V4 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
)


def _is_always_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _ALWAYS_BLOCKED_V4)
    mapped = _unwrap_mapped_ipv4(ip_obj)
    if mapped is not None:
        return _is_always_blocked_ip(mapped)
    return any(ip_obj in net for net in _ALWAYS_BLOCKED_V6)


def _is_private_lan_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if _is_always_blocked_ip(ip_obj) or _is_loopback_ip(ip_obj):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _PRIVATE_LAN_V4)
    mapped = _unwrap_mapped_ipv4(ip_obj)
    if mapped is not None:
        return _is_private_lan_ip(mapped)
    return ip_obj in _IPV6_ULA_NET


def is_loopback_host(host: str) -> bool:
    cleaned = (host or "").strip().lower().strip("[]")
    if cleaned == "localhost":
        return True
    try:
        return _is_loopback_ip(ipaddress.ip_address(cleaned))
    except ValueError:
        return False


def _comparable_host(host: str) -> str:
    cleaned = host.lower().strip("[]").rstrip(".")
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        return cleaned
    if isinstance(address, ipaddress.IPv6Address):
        address = _unwrap_mapped_ipv4(address) or address
    return str(address)


def _normalize_blocked_origins(origins: Any) -> tuple:
    if not isinstance(origins, (list, tuple)) or len(origins) > 1024:
        raise SecurityPolicyError("Invalid blockedOrigins exclusion list.")
    normalized = []
    for origin in origins:
        if not isinstance(origin, str) or not origin.strip() or len(origin) > 2048 or _CONTROL_CHAR_RE.search(origin):
            raise SecurityPolicyError("Invalid blocked origin.")
        try:
            parsed = urllib.parse.urlsplit(origin.strip())
            host = parsed.hostname
            if parsed.scheme not in ("http", "https") or not host or "%" in host or parsed.username or parsed.password:
                raise ValueError("invalid origin")
            port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
            if not 1 <= port <= 65535:
                raise ValueError("invalid port")
        except ValueError as exc:
            raise SecurityPolicyError("Invalid blocked origin.") from exc
        normalized.append((parsed.scheme, _comparable_host(host), port))
    return tuple(normalized)


@contextmanager
def inspection_network_policy(policy: Any = None):
    if policy is None:
        policy = {}
    if not isinstance(policy, dict):
        raise SecurityPolicyError("Invalid inspection network policy.")
    origins = _normalize_blocked_origins(policy.get("blockedOrigins", []))
    token = _BLOCKED_ORIGINS.set(origins)
    try:
        yield
    finally:
        _BLOCKED_ORIGINS.reset(token)


def _reject_blocked_target(scheme: str, host: str, port: int, origins: tuple) -> None:
    target_host = _comparable_host(host)
    target_loopback = is_loopback_host(target_host)
    for blocked_scheme, blocked_host, blocked_port in origins:
        if blocked_scheme != scheme or blocked_port != port:
            continue
        if target_host == blocked_host or (target_loopback and (is_loopback_host(blocked_host) or blocked_host in ("0.0.0.0", "::"))):
            raise SecurityPolicyError("Endpoint resolves to a blocked gateway or console origin.")


def _sanitize_outbound_headers(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    cleaned: Dict[str, str] = {}
    for raw_k, raw_v in (headers or {}).items():
        key = str(raw_k)
        val = str(raw_v)
        if not key or _HEADER_INJECT_RE.search(key) or _HEADER_INJECT_RE.search(val):
            raise UpstreamError(
                "Outbound moderation HTTP header contains forbidden control characters.",
                retryable=False,
            )
        cleaned[key] = val
    for name, value in cleaned.items():
        _ensure_encodable(name, "ascii", "HTTP header name")
        _ensure_encodable(value, "latin-1", "HTTP header value")
    return cleaned


def resolve_pinned_target(
    raw_url: str,
    *,
    allow_loopback_http: bool = False,
    allow_private_network: bool = False,
    reject_loopback: bool = False,
    resolve_dns: bool = True,
    dns_resolver: Optional[Callable[..., Any]] = None,
    blocked_origins: Optional[List[str]] = None,
    deadline: Optional[float] = None,
) -> PinnedTarget:
    _ensure_encodable(raw_url, "utf-8", "URL")
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise SecurityPolicyError("Endpoint URL must be a non-empty string.")
    trimmed = raw_url.strip()
    if _CONTROL_CHAR_RE.search(trimmed):
        raise SecurityPolicyError("Endpoint URL must not contain control characters.")
    try:
        parsed = urllib.parse.urlparse(trimmed)
        parsed_username = parsed.username
        parsed_password = parsed.password
        explicit_port = parsed.port
        parsed_hostname = parsed.hostname
    except ValueError as exc:
        raise SecurityPolicyError(f"Endpoint URL is malformed: {exc}") from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SecurityPolicyError(f"Unsupported URL scheme: {parsed.scheme}")
    if parsed_username or parsed_password:
        raise SecurityPolicyError("Endpoint URL must not embed credentials.")
    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        raise SecurityPolicyError("Endpoint URL port is out of valid range.")
    port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)

    raw_host = (parsed_hostname or "").strip().lower().strip("[]")
    if not raw_host or ".." in raw_host:
        raise SecurityPolicyError("Endpoint URL requires a valid hostname.")
    if "%" in raw_host:
        raise SecurityPolicyError("Endpoint URL hostname must not contain an IPv6 zone identifier.")
    host = raw_host.rstrip(".")
    if not host:
        raise SecurityPolicyError("Endpoint URL requires a valid hostname.")
    exclusions = _BLOCKED_ORIGINS.get() if blocked_origins is None else _normalize_blocked_origins(blocked_origins)
    _reject_blocked_target(scheme, host, port, exclusions)

    base_host = f"[{host}]" if ":" in host else host
    host_header = f"{base_host}:{explicit_port}" if explicit_port is not None else base_host
    path_part = parsed.path or "/"
    if not path_part.startswith("/"):
        path_part = "/" + path_part
    if parsed.params:
        path_part = f"{path_part};{parsed.params}"
    request_target = f"{path_part}?{parsed.query}" if parsed.query else path_part

    is_loopback_literal = host == "localhost"
    ip_literal: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = None
    try:
        ip_literal = ipaddress.ip_address(host)
        is_loopback_literal = _is_loopback_ip(ip_literal)
    except ValueError:
        ip_literal = None

    pinned_addrs: Tuple[Tuple[int, str], ...] = ()
    if ip_literal is not None:
        if _is_always_blocked_ip(ip_literal):
            raise SecurityPolicyError(f"Blocked non-public metadata/link-local IP literal: {host}")
        if _is_loopback_ip(ip_literal) and (reject_loopback or not (allow_loopback_http or allow_private_network)):
            raise SecurityPolicyError(f"Blocked loopback IP literal: {host}")
        if _is_private_lan_ip(ip_literal) and not allow_private_network:
            raise SecurityPolicyError(f"Blocked private network IP literal: {host}")
        if scheme == "http" and not _is_loopback_ip(ip_literal) and not (allow_private_network and _is_private_lan_ip(ip_literal)):
            raise SecurityPolicyError("Plaintext http:// is only allowed for loopback or explicitly authorized private LAN hosts.")
        family = socket.AF_INET6 if ip_literal.version == 6 else socket.AF_INET
        pinned_addrs = ((family, str(ip_literal)),)
    elif is_loopback_literal:
        if reject_loopback or not (allow_loopback_http or allow_private_network):
            raise SecurityPolicyError("Blocked loopback host: localhost")
        pinned_addrs = ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"))
    else:
        if scheme == "http" and not allow_private_network:
            raise SecurityPolicyError("Plaintext http:// is only allowed for loopback or explicitly authorized private LAN hosts.")
        if resolve_dns:
            resolver = dns_resolver or socket.getaddrinfo
            try:
                infos = _resolve_dns_with_deadline(
                    resolver, host, port,
                    deadline if deadline is not None else time.monotonic() + 10.0,
                )
            except OSError as exc:
                raise UpstreamError(f"DNS lookup failed for moderation endpoint: {exc}", retryable=True) from exc
            if not infos:
                raise SecurityPolicyError(f"Hostname resolved to no addresses: {host}")
            seen_addrs: set[Tuple[int, str]] = set()
            pinned_list: List[Tuple[int, str]] = []
            for item in infos:
                sockaddr = item[4] if len(item) >= 5 else None
                if not sockaddr or not isinstance(sockaddr[0], str):
                    raise SecurityPolicyError(f"Invalid resolved address record for {host}.")
                try:
                    resolved_ip = ipaddress.ip_address(sockaddr[0].split("%")[0])
                except ValueError as exc:
                    raise SecurityPolicyError(f"Unparseable resolved IP for {host}.") from exc
                _reject_blocked_target(scheme, str(resolved_ip), port, exclusions)
                if _is_always_blocked_ip(resolved_ip):
                    raise SecurityPolicyError(f"Blocked resolved metadata/link-local IP for {host}: {resolved_ip}")
                if _is_loopback_ip(resolved_ip) and (reject_loopback or not (allow_loopback_http or allow_private_network)):
                    raise SecurityPolicyError(f"Blocked resolved loopback IP for {host}: {resolved_ip}")
                if _is_private_lan_ip(resolved_ip) and not allow_private_network:
                    raise SecurityPolicyError(f"Blocked resolved private IP for {host}: {resolved_ip}")
                if scheme == "http" and not (
                    _is_private_lan_ip(resolved_ip)
                    or ((allow_loopback_http or allow_private_network) and _is_loopback_ip(resolved_ip))
                ):
                    raise SecurityPolicyError(f"Plaintext http:// cannot target public resolved IP for {host}: {resolved_ip}")
                family = socket.AF_INET6 if resolved_ip.version == 6 else socket.AF_INET
                pair = (family, str(resolved_ip))
                if pair not in seen_addrs:
                    seen_addrs.add(pair)
                    if len(pinned_list) < MAX_PINNED_ADDRS:
                        pinned_list.append(pair)
            pinned_addrs = tuple(pinned_list)

    return PinnedTarget(
        parsed=parsed,
        hostname=host,
        port=port,
        host_header=host_header,
        request_target=request_target,
        scheme=scheme,
        pinned_addrs=pinned_addrs,
    )


def validate_safe_url(
    raw_url: str,
    *,
    allow_loopback_http: bool = False,
    allow_private_network: bool = False,
    reject_loopback: bool = False,
    resolve_dns: bool = True,
    dns_resolver: Optional[Callable[..., Any]] = None,
) -> urllib.parse.ParseResult:
    return resolve_pinned_target(
        raw_url,
        allow_loopback_http=allow_loopback_http,
        allow_private_network=allow_private_network,
        reject_loopback=reject_loopback,
        resolve_dns=resolve_dns,
        dns_resolver=dns_resolver,
    ).parsed


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Outbound moderation request timed out.")
    return remaining


def _resolve_dns_with_deadline(resolver: Callable[..., Any], host: str, port: int,
                               deadline: float) -> Any:
    """Bound waiting and native resolver work; timed-out work keeps its slot."""
    _remaining_timeout(deadline)
    key = (id(resolver), host, port)
    global _DNS_THREADS
    with _DNS_LOCK:
        future = _PENDING_DNS.get(key)
        if future is None:
            if _DNS_THREADS >= MAX_PENDING_DNS:
                raise UpstreamError("Moderation DNS resolver is busy.", retryable=True)
            future = Future()
            _PENDING_DNS[key] = future
            _DNS_THREADS += 1

            def resolve() -> None:
                global _DNS_THREADS
                try:
                    future.set_result(resolver(host, port, type=socket.SOCK_STREAM))
                except BaseException as exc:
                    future.set_exception(exc if isinstance(exc, Exception) else
                                         UpstreamError("Moderation DNS resolver failed."))
                finally:
                    with _DNS_LOCK:
                        if _PENDING_DNS.get(key) is future:
                            del _PENDING_DNS[key]
                        _DNS_THREADS -= 1

            try:
                threading.Thread(target=resolve, name="aegis-dns", daemon=True).start()
            except BaseException:
                del _PENDING_DNS[key]
                _DNS_THREADS -= 1
                raise
    try:
        return future.result(timeout=_remaining_timeout(deadline))
    except FutureTimeoutError as exc:
        # A timed-out resolver thread keeps running and is still counted in
        # _DNS_THREADS, but it must not poison the key: a later request may
        # retry the host instead of joining a Future that already missed its
        # caller's deadline.
        with _DNS_LOCK:
            if _PENDING_DNS.get(key) is future:
                del _PENDING_DNS[key]
        raise UpstreamError("Moderation DNS lookup exceeded the request deadline.", retryable=True) from exc


def _ensure_encodable(value: str, encoding: str, field: str) -> None:
    try:
        value.encode(encoding)
    except (AttributeError, UnicodeError) as exc:
        raise SecurityPolicyError(f"{field} cannot be encoded for HTTP") from exc


def _close_transport(sock: Any, *, interrupt: bool = False) -> None:
    if sock is None:
        return
    if interrupt:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        sock.close()
    except OSError:
        pass


class _RequestDeadline:
    """Own transport sockets until response cleanup, including HTTP handoff."""

    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self._lock = threading.Lock()
        self._sockets: List[Any] = []
        self._timer: Optional[threading.Timer] = None
        self._expired = False
        self._finished = False

    def remaining(self) -> float:
        with self._lock:
            if self._expired:
                raise TimeoutError("upstream request deadline exceeded")
        return _remaining_timeout(self.deadline)

    def track(self, sock: Any) -> None:
        remaining = self.remaining()
        with self._lock:
            if self._expired or self._finished:
                raise TimeoutError("upstream request deadline exceeded")
            self._sockets.append(sock)
            if self._timer is None:
                self._timer = threading.Timer(remaining, self._expire)
                self._timer.daemon = True
                self._timer.start()

    def _expire(self) -> None:
        with self._lock:
            if self._finished:
                return
            self._expired = True
            sockets = tuple(self._sockets)
        for sock in sockets:
            _close_transport(sock, interrupt=True)

    def close(self) -> None:
        with self._lock:
            self._finished = True
            timer = self._timer
            self._timer = None
            sockets = tuple(self._sockets)
            self._sockets.clear()
        if timer is not None:
            timer.cancel()
        for sock in sockets:
            _close_transport(sock)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self, target: PinnedTarget, *, timeout: float,
        deadline: Optional[float] = None,
        deadline_guard: Optional[_RequestDeadline] = None,
    ) -> None:
        super().__init__(target.hostname, target.port, timeout=timeout)
        self._pinned_addrs = target.pinned_addrs
        self._deadline = deadline if deadline is not None else time.monotonic() + timeout
        self._deadline_guard = deadline_guard

    def connect(self) -> None:
        last_err: Optional[OSError] = None
        for family, address in self._pinned_addrs:
            sock = None
            try:
                remaining = _remaining_timeout(self._deadline)
                sock = socket.socket(family, socket.SOCK_STREAM)
                if self._deadline_guard is not None:
                    self._deadline_guard.track(sock)
                sock.settimeout(remaining)
                target = (address, self.port, 0, 0) if family == socket.AF_INET6 else (address, self.port)
                sock.connect(target)
                sock.settimeout(_remaining_timeout(self._deadline))
                self.sock = sock
                return
            except (OSError, TimeoutError) as exc:
                last_err = exc
                _close_transport(sock)
                _remaining_timeout(self._deadline)
        if last_err is not None:
            raise last_err
        raise OSError("No pinned address available")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self, target: PinnedTarget, *, timeout: float, context: ssl.SSLContext,
        deadline: Optional[float] = None,
        deadline_guard: Optional[_RequestDeadline] = None,
    ) -> None:
        super().__init__(target.hostname, target.port, timeout=timeout, context=context)
        self._pinned_addrs = target.pinned_addrs
        self._tls_servername = target.hostname
        self._deadline = deadline if deadline is not None else time.monotonic() + timeout
        self._deadline_guard = deadline_guard

    def connect(self) -> None:
        last_err: Optional[OSError] = None
        for family, address in self._pinned_addrs:
            raw_sock = None
            tls_sock = None
            try:
                remaining = _remaining_timeout(self._deadline)
                raw_sock = socket.socket(family, socket.SOCK_STREAM)
                if self._deadline_guard is not None:
                    self._deadline_guard.track(raw_sock)
                raw_sock.settimeout(remaining)
                target = (address, self.port, 0, 0) if family == socket.AF_INET6 else (address, self.port)
                raw_sock.connect(target)
                raw_sock.settimeout(_remaining_timeout(self._deadline))
                tls_sock = self._context.wrap_socket(
                    raw_sock, server_hostname=self._tls_servername,
                    do_handshake_on_connect=False,
                )
                if self._deadline_guard is not None:
                    self._deadline_guard.track(tls_sock)
                tls_sock.settimeout(_remaining_timeout(self._deadline))
                tls_sock.do_handshake()
                tls_sock.settimeout(_remaining_timeout(self._deadline))
                self.sock = tls_sock
                return
            except (OSError, ssl.SSLError, TimeoutError) as exc:
                last_err = exc
                _close_transport(tls_sock)
                _close_transport(raw_sock)
                _remaining_timeout(self._deadline)
        if last_err is not None:
            raise last_err
        raise OSError("No pinned address available")


def _read_bounded_with_deadline(
    resp: http.client.HTTPResponse, conn: http.client.HTTPConnection,
    limit: int, deadline: float,
) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while total <= limit:
        remaining = _remaining_timeout(deadline)
        transport = conn.sock
        if transport is None:
            transport = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
        if transport is not None:
            transport.settimeout(remaining)
        chunk = resp.read(min(65536, limit + 1 - total))
        _remaining_timeout(deadline)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    result = b"".join(chunks)
    _remaining_timeout(deadline)
    return result








# Test-only injection hook. Production callers must pass None; a custom requester
# bypasses both the stdlib TLS context and DNS pinning, and is mutually exclusive
# with the Aliyun TLS policy.
HttpRequester = Callable[..., Tuple[int, Dict[str, str], bytes]]


def _safe_http_request_impl(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout_sec: float = 10.0,
    max_bytes: int = 2 * 1024 * 1024,
    allow_loopback_http: bool = False,
    allow_private_network: bool = False,
    reject_loopback: bool = False,
    resolve_dns: bool = True,
    dns_resolver: Optional[Callable[..., Any]] = None,
    http_requester: Optional[HttpRequester] = None,
    tls_policy: Optional[str] = None,
    _deadline_budget: _RequestDeadline,
) -> Tuple[int, Dict[str, str], bytes]:
    sanitized_headers = _sanitize_outbound_headers(headers)

    if http_requester is not None and tls_policy is not None:
        raise SecurityPolicyError(
            "Outbound TLS interoperability policy cannot be combined with a custom HTTP requester."
        )

    if http_requester is not None:
        resolve_pinned_target(
            url,
            allow_loopback_http=allow_loopback_http,
            allow_private_network=allow_private_network,
            reject_loopback=reject_loopback,
            resolve_dns=False,
            deadline=_deadline_budget.deadline,
        )
        status, resp_headers, raw = http_requester(
            url,
            method=method,
            headers=sanitized_headers,
            body=body,
            timeout_sec=timeout_sec,
            max_bytes=max_bytes,
        )
        if 300 <= int(status) < 400:
            raise SecurityPolicyError(f"Outbound HTTP redirect rejected (HTTP {status}).")
        return status, resp_headers, raw

    target = resolve_pinned_target(
        url,
        allow_loopback_http=allow_loopback_http,
        allow_private_network=allow_private_network,
        reject_loopback=reject_loopback,
        resolve_dns=resolve_dns,
        dns_resolver=dns_resolver,
        deadline=_deadline_budget.deadline,
    )
    if not target.pinned_addrs:
        raise SecurityPolicyError(f"No pinned addresses resolved for {target.hostname}.")

    timeout = _remaining_timeout(_deadline_budget.deadline)
    deadline = _deadline_budget.deadline
    if target.scheme == "https":
        ssl_ctx = create_outbound_tls_context(
            _outbound_tls_group(url, tls_policy),
            allow_aliyun_compat=tls_policy is not None,
        )
        conn: http.client.HTTPConnection = _PinnedHTTPSConnection(target, timeout=timeout, context=ssl_ctx, deadline=deadline, deadline_guard=_deadline_budget)
    else:
        conn = _PinnedHTTPConnection(target, timeout=timeout, deadline=deadline, deadline_guard=_deadline_budget)

    req_headers = {
        k: v
        for k, v in sanitized_headers.items()
        if k.lower() not in ("host", "connection")
    }
    req_headers["Host"] = target.host_header
    req_headers["Connection"] = "close"

    resp = None
    try:
        conn.request(method.upper(), target.request_target, body=body, headers=req_headers)
        if conn.sock is not None:
            conn.sock.settimeout(_remaining_timeout(deadline))
        resp = conn.getresponse()
        status = int(resp.status)
        if 300 <= status < 400:
            raise SecurityPolicyError(f"Outbound HTTP redirect rejected (HTTP {status}).")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        if status < 200 or status >= 400:
            raw_err = _read_bounded_with_deadline(resp, conn, 64 * 1024, deadline)
            retryable = status in (408, 429) or status >= 500
            raise UpstreamError(
                f"Upstream moderation HTTP {status}: {raw_err[:200].decode('utf-8', errors='replace')}",
                status_code=status,
                retryable=retryable,
            )
        raw = _read_bounded_with_deadline(resp, conn, max_bytes + 1, deadline)
        if len(raw) > max_bytes:
            raise UpstreamError("Upstream moderation response exceeded maximum size.", status_code=502, retryable=True)
        return status, resp_headers, raw
    except (SecurityPolicyError, UpstreamError):
        raise
    except (http.client.HTTPException, ValueError, TimeoutError, socket.timeout, OSError) as exc:
        raise UpstreamError(f"Upstream moderation request error: {exc}", retryable=True) from exc
    finally:
        try:
            if resp is not None:
                resp.close()
        finally:
            conn.close()


def safe_http_request(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout_sec: float = 10.0,
    max_bytes: int = 2 * 1024 * 1024,
    allow_loopback_http: bool = False,
    allow_private_network: bool = False,
    reject_loopback: bool = False,
    resolve_dns: bool = True,
    dns_resolver: Optional[Callable[..., Any]] = None,
    http_requester: Optional[HttpRequester] = None,
    tls_policy: Optional[str] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    """Send one request under a single absolute transport deadline."""
    _ensure_encodable(url, "utf-8", "URL")
    try:
        timeout = float(timeout_sec)
        if not math.isfinite(timeout):
            raise ValueError("Timeout must be finite.")
        timeout = max(0.5, timeout)
        budget = _RequestDeadline(time.monotonic() + timeout)
    except (TypeError, ValueError, OverflowError) as exc:
        raise UpstreamError("Invalid upstream timeout", retryable=False) from exc
    try:
        result = _safe_http_request_impl(
            url, method=method, headers=headers, body=body,
            timeout_sec=timeout_sec, max_bytes=max_bytes,
            allow_loopback_http=allow_loopback_http,
            allow_private_network=allow_private_network,
            reject_loopback=reject_loopback,
            resolve_dns=resolve_dns, dns_resolver=dns_resolver,
            http_requester=http_requester, tls_policy=tls_policy,
            _deadline_budget=budget,
        )
        budget.remaining()
        return result
    except TimeoutError as exc:
        raise UpstreamError("Upstream request deadline exceeded", retryable=True) from exc
    except UnicodeError as exc:
        raise SecurityPolicyError("Request contains an unencodable URL or HTTP header") from exc
    finally:
        budget.close()
