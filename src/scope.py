"""Scope validation. Everything here fails closed: unparseable means out of scope.

Order of evaluation: normalise -> denylist -> allowlist. A denylist hit always wins.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Callable, Iterable, Union
from urllib.parse import unquote, urlsplit

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_NUMERIC_LABEL = re.compile(r"^(?:\d+|0x[0-9a-f]*)$")
_BAD_URL_CHARS = re.compile(r"[\s\\\x00-\x1f\x7f]")
# Go's RE2 engine (used by katana) has no lookaround, backreferences, atomic groups or
# possessive quantifiers. Such a rule could not be enforced inside the crawler.
_NOT_RE2 = re.compile(r"\(\?(?:[=!>(]|<[=!]|P=)|(?<!\\)(?:\\\\)*\\[1-9]|[*+?}]\+")


class ScopeError(ValueError):
    """A scope rule or target is malformed."""


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str

    def __bool__(self) -> bool:
        return self.allowed


def normalize_host(raw: str) -> str:
    """Return a canonical host name or IP, or raise ScopeError."""
    if not isinstance(raw, str) or not raw or _BAD_URL_CHARS.search(raw):
        raise ScopeError(f"invalid host: {raw!r}")
    host = raw.lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return str(_unmap(ipaddress.ip_address(host)))
    except ValueError:
        pass
    if host.endswith("."):
        host = host[:-1]
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ScopeError(f"invalid host: {raw!r}") from exc
    labels = host.split(".")
    if len(host) > 253 or not all(_LABEL.match(label) for label in labels):
        raise ScopeError(f"invalid host: {raw!r}")
    if _NUMERIC_LABEL.match(labels[-1]):
        # 127.1, 2130706433 and 0x7f.0.0.1 are IPs to many clients but not to us.
        raise ScopeError(f"ambiguous numeric host: {raw!r}")
    return host


def _unmap(ip: IPAddress) -> IPAddress:
    return getattr(ip, "ipv4_mapped", None) or ip


def _as_ip(host: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


@dataclass(frozen=True)
class ParsedTarget:
    host: str
    port: int | None = None
    scheme: str | None = None
    url: str | None = None  # canonical URL without fragment, when the target was a URL


def parse_target(raw: str) -> ParsedTarget:
    """Parse a bare host, IP or http(s) URL."""
    if not isinstance(raw, str) or not raw or _BAD_URL_CHARS.search(raw):
        raise ScopeError(f"invalid target: {raw!r}")
    if "://" not in raw:
        return ParsedTarget(host=normalize_host(raw))
    try:
        parts = urlsplit(raw)
        port = parts.port
        hostname = parts.hostname
    except ValueError as exc:
        raise ScopeError(f"invalid URL: {raw!r}") from exc
    if parts.scheme not in ("http", "https"):
        raise ScopeError(f"unsupported scheme: {raw!r}")
    if "@" in parts.netloc:
        raise ScopeError("URLs with embedded credentials are refused")
    host = normalize_host(hostname or "")
    port = port or (443 if parts.scheme == "https" else 80)
    shown = f"[{host}]" if ":" in host else host
    default = (parts.scheme, port) in (("https", 443), ("http", 80))
    netloc = shown if default else f"{shown}:{port}"
    query = f"?{parts.query}" if parts.query else ""
    return ParsedTarget(host, port, parts.scheme, f"{parts.scheme}://{netloc}{parts.path or '/'}{query}")


def _parse_domain_rule(rule: str) -> tuple[bool, str]:
    """Return (is_wildcard, normalised domain)."""
    if not isinstance(rule, str):
        raise ScopeError(f"domain rule must be text: {rule!r}")
    wildcard = rule.startswith("*.")
    body = rule[2:] if wildcard else rule
    if "*" in body or "/" in body or ":" in body:
        raise ScopeError(
            f"unsupported domain rule {rule!r}: use example.com or *.example.com "
            "(put IPs and ranges under cidrs, paths under regex)"
        )
    host = normalize_host(body)
    if _as_ip(host):
        raise ScopeError(f"{rule!r} is an IP address: list it under cidrs")
    if "." not in host:
        raise ScopeError(f"domain rule {rule!r} is too broad")
    return wildcard, host


def _parse_cidr(rule: str) -> IPNetwork:
    try:
        return ipaddress.ip_network(str(rule), strict=True)
    except ValueError as exc:
        raise ScopeError(f"invalid CIDR {rule!r}: {exc}") from exc


@dataclass(frozen=True)
class RuleSet:
    exact: frozenset[str] = frozenset()
    wildcards: tuple[str, ...] = ()
    cidrs: tuple[IPNetwork, ...] = ()
    regexes: tuple[re.Pattern[str], ...] = ()

    @classmethod
    def build(cls, domains: Iterable[str] = (), cidrs: Iterable[str] = (), regex: Iterable[str] = ()) -> "RuleSet":
        exact: set[str] = set()
        wild: list[str] = []
        for rule in domains:
            is_wild, host = _parse_domain_rule(rule)
            wild.append(host) if is_wild else exact.add(host)
        patterns = []
        for expr in regex:
            if not isinstance(expr, str) or not expr:
                raise ScopeError(f"regex rule must be non-empty text: {expr!r}")
            if _NOT_RE2.search(expr):
                raise ScopeError(
                    f"regex {expr!r} uses lookaround, backreferences or possessive quantifiers, "
                    "which the crawler cannot enforce"
                )
            try:
                patterns.append(re.compile(expr, re.IGNORECASE))
            except re.error as exc:
                raise ScopeError(f"invalid regex {expr!r}: {exc}") from exc
        return cls(frozenset(exact), tuple(wild), tuple(_parse_cidr(c) for c in cidrs), tuple(patterns))

    def match_host(self, host: str) -> str | None:
        """Return the rule that matches, or None."""
        ip = _as_ip(host)
        if ip is not None:
            return next((str(n) for n in self.cidrs if ip.version == n.version and ip in n), None)
        if host in self.exact:
            return host
        return next((f"*.{w}" for w in self.wildcards if host.endswith("." + w)), None)

    def match_ip(self, ip: IPAddress) -> str | None:
        return self.match_host(str(_unmap(ip)))


Resolver = Callable[[str], list[str]]


def system_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return []
    return sorted({str(info[4][0]).split("%")[0] for info in infos})


@dataclass
class Scope:
    allow: RuleSet
    deny: RuleSet = field(default_factory=RuleSet)
    max_cidr_hosts: int = 256

    def __post_init__(self) -> None:
        if not (self.allow.exact or self.allow.wildcards or self.allow.cidrs):
            raise ScopeError("in_scope is empty: nothing may be scanned")
        if self.allow.regexes:
            raise ScopeError("regex rules are only supported under out_of_scope")

    def check(self, raw: str) -> Decision:
        """Decide whether a host, IP or URL is in scope. Makes no network calls."""
        try:
            target = parse_target(raw)
        except ScopeError as exc:
            return Decision(False, str(exc))
        denied = self.deny.match_host(target.host)
        if denied:
            return Decision(False, f"out_of_scope rule {denied}")
        subjects = [target.host] + ([target.url] if target.url else [])
        # Decode so that /%61dmin cannot slip past a rule written for /admin.
        if target.url:
            subjects += [raw, unquote(target.url), unquote(unquote(target.url))]
        for pattern in self.deny.regexes:
            if any(pattern.search(s) for s in subjects):
                return Decision(False, f"out_of_scope regex {pattern.pattern}")
        allowed = self.allow.match_host(target.host)
        if allowed:
            return Decision(True, f"in_scope rule {allowed}")
        return Decision(False, "no in_scope rule matches")

    def filter(self, targets: Iterable[str]) -> tuple[list[str], list[tuple[str, str]]]:
        kept: list[str] = []
        dropped: list[tuple[str, str]] = []
        for target in dict.fromkeys(targets):
            decision = self.check(target)
            kept.append(target) if decision else dropped.append((target, decision.reason))
        return kept, dropped

    def check_resolved(self, host: str, resolver: Resolver = system_resolver, allow_private: bool = False) -> Decision:
        """Check where a host points, immediately before a tool connects to it.

        Refuses names that resolve into an out-of-scope range, or to a private or reserved
        address that in_scope does not list. One bad address refuses the whole host, because
        we cannot control which address a tool picks.
        """
        decision = self.check(host)
        if not decision:
            return decision
        host = parse_target(host).host
        addresses = [host] if _as_ip(host) else resolver(host)
        if not addresses:
            return Decision(False, "does not resolve")
        for text in addresses:
            ip = _unmap(ipaddress.ip_address(text))
            denied = self.deny.match_ip(ip)
            if denied:
                return Decision(False, f"resolves to {ip}, out_of_scope rule {denied}")
            if not ip.is_global and not allow_private and not self.allow.match_ip(ip):
                return Decision(False, f"resolves to non-public address {ip}")
        return decision

    def seed_hosts(self) -> list[str]:
        """Hosts named directly by the scope: exact domains and expanded CIDRs."""
        hosts = sorted(self.allow.exact)
        total = sum(n.num_addresses for n in self.allow.cidrs)
        if total > self.max_cidr_hosts:
            raise ScopeError(
                f"in_scope CIDRs cover {total} addresses, over max_cidr_hosts={self.max_cidr_hosts}; "
                "raise the limit deliberately or narrow the range"
            )
        for net in self.allow.cidrs:
            hosts += [str(ip) for ip in (net.hosts() if net.num_addresses > 2 else net)]
        return [h for h in dict.fromkeys(hosts) if self.check(h)]

    def enum_roots(self) -> list[str]:
        """Domains whose subdomains may be enumerated (wildcard rules only)."""
        return sorted(set(self.allow.wildcards))

    def fingerprint(self) -> str:
        def dump(r: RuleSet) -> list[object]:
            return [sorted(r.exact), sorted(r.wildcards), sorted(map(str, r.cidrs)), sorted(p.pattern for p in r.regexes)]

        return hashlib.sha256(repr([dump(self.allow), dump(self.deny)]).encode()).hexdigest()[:16]
