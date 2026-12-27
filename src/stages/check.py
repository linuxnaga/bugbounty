"""Stage 4: safe configuration checks with nuclei.

Severity alone does not make a template safe: many low and medium templates send POST
requests, injection strings or default passwords. So each template is read first and only
passed to nuclei when it consists of plain GET/HEAD requests or TLS handshakes, with no
payload lists, scripting or attack strings. Anything we do not recognise is refused.
"""
from __future__ import annotations

import logging
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

import yaml

from ..config import Settings
from ..scope import Scope
from .base import Context, clean, target_file

log = logging.getLogger("bountyflow")
_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

_TOP_KEYS = {"id", "info", "http", "ssl", "variables"}
_HTTP_KEYS = {
    "method", "path", "headers", "matchers", "matchers-condition", "extractors", "id", "name",
    "redirects", "host-redirects", "max-redirects", "stop-at-first-match", "max-size", "read-all",
    "disable-cookie", "cookie-reuse", "skip-variables-check",
}
_SSL_KEYS = {"address", "matchers", "matchers-condition", "extractors", "id"}
_SSL_ADDRESSES = {"{{Host}}:{{Port}}", "{{Hostname}}", "{{Host}}:443"}
_BLOCKED_TAGS = {
    "dos", "fuzz", "fuzzing", "bruteforce", "brute-force", "intrusive", "default-login", "default-logins",
    "credential-stuffing", "token-spray", "oast", "oob", "rce", "sqli", "xss", "ssrf", "lfi", "rfi",
    "ssti", "xxe", "injection", "crlf", "traversal", "deserialization", "auth-bypass", "file-upload",
    "fileupload", "intrusive-check", "dast", "honeypot", "local",
}
# The passive stage reports these from data it already has, once per service instead of per header.
_COVERED_BY_PASSIVE = {"http-missing-security-headers", "expired-ssl"}
_PLACEHOLDER = re.compile(r"\{\{(.*?)\}\}")
_SAFE_PLACEHOLDERS = {"BaseURL", "RootURL", "Hostname", "Host", "Port", "Scheme", "Path", "randstr"}
_START = re.compile(r"^\{\{(?:BaseURL|RootURL)\}\}(?=[/?]|$)")
_ATTACK = re.compile(
    r"[<>'\"\\;|`$\x00-\x1f]|\.\./|\.\.;|%(?:2e%2e|25|27|22|3c|3e|0a|0d|00|24|60|7c|5c|3b)|"
    r"/etc/|union[+ %]|select[+ %]|sleep\(|https?://|(?:=|%3d)(?://|%2f%2f)", re.I)
_STATE_CHANGING = re.compile(
    r"(?:log|sign)[-_]?(?:out|off)|delete|destroy|shutdown|reboot|restart|unsubscribe|deactivate|purge|flush", re.I)
_BLOCKED_HEADERS = {"authorization", "proxy-authorization", "cookie", "host", "content-length", "transfer-encoding"}


@dataclass(frozen=True)
class Verdict:
    safe: bool
    reason: str
    paths: tuple[str, ...] = ()


def vet_template(doc: Any, severities: set[str]) -> Verdict:
    def no(reason: str) -> Verdict:
        return Verdict(False, reason)

    if not isinstance(doc, dict) or not isinstance(doc.get("info"), dict):
        return no("not a template")
    info = doc["info"]
    if str(info.get("severity", "unknown")).lower() not in severities:
        return no("severity not enabled")
    extra = set(map(str, doc)) - _TOP_KEYS
    if extra:
        return no(f"uses {sorted(extra)[0]}")
    tags = info.get("tags") or ""
    tag_set = {t.strip().lower() for t in (tags if isinstance(tags, list) else str(tags).split(","))}
    if tag_set & _BLOCKED_TAGS:
        return no(f"tag {sorted(tag_set & _BLOCKED_TAGS)[0]}")
    http, ssl = doc.get("http") or [], doc.get("ssl") or []
    if not isinstance(http, list) or not isinstance(ssl, list) or not http + ssl:
        return no("no http or ssl section")
    if "interactsh" in repr(http + ssl).lower():
        return no("uses interactsh")

    paths: list[str] = []
    for request in http:
        if not isinstance(request, dict):
            return no("malformed request")
        extra = set(map(str, request)) - _HTTP_KEYS
        if extra:
            return no(f"request uses {sorted(extra)[0]}")
        if str(request.get("method", "")).upper() not in ("GET", "HEAD"):
            return no("method is not GET or HEAD")
        headers = request.get("headers") or {}
        if not isinstance(headers, dict):
            return no("malformed headers")
        for name, value in headers.items():
            if str(name).lower() in _BLOCKED_HEADERS or "{{" in str(value) or _ATTACK.search(_plain(str(value))):
                return no(f"header {name}")
        request_paths = request.get("path")
        if not isinstance(request_paths, list) or not request_paths:
            return no("no path list")
        for path in request_paths:
            path = str(path)
            if not _START.match(path):
                return no("path does not start at the target")
            if set(_PLACEHOLDER.findall(path)) - _SAFE_PLACEHOLDERS:
                return no("path uses computed values")
            if _ATTACK.search(_START.sub("", path)):
                return no("path contains an attack string")
            if _STATE_CHANGING.search(path):
                return no("path may change state")
            paths.append(path)
    for request in ssl:
        if not isinstance(request, dict) or set(map(str, request)) - _SSL_KEYS:
            return no("ssl request uses unsupported options")
        if str(request.get("address")) not in _SSL_ADDRESSES:
            return no("ssl address is not the target")
    return Verdict(True, "ok", tuple(paths))


def _plain(header_value: str) -> str:
    """User-Agent style values legitimately contain ; and quotes."""
    return re.sub(r"[;'\"]", "", header_value)


def expand_path(path: str, origin: str) -> str:
    parts = urlsplit(origin)
    values = {
        "BaseURL": origin, "RootURL": origin, "Hostname": parts.netloc, "Host": parts.hostname or "",
        "Port": str(parts.port or (443 if parts.scheme == "https" else 80)), "Scheme": parts.scheme,
        "Path": "", "randstr": "randstr",
    }
    return _PLACEHOLDER.sub(lambda m: values[m.group(1)], path)


def paths_in_scope(scope: Scope, paths: tuple[str, ...], origin: str) -> bool:
    """True when no request of a template would hit an excluded URL on this service."""
    return not scope.deny.regexes or all(scope.check(expand_path(p, origin)) for p in paths)


def chunk_templates(templates: dict[str, Verdict], max_requests: float) -> list[list[str]]:
    """Split templates so that one command can finish inside its timeout at the allowed rate."""
    chunks: list[list[str]] = [[]]
    used = 0
    for path, verdict in templates.items():
        cost = max(1, len(verdict.paths))
        if chunks[-1] and used + cost > max_requests:
            chunks.append([])
            used = 0
        chunks[-1].append(path)
        used += cost
    return chunks


def _template_files(root: Path, wanted: list[str]) -> Iterator[Path]:
    for entry in wanted:
        path = (root / entry).resolve()
        if not path.is_relative_to(root) or not path.exists():
            log.warning("template path %s not found in %s", entry, root)
            continue
        yield from sorted(path.rglob("*.yaml")) if path.is_dir() else [path]


def select_templates(settings: Settings) -> tuple[dict[str, Verdict], dict[str, int]]:
    """Return approved template files with their request paths, and refusal counts by reason."""
    config = settings.check
    root = Path(config.templates_dir).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"nuclei templates not found at {root} (run: nuclei -update-templates)")
    ignored_ids, ignored_files = set(config.exclude_ids), set()
    covered = _COVERED_BY_PASSIVE if settings.stages.passive and settings.stages.probe else set()
    try:
        ignore = yaml.load((root / ".nuclei-ignore").read_text(encoding="utf-8"), Loader=_Loader) or {}
        ignored_files = {str((root / f).resolve()) for f in ignore.get("files") or []}
    except (OSError, yaml.YAMLError, AttributeError):
        pass
    approved: dict[str, Verdict] = {}
    refused: dict[str, int] = {}
    for path in _template_files(root, config.template_paths):
        try:
            doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)
            verdict = vet_template(doc, set(config.severities))
            if verdict.safe and doc.get("id") in covered:
                verdict = Verdict(False, "already covered by the passive checks")
            elif verdict.safe and (doc.get("id") in ignored_ids or str(path) in ignored_files):
                verdict = Verdict(False, "excluded by configuration")
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            verdict = Verdict(False, "unreadable")
        if verdict.safe:
            approved[str(path)] = verdict
        else:
            refused[verdict.reason] = refused.get(verdict.reason, 0) + 1
    return approved, refused


class Check:
    name = "check"

    def __init__(self) -> None:
        self._templates: dict[str, Verdict] | None = None

    def tools(self, settings: Settings) -> list[str]:
        return ["nuclei"]

    def plan(self, ctx: Context) -> dict[str, Any]:
        services, _ = ctx.scope.filter(ctx.db.assets(ctx.seq, "service"))
        return {url: url for url in services}

    def templates(self, ctx: Context) -> dict[str, Verdict]:
        if self._templates is None:
            self._templates, refused = select_templates(ctx.settings)
            log.info("check: %d templates approved, %d refused by safety rules or severity",
                     len(self._templates), sum(refused.values()))
        return self._templates

    def execute(self, ctx: Context, key: str, payload: Any) -> str | None:
        if not ctx.scope.check(payload) or not ctx.reachable([urlsplit(payload).hostname or ""]):
            return None
        approved = self.templates(ctx)
        chosen = {p: v for p, v in approved.items() if paths_in_scope(ctx.scope, v.paths, payload)}
        if len(chosen) < len(approved):
            log.info("check: %d templates skipped because they request excluded paths", len(approved) - len(chosen))
        if not chosen:
            return "no approved templates to run"
        error = None
        for chunk in chunk_templates(chosen, ctx.rps * ctx.settings.limits.command_timeout * 0.5):
            error = self._scan(ctx, payload, chunk) or error
        return error

    def _scan(self, ctx: Context, url: str, templates: list[str]) -> str | None:
        limits = ctx.settings.limits
        # One request per short interval spaces requests evenly instead of sending bursts.
        rate = ["-rl", "1", "-rld", f"{math.ceil(1000 / ctx.rps)}ms"]
        private_ok = ctx.settings.probe.allow_private or ctx.scope.allow.cidrs
        with target_file(ctx, templates) as template_path:
            result = ctx.runner.run([
                ctx.tools["nuclei"], "-u", url, "-t", template_path,
                "-jsonl", "-silent", "-nc", "-duc", "-no-stdin", "-ot",
                "-config", ctx.empty_config(),
                "-s", ",".join(ctx.settings.check.severities), "-pt", "http,ssl",
                "-dut", "-dr", "-ni", "-nh",
                *([] if private_ok else ["-lna"]),
                *rate, "-c", str(limits.concurrency), "-bs", "1",
                "-timeout", str(limits.request_timeout), "-retries", str(limits.retries),
                *ctx.header_flags(),
            ], "check-nuclei")
        with ctx.db:
            for record in result.records:
                self._store(ctx, record)
        return result.error

    @staticmethod
    def _store(ctx: Context, record: Any) -> None:
        if not isinstance(record, dict) or not isinstance(record.get("info"), dict):
            return
        info = record["info"]
        severity = str(info.get("severity", "")).lower()
        location = clean(record.get("matched-at") or record.get("host"), 1000)
        probe_url = location if "://" in location else f"https://{location}/"
        if severity not in ctx.settings.check.severities or not ctx.scope.check(probe_url):
            return
        limit = ctx.settings.report.max_evidence_chars
        classification = info.get("classification") or {}
        ctx.db.see_finding(
            ctx.seq, ctx.program.name, clean(record.get("template-id"), 200),
            clean(record.get("matcher-name") or record.get("extractor-name"), 200), location, severity,
            {
                "name": clean(info.get("name")),
                "description": str(info.get("description") or "")[:2000],
                "remediation": str(info.get("remediation") or "")[:2000],
                "reference": [clean(r, 500) for r in _as_list(info.get("reference"))][:10],
                "cwe": [clean(c, 20).upper() for c in _as_list(classification.get("cwe-id"))],
                "extracted": [clean(e) for e in _as_list(record.get("extracted-results"))][:20],
                "request": str(record.get("request") or "")[:limit],
                "response": str(record.get("response") or "")[:limit],
                "type": clean(record.get("type"), 20),
            },
        )


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value] if value else []
