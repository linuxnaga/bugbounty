"""Load and strictly validate settings.yaml and program files.

Unknown keys are errors. A typo such as "out_of_scop" must never silently widen scope.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

from .scope import RuleSet, Scope, ScopeError

_ENV = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)\}")
_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_PORT = re.compile(r"^(?:(?:http|https):)?(\d{1,5})$")
_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Z_][A-Z0-9_]*)=(.*)$")
SEVERITIES = ("info", "low", "medium")
PLATFORMS = ("generic", "hackerone", "bugcrowd")


class ConfigError(ValueError):
    pass


@dataclass
class Limits:
    max_rps: float = 5
    concurrency: int = 5
    batch_size: int = 25
    command_timeout: int = 1800
    request_timeout: int = 10
    retries: int = 1
    max_output_mb: int = 200

    def validate(self) -> None:
        _bounds("limits.max_rps", self.max_rps, 1 / 60, 150)
        _bounds("limits.concurrency", self.concurrency, 1, 50)
        _bounds("limits.batch_size", self.batch_size, 1, 1000)
        _bounds("limits.command_timeout", self.command_timeout, 5, 86400)
        _bounds("limits.request_timeout", self.request_timeout, 1, 120)
        _bounds("limits.retries", self.retries, 0, 3)
        _bounds("limits.max_output_mb", self.max_output_mb, 1, 4096)


@dataclass
class Tools:
    subfinder: str = "subfinder"
    httpx: str = "httpx"
    katana: str = "katana"
    gau: str = "gau"
    nuclei: str = "nuclei"

    def validate(self) -> None:
        for f in fields(self):
            value = getattr(self, f.name)
            if not isinstance(value, str) or not value:
                raise ConfigError(f"tools.{f.name} must be a command name or path")
            setattr(self, f.name, os.path.expanduser(value))


@dataclass
class Stages:
    recon: bool = True
    probe: bool = True
    passive: bool = True
    discover: bool = True
    check: bool = True

    def validate(self) -> None:
        for f in fields(self):
            _is_bool(f"stages.{f.name}", getattr(self, f.name))


@dataclass
class Probe:
    ports: list[str] = field(default_factory=lambda: ["http:80", "https:443"])
    allow_private: bool = False

    def validate(self) -> None:
        _strings("probe.ports", self.ports)
        _is_bool("probe.allow_private", self.allow_private)
        if not self.ports:
            raise ConfigError("probe.ports must not be empty")
        for port in self.ports:
            match = _PORT.match(port)
            if not match or not 1 <= int(match.group(1)) <= 65535:
                raise ConfigError(f"probe.ports: {port!r} is not a port such as 8080 or https:8443")


@dataclass
class Passive:
    cert_days: int = 30

    def validate(self) -> None:
        _bounds("passive.cert_days", self.cert_days, 1, 365)


@dataclass
class Discover:
    crawl: bool = True
    archives: bool = True
    depth: int = 2
    max_pages_per_host: int = 200
    crawl_minutes: int = 10
    # Following a GET link can still change state. These links are never requested.
    skip_urls: list[str] = field(default_factory=lambda: [
        r"(?:log|sign)[-_]?(?:out|off)", r"unsubscribe", r"delete", r"remove", r"destroy",
        r"deactivate", r"cancel", r"reset", r"revoke", r"reboot", r"shutdown",
    ])

    def validate(self) -> None:
        _is_bool("discover.crawl", self.crawl)
        _is_bool("discover.archives", self.archives)
        _bounds("discover.depth", self.depth, 1, 5)
        _bounds("discover.max_pages_per_host", self.max_pages_per_host, 1, 10000)
        _bounds("discover.crawl_minutes", self.crawl_minutes, 1, 240)
        _strings("discover.skip_urls", self.skip_urls)
        RuleSet.build(regex=self.skip_urls)


@dataclass
class Check:
    severities: list[str] = field(default_factory=lambda: list(SEVERITIES))
    templates_dir: str = "~/nuclei-templates"
    template_paths: list[str] = field(default_factory=lambda: [
        "http/misconfiguration", "http/exposures", "ssl",
    ])
    exclude_ids: list[str] = field(default_factory=list)

    def validate(self) -> None:
        _strings("check.severities", self.severities)
        _strings("check.template_paths", self.template_paths)
        _strings("check.exclude_ids", self.exclude_ids)
        bad = set(self.severities) - set(SEVERITIES)
        if bad or not self.severities:
            raise ConfigError(f"check.severities may only contain {', '.join(SEVERITIES)}")
        for path in self.template_paths:
            if Path(path).is_absolute() or ".." in Path(path).parts:
                raise ConfigError(f"check.template_paths: {path!r} must stay inside templates_dir")


@dataclass
class Notify:
    webhook_url: str = ""
    format: str = "generic"
    max_items: int = 15
    desktop: bool = True

    def validate(self) -> None:
        _is_bool("notify.desktop", self.desktop)
        if self.format not in ("generic", "slack", "discord"):
            raise ConfigError("notify.format must be generic, slack or discord")
        _bounds("notify.max_items", self.max_items, 1, 50)
        if not isinstance(self.webhook_url, str):
            raise ConfigError("notify.webhook_url must be text")
        self.webhook_url = expand_env(self.webhook_url, "notify.webhook_url")
        if self.webhook_url and not self.webhook_url.startswith("https://"):
            raise ConfigError("notify.webhook_url must use https")


@dataclass
class Report:
    draft_min_severity: str = "low"
    max_evidence_chars: int = 4000
    extra_redact_patterns: list[str] = field(default_factory=list)

    def validate(self) -> None:
        if self.draft_min_severity not in SEVERITIES:
            raise ConfigError(f"report.draft_min_severity must be one of {', '.join(SEVERITIES)}")
        _bounds("report.max_evidence_chars", self.max_evidence_chars, 200, 100000)
        _strings("report.extra_redact_patterns", self.extra_redact_patterns)
        for pattern in self.extra_redact_patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ConfigError(f"report.extra_redact_patterns: {pattern!r}: {exc}") from exc


@dataclass
class Settings:
    limits: Limits = field(default_factory=Limits)
    tools: Tools = field(default_factory=Tools)
    stages: Stages = field(default_factory=Stages)
    probe: Probe = field(default_factory=Probe)
    passive: Passive = field(default_factory=Passive)
    discover: Discover = field(default_factory=Discover)
    check: Check = field(default_factory=Check)
    notify: Notify = field(default_factory=Notify)
    report: Report = field(default_factory=Report)
    resume_max_age_hours: int = 24


@dataclass
class Program:
    name: str
    policy_url: str
    authorized: bool
    scope: Scope
    max_rps: float | None
    headers: dict[str, str]
    secret_literals: list[str]
    platform: str = "generic"

    def rps(self, settings: Settings) -> float:
        """The lower of the global and program limits always wins."""
        return min(settings.limits.max_rps, self.max_rps or settings.limits.max_rps)


def _bounds(name: str, value: Any, low: float, high: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise ConfigError(f"{name} must be a number between {low:g} and {high:g}")


def _is_bool(name: str, value: Any) -> None:
    if not isinstance(value, bool):
        raise ConfigError(f"{name} must be true or false")


def _strings(name: str, value: Any) -> None:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{name} must be a list of text values")


def load_env_file(home: Path) -> None:
    """Read config/.env, for scheduled runs that do not start from your shell. The shell wins."""
    try:
        lines = (home / "config" / ".env").read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = _ENV_LINE.match(line)
        if not match:
            raise ConfigError(f"config/.env line {number} must look like NAME=value")
        value = match.group(2).strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        os.environ.setdefault(match.group(1), value)


def expand_env(value: str, where: str) -> str:
    def lookup(match: re.Match[str]) -> str:
        found = os.environ.get(match.group(1))
        if not found:
            raise ConfigError(f"{where}: environment variable {match.group(1)} is not set")
        return found

    return _ENV.sub(lookup, value)


class _UniqueKeyLoader(yaml.SafeLoader):
    """PyYAML keeps the last duplicate key, which could silently drop a denylist."""


def _unique_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    keys = [loader.construct_object(k, deep=True) for k, _ in node.value]
    for key in keys:
        if keys.count(key) > 1:
            raise ConfigError(f"duplicate key {key!r} on line {node.start_mark.line + 1}")
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
    except FileNotFoundError as exc:
        raise ConfigError(f"{path} not found (run: bountyflow init)") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a YAML mapping")
    return data


def _only(where: str, data: Any, allowed: set[str]) -> dict[str, Any]:
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{where} must be a mapping")
    unknown = {str(k) for k in data} - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(sorted(unknown))}; expected {', '.join(sorted(allowed))}")
    return data


def load_settings(home: Path) -> Settings:
    load_env_file(home)
    settings = Settings()
    sections = {f.name for f in fields(Settings)}
    data = _only("settings.yaml", _read_yaml(home / "config" / "settings.yaml"), sections)
    for name in sections - {"resume_max_age_hours"}:
        section = getattr(settings, name)
        values = _only(f"settings.yaml {name}", data.get(name), {f.name for f in fields(section)})
        for key, value in values.items():
            setattr(section, key, value)
        section.validate()
    settings.resume_max_age_hours = data.get("resume_max_age_hours", settings.resume_max_age_hours)
    _bounds("resume_max_age_hours", settings.resume_max_age_hours, 0, 24 * 30)
    return settings


def _rules(where: str, data: Any, allow_regex: bool) -> RuleSet:
    keys = {"domains", "cidrs"} | ({"regex"} if allow_regex else set())
    section = _only(where, data, keys)
    values: dict[str, list[str]] = {}
    for key in keys:
        value = section.get(key)
        value = [] if value is None else value
        _strings(f"{where}.{key}", value)
        values[key] = value
    return RuleSet.build(**values)


def check_name(name: str) -> None:
    if not _SLUG.match(name):
        raise ConfigError("program names use lowercase letters, digits, - and _")


def raw_program(home: Path, name: str) -> dict[str, Any]:
    """The program file as written, with ${VARIABLES} left alone."""
    check_name(name)
    return _read_yaml(home / "config" / "programs" / f"{name}.yaml")


def load_program(home: Path, name: str) -> Program:
    check_name(name)
    load_env_file(home)
    path = home / "config" / "programs" / f"{name}.yaml"
    data = _only(path.name, _read_yaml(path), {
        "name", "platform", "authorization", "in_scope", "out_of_scope", "max_rps", "headers", "max_cidr_hosts",
    })
    if data.get("name", name) != name:
        raise ConfigError(f"{path.name}: name must match the file name")
    platform = data.get("platform", "generic")
    if platform not in PLATFORMS:
        raise ConfigError(f"platform must be one of {', '.join(PLATFORMS)}")
    auth = _only(f"{path.name} authorization", data.get("authorization"), {"policy_url", "confirmed"})
    max_hosts = data.get("max_cidr_hosts", 256)
    _bounds("max_cidr_hosts", max_hosts, 1, 65536)
    if data.get("max_rps") is not None:
        _bounds("max_rps", data["max_rps"], 1 / 60, 150)
    try:
        scope = Scope(
            _rules("in_scope", data.get("in_scope"), allow_regex=False),
            _rules("out_of_scope", data.get("out_of_scope"), allow_regex=True),
            int(max_hosts),
        )
    except ScopeError as exc:
        raise ConfigError(f"{path.name}: {exc}") from exc

    headers: dict[str, str] = {}
    secrets: list[str] = []
    raw_headers = data.get("headers") or {}
    if not isinstance(raw_headers, dict):
        raise ConfigError("headers must be a mapping of name to value")
    for key, value in raw_headers.items():
        if not isinstance(key, str) or not isinstance(value, str) or not _HEADER_NAME.match(key):
            raise ConfigError(f"headers: {key!r} must be a header name with a text value")
        if key.lower() in ("host", "content-length", "transfer-encoding"):
            raise ConfigError(f"headers: {key} may not be overridden")
        expanded = expand_env(value, f"headers.{key}")
        if not expanded or not expanded.isprintable():
            raise ConfigError(f"headers: {key} has an empty value or control characters")
        if expanded != value:
            secrets += [os.environ[v] for v in _ENV.findall(value)]
        headers[key] = expanded
    return Program(
        name=name,
        policy_url=str(auth.get("policy_url") or ""),
        authorized=auth.get("confirmed") is True,
        scope=scope,
        max_rps=data.get("max_rps"),
        headers=headers,
        secret_literals=secrets,
        platform=platform,
    )
