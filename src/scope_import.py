"""Turn a pasted scope table into a proposal for a scope file.

Nothing here widens scope on a guess. A row that cannot be expressed exactly, such as a single
path on a shared host, is left out with a reason, and the person decides. The proposal always
has authorization.confirmed set to false.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from dataclasses import asdict, dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

import yaml

from .scope import RuleSet, ScopeError, parse_target

IN, OUT, SKIP = "in", "out", "skip"

_OUT_WORDS = re.compile(r"\bout[ -]of[ -]scope\b|\bnot in scope\b|\bineligible for submission\b|\bexclusions?\b|\bexcluded\b", re.I)
_IN_WORDS = re.compile(r"\bin[ -]scope\b", re.I)
_NEGATION = re.compile(r"\b(?:not|never|except|excluding|don['’]?t|avoid|without|other than|unless|exclude)\b", re.I)
_TOKEN = re.compile(
    r"https?://[^\s,;|<>\"'()]+"
    r"|(?<![\w.@/*-])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w./-]*\w)"
    r"|(?<![\w.@/*-])[0-9a-f]{1,4}:[0-9a-f:]+(?:/\d{1,3})?"
    r"|(?<![\w.@/*-])(?:[\w*-]+\.)+(?:[a-z][a-z0-9-]*[a-z0-9]|\*)(?::\d+)?(?:/[^\s,;|<>\"'()]*)?", re.I)
# Words that surround a target in the platforms' own tables, so the row is not a sentence.
_TABLE_WORDS = re.compile(
    r"\b(?:url|domain|wildcard|cidr|ip address|other|api(?: testing)?|website(?: testing)?|web ?app\w*|critical|high|medium|low|none|"
    r"in[ -]scope|out[ -]of[ -]scope|eligible|ineligible|bounty|target|name|type|asset|testing|yes|no|true|false|p[1-5]|"
    r"core|non-core|tier ?\d|\$?\d[\d,.]*k?)\b", re.I)
_FILE_LIKE = re.compile(r"\.(?:apk|ipa|exe|dmg|zip|pdf|png|jpe?g|html?|js|php|md|txt|json)$", re.I)
_HOST_TYPES = {"url", "domain", "wildcard", "cidr", "ipaddress", "api", "website", "otherasset", "other"}


@dataclass
class Entry:
    source: str   # what the table said
    section: str  # in, out or skip
    rule: str     # the rule for the scope file; empty when it cannot be written as one
    kind: str     # domains, cidrs or regex
    reason: str = ""


def _convert(raw: str, section: str) -> tuple[str, str]:
    """Return (kind, rule) for one target, or raise ScopeError with an explanation."""
    text = raw.strip().rstrip(".,;")
    if "://" not in text and "/" in text or re.fullmatch(r"[\d.]+|[0-9a-fA-F:]*:[0-9a-fA-F:]+", text):
        try:
            return "cidrs", str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            pass
    has_scheme = "://" in text
    parts = urlsplit(text if has_scheme else f"//{text}")
    host, path = (parts.netloc.rpartition("@")[2]).lower(), parts.path
    if not has_scheme:
        host = host or text.lower()
    # A trailing /* means the whole site.
    whole_site = path in ("", "/", "/*") and not parts.query
    name, _, port = host.partition(":")
    simple = name[2:] if name.startswith("*.") else name
    if whole_site and not port and "*" not in simple:
        RuleSet.build(domains=[name])
        return "domains", name
    if section != OUT:
        if "*" in simple:
            raise ScopeError("this wildcard form has no exact equivalent; add the hosts one by one")
        if port and whole_site:
            raise ScopeError(f"only port {port} is listed, but a rule would cover every port of {name}")
        raise ScopeError(f"only one path is listed, but a rule would cover all of {name}")
    # An exclusion can be exact, because exclusions may be regular expressions.
    if name.replace("*", "").strip(".") == "":
        raise ScopeError("this would exclude everything")
    if "*" not in name:
        parse_target(name)
    pattern = re.escape(name).replace(r"\*", "[^/]*")
    pattern = f"^(?:https?://)?{pattern}" + (f":{port}" if port and port not in ("80", "443") else r"(?::\d+)?")
    if whole_site:
        pattern += "(?:/|$)"
    else:
        # /admin/* and /admin/ exclude /admin as well.
        body = re.escape(re.sub(r"/\*?$", "", path)).replace(r"\*", ".*")
        pattern += body if path.endswith("*") and not path.endswith("/*") else body + "(?:[/?#]|$)"
    RuleSet.build(regex=[pattern])
    return "regex", pattern


def _entry(source: str, section: str, reason: str = "") -> Entry:
    try:
        kind, rule = _convert(source, section)
    except ScopeError as exc:
        # An exclusion that cannot be written must not get lost silently.
        problem = str(exc) if section != OUT else f"EXCLUSION NOT WRITTEN, add it by hand: {exc}"
        return Entry(source, SKIP, "", "domains", problem)
    return Entry(source, section, rule, kind, reason)


def _table(text: str) -> list[Entry] | None:
    """HackerOne's scope download: a header row and tab, comma or semicolon separators."""
    header = text.split("\n", 1)[0].lower()
    if "identifier" not in header or "asset_type" not in header:
        return None
    delimiter = max("\t,;", key=header.count)
    entries = []
    for row in csv.DictReader(io.StringIO(text), delimiter=delimiter):
        # A short row has None for its missing cells. Read those as blank, never as "eligible".
        values = {str(k).strip().lower(): (v or "").strip() for k, v in row.items() if not isinstance(v, list)}
        name = values.get("identifier", "")
        if not name:
            continue
        kind = re.sub(r"[^a-z]", "", values.get("asset_type", "").lower())
        eligible = values.get("eligible_for_submission", "true").lower() in ("true", "yes", "1")
        if kind not in _HOST_TYPES:
            entries.append(Entry(name, SKIP, "", "domains", f"{values.get('asset_type')} is not a web target"))
            continue
        for part in filter(None, re.split(r"[,\s]+", name)):
            note = values.get("instruction", "")
            entries.append(_entry(part, IN if eligible else OUT, f"Program note: {note[:200]}" if note and eligible else ""))
    return entries


def _lines(text: str) -> list[Entry]:
    """Text copied from a page. Headings such as "Out of scope" apply to the lines below them."""
    entries, current = [], None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        tokens = [t for t in _TOKEN.findall(line) if not _FILE_LIKE.search(t)]
        out, inside = _OUT_WORDS.search(line), _IN_WORDS.search(line)
        marked = OUT if out else IN if inside else None
        if not tokens:
            if marked and len(line) <= 80:
                current = marked
            continue
        rest = line
        for token in tokens:
            rest = rest.replace(token, " ")
        prose = len(re.findall(r"[^\W\d_]{2,}", _TABLE_WORDS.sub(" ", rest))) > 3
        section = marked or current or IN
        for token in tokens:
            if section == IN and _NEGATION.search(rest):
                entries.append(Entry(token, SKIP, _rule_or_blank(token), "domains", f"Unclear wording: {line[:200]}"))
            elif section == IN and prose and current is None and marked is None:
                entries.append(Entry(token, SKIP, _rule_or_blank(token), "domains", f"Mentioned in a sentence: {line[:200]}"))
            else:
                entries.append(_entry(token, section))
    return entries


def _rule_or_blank(token: str) -> str:
    try:
        return _convert(token, IN)[1]
    except ScopeError:
        return ""


def parse(text: str) -> list[Entry]:
    text = text.replace("\r\n", "\n").replace("\ufeff", "").strip()
    found = _table(text)
    if found is None:
        found = _lines(text)
    unique: dict[tuple[str, str], Entry] = {}
    for entry in found:
        unique.setdefault((entry.source, entry.section), entry)
    excluded = {e.source for e in unique.values() if e.section == OUT}
    for entry in unique.values():
        if entry.section == IN and entry.source in excluded:
            entry.section, entry.reason = SKIP, "Also listed as out of scope, and exclusions win"
    return list(unique.values())


def looks_like_hackerone(text: str) -> bool:
    return _table(text.strip()[:2000]) is not None


def build(name: str, current: dict[str, Any], choices: Iterable[tuple[str, str]], platform: str | None = None) -> str:
    """Write a scope file from (target, section) pairs, keeping the program's other settings."""
    allow: dict[str, list[str]] = {"domains": [], "cidrs": []}
    deny: dict[str, list[str]] = {"domains": [], "cidrs": [], "regex": []}
    for source, section in choices:
        if section not in (IN, OUT):
            continue
        kind, rule = _convert(source, section)
        rules = allow if section == IN else deny
        if rule not in rules[kind]:
            rules[kind].append(rule)
    # "Out of scope: shop.example.com" normally means everything below it too. Leave that out
    # only when in_scope lists something below it on purpose.
    listed = [d.removeprefix("*.") for d in allow["domains"]]
    for domain in list(deny["domains"]):
        below = f"*.{domain}"
        if not domain.startswith("*.") and below not in deny["domains"] \
                and not any(d == domain or d.endswith("." + domain) for d in listed):
            deny["domains"].append(below)
    auth = current.get("authorization") if isinstance(current.get("authorization"), dict) else {}
    policy = str((auth or {}).get("policy_url") or "")
    if "example.com" in policy:
        policy = ""
    keep = {k: current[k] for k in ("max_rps", "max_cidr_hosts", "headers") if current.get(k) is not None}
    platform = platform or current.get("platform")
    document = {
        "name": name, **({"platform": platform} if platform else {}),
        "authorization": {"policy_url": policy, "confirmed": False},
        "in_scope": allow, "out_of_scope": deny, **keep,
    }
    return ("# Imported from a pasted scope table. Compare it with the policy page, then set\n"
            "# authorization.confirmed to true. out_of_scope always wins over in_scope.\n"
            + yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=1000))


def to_dicts(entries: list[Entry]) -> list[dict[str, str]]:
    return [asdict(e) for e in entries]
