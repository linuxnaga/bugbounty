"""Mask likely secrets and PII before anything is written to disk or sent out."""
from __future__ import annotations

import re
from typing import Any, Iterable

_SENSITIVE_KEY = (
    r"(?:api[_-]?key|apikey|access[_-]?key|secret|token|passw(?:or)?d|passphrase|pwd|"
    r"private[_-]?key|auth[_-]?(?:key|code)|session[_-]?id|sessid|credential)"
)
_SENSITIVE_FIELD = re.compile(
    rf"(?i)^(?:(?:proxy[_-])?authorization|(?:set[_-])?cookie|[\w-]{{0,40}}{_SENSITIVE_KEY}[\w-]{{0,40}})$"
)
_COOKIE_FIELD = re.compile(r"(?i)^(?:set[_-])?cookie$")
_COOKIE_ATTRS = {"path", "domain", "expires", "max-age", "samesite", "priority"}


# Extracted values worth keeping: version numbers. Everything else a template captures is
# usually the secret itself, without the surrounding text that patterns rely on.
_VERSION = re.compile(r"^v?\d{1,5}(?:\.\d{1,5}){1,3}(?:[-+][A-Za-z0-9.]{1,12})?$")


def mask(label: str) -> str:
    return f"[REDACTED:{label}]"


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def _mask_card(match: re.Match[str]) -> str:
    return mask("card") if _luhn(re.sub(r"\D", "", match.group())) else match.group()


def _mask_cookie_value(value: str) -> str:
    """Hide cookie values but keep names and flags, which matter for triage."""
    parts = []
    for part in value.split(";"):
        name, sep, _ = part.partition("=")
        keep = not sep or name.strip().lower() in _COOKIE_ATTRS
        parts.append(part if keep else f"{name}={mask('cookie')}")
    return ";".join(parts)


# Order matters: whole structures first, then vendor formats, then generic key=value.
_RULES: list[tuple[re.Pattern[str], Any]] = [
    (re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----.*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|\Z)", re.S),
     mask("private-key")),
    (re.compile(r"(?i)\b((?:set-)?cookie\s*:\s*)([^\r\n'\"]+)"),
     lambda m: m.group(1) + _mask_cookie_value(m.group(2))),
    (re.compile(r"(?i)\b((?:proxy-)?authorization\\?[\"']?\s*[:=](?!\s*\\?[\"']?\[REDACTED)\s*\\?[\"']?)[^\r\n\"'\\]+"),
     lambda m: m.group(1) + mask("auth")),
    (re.compile(r"(?i)\b(bearer\s+)(?!\[REDACTED)[a-z0-9._~+/=-]{8,}"), lambda m: m.group(1) + mask("bearer")),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?"), mask("jwt")),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), mask("aws-key-id")),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}"), mask("google-api-key")),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"), mask("github-token")),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}"), mask("gitlab-token")),
    (re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"), mask("slack-token")),
    (re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"), mask("slack-webhook")),
    (re.compile(r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/[A-Za-z0-9/_-]+"), mask("discord-webhook")),
    (re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}"), mask("stripe-key")),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), mask("api-key")),
    (re.compile(r"\bnpm_[A-Za-z0-9]{30,}"), mask("npm-token")),
    (re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"), mask("sendgrid-key")),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://)[^/\s:@\"']{1,200}:[^/\s@\"']{1,200}@"),
     lambda m: m.group(1) + mask("userinfo") + "@"),
    (re.compile(
        rf"(?i)((?<![\w-])[\w-]{{0,40}}{_SENSITIVE_KEY}[\w-]{{0,40}}\\?[\"']?\s{{0,5}}(?:=>|[:=])\s{{0,5}})"
        r"(?!\\?[\"']?\[REDACTED)(\"[^\"\r\n]+\"|'[^'\r\n]+'|\\\"[^\"\r\n]+\\\"|[^\s\"'&,;<>\\]{4,})"),
     lambda m: m.group(1) + mask("secret")),
    (re.compile(r"(?<![\w.+-])[A-Za-z0-9_.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}"), mask("email")),
    (re.compile(r"(?<![\w-])(?:4\d{3}|5[1-5]\d{2}|6011)([ -]?)\d{4}\1\d{4}\1\d{4}(?![\w-])"), _mask_card),
    (re.compile(r"(?<![\w-])3[47]\d{2}([ -]?)\d{6}\1\d{5}(?![\w-])"), _mask_card),
]


class Redactor:
    """Pattern-based redaction plus exact masking of secrets we were configured with."""

    def __init__(self, literals: Iterable[str] = (), extra_patterns: Iterable[str] = ()) -> None:
        self._literals = sorted({s for s in literals if len(s) >= 4}, key=len, reverse=True)
        self._extra = [re.compile(p) for p in extra_patterns]

    def text(self, value: str) -> str:
        for literal in self._literals:
            value = value.replace(literal, mask("configured-secret"))
        for pattern in self._extra:
            value = pattern.sub(mask("custom"), value)
        for pattern, replacement in _RULES:
            value = pattern.sub(replacement, value)
        return value

    def data(self, value: Any) -> Any:
        """Redact strings anywhere in parsed JSON, using field names as extra context."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.data(v) for v in value]
        if isinstance(value, dict):
            return {self.text(str(k)): self._field(str(k), v) for k, v in value.items()}
        return value

    def record(self, value: Any) -> Any:
        """Redact one JSON record from a tool, including values its extractors captured."""
        clean = self.data(value)
        if not isinstance(value, dict) or not isinstance(value.get("extracted-results"), list):
            return clean
        captured = [v for v in value["extracted-results"] if isinstance(v, str) and not _VERSION.match(v)]
        clean["extracted-results"] = [
            v if isinstance(v, str) and _VERSION.match(v) else f"[REDACTED:extracted, {len(str(v))} characters]"
            for v in value["extracted-results"]]
        # The same value usually appears in the evidence too. Short ones would shred the text.
        for name in ("request", "response", "curl-command"):
            if isinstance(clean.get(name), str):
                for item in sorted(captured, key=len, reverse=True):
                    if len(item) >= 6:
                        clean[name] = clean[name].replace(item, mask("extracted"))
        return clean

    def _field(self, key: str, value: Any) -> Any:
        if not _SENSITIVE_FIELD.match(key):
            return self.data(value)
        if isinstance(value, list):
            return [self._field(key, v) for v in value]
        if isinstance(value, str) and value and "[REDACTED" not in value:
            return _mask_cookie_value(value) if _COOKIE_FIELD.match(key) else mask("secret")
        return self.data(value)


class LineRedactor:
    """Redacts a stream line by line, hiding private keys that span several lines."""

    def __init__(self, redactor: Redactor) -> None:
        self._redactor = redactor
        self._in_key = False

    def __call__(self, line: str) -> str | None:
        if self._in_key:
            if "PRIVATE KEY-----" in line and "-----END" in line:
                self._in_key = False
            return None
        if re.search(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----", line) and "-----END" not in line:
            self._in_key = True
        return self._redactor.text(line)
