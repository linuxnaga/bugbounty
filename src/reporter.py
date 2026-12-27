"""Write JSONL exports, a Markdown triage summary and one report draft per finding."""
from __future__ import annotations

import hashlib
import html
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from . import cvss
from .config import SEVERITIES, Program, Settings
from .db import Database
from .diff import Diff
from .redactor import Redactor

_MD_SPECIAL = re.compile(r"([\\`*_\[\]|~])")
_LIST_LIMIT = 200


def md(value: Any) -> str:
    """Escape target-controlled text so it cannot add Markdown, HTML or links to a report."""
    text = " ".join(str(value if value is not None else "").split())
    return _MD_SPECIAL.sub(r"\\\1", html.escape(text, quote=False))


def code(value: Any) -> str:
    """Inline code that survives backticks and table pipes in the value."""
    return "`" + " ".join(str(value).split()).replace("`", "'").replace("|", "\\|") + "`"


def fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}http\n{text.strip()}\n{ticks}"


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:60] or "finding"


class Reporter:
    def __init__(self, db: Database, program: Program, settings: Settings, out_dir: Path) -> None:
        self.db, self.program, self.settings, self.out_dir = db, program, settings, out_dir
        # Stored data is already redacted. This second pass covers rules added since then.
        self.redactor = Redactor(program.secret_literals, settings.report.extra_redact_patterns)

    def write_all(self, run: sqlite3.Row, diff: Diff) -> list[Path]:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        seq = run["seq"]
        findings = self.db.findings(seq)
        self._jsonl("assets.jsonl", (
            {"kind": kind, "value": value, **data}
            for kind in ("host", "service") for value, data in self.db.assets(seq, kind).items()))
        self._jsonl("endpoints.jsonl", (dict(r) for r in self.db.endpoints(seq)))
        self._jsonl("findings.jsonl", findings)
        self._write("diff.json", json.dumps(self.redactor.data(diff.to_dict()), indent=2))
        drafts = self._drafts(run, findings, diff)
        return [self._write("triage.md", self.triage(run, diff, findings, drafts)), *drafts.values()]

    def _jsonl(self, name: str, rows: Iterable[dict[str, Any]]) -> None:
        with open(self.out_dir / name, "w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(self.redactor.data(row), ensure_ascii=False) + "\n")

    def _write(self, name: str, text: str) -> Path:
        path = self.out_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.redactor.text(text) if name.endswith(".md") else text, encoding="utf-8")
        return path

    def triage(self, run: sqlite3.Row, diff: Diff, findings: list[dict[str, Any]], drafts: dict[int, Path]) -> str:
        seq = run["seq"]
        services = self.db.assets(seq, "service")
        dismissed = sum(f["status"] == "dismissed" for f in findings)
        findings = [f for f in findings if f["status"] != "dismissed"]
        count = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
        out = [
            f"# Triage: {md(self.program.name)}", "",
            f"- Run: {code(run['id'])} ({run['status']}), started {run['started_at']}",
            f"- Compared with: {code(diff.baseline_id) if diff.baseline_id else 'nothing, this is the first baseline'}",
            f"- Policy: {md(self.program.policy_url) or 'not recorded'}",
            f"- Hosts {len(self.db.assets(seq, 'host'))}, live services {len(services)}, "
            f"endpoints {sum(1 for _ in self.db.endpoints(seq))}, "
            f"findings {len(findings)} (medium {count['medium']}, low {count['low']}, info {count['info']})",
            "",
        ]
        failed = [r for r in self.db.task_summary(seq) if r["failed"] or r["pending"]]
        if failed:
            out += ["> **Incomplete run.** Missing results below may be tool failures, not changes.", ""]
            out += [f"- {r['stage']}: {r['failed']} failed, {r['pending']} not run. {md(self.redactor.text(r['error'] or ''))[:300]}"
                    for r in failed] + [""]

        if diff.is_baseline:
            out += ["Everything in this run is new because there is no earlier run to compare with.", ""]
        else:
            out += ["## Changes", ""]
            out += self._section("New hosts", [code(h) for h in diff.new_hosts])
            out += self._section("New services", [
                f"{code(s['url'])} {s.get('status')} {md(s.get('title'))}" for s in diff.new_services])
            out += self._section("Changed services", [
                f"{code(s['url'])}: " + "; ".join(
                    f"{k} {code(_show(a))} to {code(_show(b))}" for k, (a, b) in s["changes"].items())
                for s in diff.changed_services])
            out += self._section("No longer responding", [code(u) for u in diff.gone_services])
            out += self._section("New endpoints", [code(e) for e in diff.new_endpoints])
            out += self._section("No longer detected", [
                f"{md(f['template_id'])} at {code(f['location'])}" for f in diff.resolved_findings])
            if not (diff.alertable or diff.gone_services or diff.resolved_findings):
                out += ["No changes.", ""]

        new = {(f["template_id"], f["matcher"], f["location"]) for f in diff.new_findings}
        out += ["## Findings to review", ""]
        if findings:
            out += ["| Severity | New | Status | Check | Location | Draft |", "| --- | --- | --- | --- | --- | --- |"]
            for f in findings:
                draft = drafts.get(f["id"])
                link = f"[draft]({draft.relative_to(self.out_dir).as_posix()})" if draft else ""
                label = f["data"].get("name") or f["template_id"]
                if f["matcher"]:
                    label += f" ({f['matcher']})"
                fresh = "yes" if (f["template_id"], f["matcher"], f["location"]) in new else ""
                out.append(f"| {f['severity']} | {fresh} | {'' if f['status'] == 'new' else f['status']} | {md(label)} | {code(f['location'])} | {link} |")
        else:
            out.append("None.")
        if dismissed:
            out += ["", f"{dismissed} dismissed finding(s) not shown."]
        out += ["", "## Live services", ""]
        if services:
            out += ["| Service | Status | Title | Server | Technology |", "| --- | --- | --- | --- | --- |"]
            out += [f"| {code(u)} | {d.get('status')} | {md(d.get('title'))} | {md(d.get('server'))} | "
                    f"{md(', '.join(d.get('tech') or []))} |" for u, d in list(services.items())[:_LIST_LIMIT]]
            if len(services) > _LIST_LIMIT:
                out.append(f"\n{len(services) - _LIST_LIMIT} more in assets.jsonl.")
        else:
            out.append("None.")
        return "\n".join(out) + "\n"

    @staticmethod
    def _section(title: str, items: list[str]) -> list[str]:
        if not items:
            return []
        shown = [f"- {i}" for i in items[:_LIST_LIMIT]]
        if len(items) > _LIST_LIMIT:
            shown.append(f"- {len(items) - _LIST_LIMIT} more in diff.json")
        return [f"### {title} ({len(items)})", "", *shown, ""]

    def _drafts(self, run: sqlite3.Row, findings: list[dict[str, Any]], diff: Diff) -> dict[int, Path]:
        floor = SEVERITIES.index(self.settings.report.draft_min_severity)
        drafts = {}
        for finding in findings:
            # A finding that you confirmed gets a draft whatever severity the check gave it.
            if finding["status"] in ("dismissed", "duplicate") or (
                    SEVERITIES.index(finding["severity"]) < floor and finding["status"] == "new"):
                continue
            identity = f"{finding['template_id']}|{finding['matcher']}|{finding['location']}"
            digest = hashlib.sha256(identity.encode()).hexdigest()[:8]
            name = f"drafts/{finding['severity']}-{_slug(finding['template_id'])}-{digest}.md"
            drafts[finding["id"]] = self._write(name, self.draft(run, finding))
        return drafts

    def missing(self, finding: dict[str, Any]) -> list[str]:
        """What still has to be done by hand before this report can be submitted."""
        return [text for needed, text in (
            (finding["status"] == "new", "Reproduce it by hand and mark it as confirmed"),
            (not finding["steps"], "Write the steps you used"),
            (not finding["impact"], "Describe the impact you confirmed"),
            (not finding["cvss"], "Score the severity"),
        ) if needed]

    def fields(self, finding: dict[str, Any], platform: str) -> list[tuple[str, str]]:
        """Values for the form fields around the report text, named as the platform names them."""
        data, location = finding["data"], finding["location"]
        severity = f"{finding['severity']} (from the check, not assessed)"
        if finding["cvss"]:
            value, rating = cvss.score(finding["cvss"])
            severity = f"{value} {rating} ({finding['cvss']})"
        weakness = ", ".join(data.get("cwe") or []) or "TODO: choose the closest match"
        title = f"{data.get('name') or finding['template_id']} on {_host(location)}"
        if platform == "hackerone":
            return [("Title", title), ("Asset", _host(location)), ("Weakness", weakness), ("Severity", severity)]
        if platform == "bugcrowd":
            return [("Summary title", title), ("Target", _host(location)),
                    ("Technical severity", "TODO: choose the VRT category that matches"), ("URL / Location", location),
                    ("CVSS", severity)]
        return [("Title", title), ("Program", self.program.name), ("Policy", self.program.policy_url), ("Asset", _host(location)),
                ("Location", location), ("Severity", severity), ("Weakness", weakness)]

    def body(self, finding: dict[str, Any], platform: str) -> str:
        """The report text, laid out like the platform's own template."""
        data, location = finding["data"], finding["location"]
        summary = [md(data.get("description")) or "TODO: describe the issue in your own words.", ""]
        kind = "Look up the DNS records of" if data.get("type") == "dns" else \
            "Request" if "://" in location and data.get("type") != "tls" else "Open a TLS connection to"
        steps = [finding["steps"] or "\n".join([
            f"1. {kind} {code(location)}.", "2. Compare the result with the evidence below.",
            "3. TODO: add the exact steps you used to confirm it by hand."]), ""]
        impact = [finding["impact"] or "TODO: state what an attacker gains here, based on what you confirmed.", ""]
        evidence = []
        if data.get("extracted"):
            evidence += ["Details from the check:", "", *[f"- {code(e)}" for e in data["extracted"]], ""]
        for label in ("request", "response"):
            if data.get(label):
                evidence += [f"{label.capitalize()}, with likely secrets masked:", "", fence(data[label]), ""]
        shots = [f"![{name}]({name})" for name, _ in shot_names(self.db.attachments(finding["id"]))]
        if shots:
            evidence += ["Screenshots:", "", *shots, ""]
        evidence = evidence or ["TODO: attach a screenshot or the response you saw.", ""]
        fix = [md(data["remediation"]), ""] if data.get("remediation") else []
        references = [*[f"- {md(r)}" for r in data["reference"]], ""] if data.get("reference") else []

        def section(title: str, lines: list[str]) -> list[str]:
            return [f"## {title}", "", *lines] if lines else []

        if platform == "hackerone":
            parts = [("Summary", summary), ("Steps To Reproduce", steps), ("Supporting Material/References", evidence + references),
                     ("Suggested fix", fix), ("Impact", impact)]
        elif platform == "bugcrowd":
            parts = [("Overview", summary), ("Walkthrough & PoC", steps), ("Vulnerability Evidence", evidence),
                     ("Demonstrated Impact", impact), ("Suggested fix", fix), ("References", references)]
        else:
            parts = [("Summary", summary), ("Steps to reproduce", steps), ("Evidence", evidence), ("Impact", impact),
                     ("Suggested fix", fix), ("References", references)]
        return "\n".join(line for title, lines in parts for line in section(title, lines))

    def draft(self, run: sqlite3.Row, finding: dict[str, Any], platform: str | None = None) -> str:
        """One Markdown file: form fields, report text and, until it is finished, what is missing."""
        platform = platform or self.program.platform
        fields = self.fields(finding, platform)
        out = [f"# {md(fields[0][1])}", ""]
        missing = self.missing(finding)
        if missing:
            out += ["> **Draft for manual review.** An automated check produced this. Reproduce it by hand, "
                    "confirm the impact and check the program policy before submitting.", ""]
        out += ["| Field | Value |", "| --- | --- |", *(f"| {md(k)} | {md(v)} |" for k, v in fields[1:]),
                f"| Check | {code(finding['template_id'])}{' / ' + code(finding['matcher']) if finding['matcher'] else ''} |",
                f"| Run | {code(run['id'])} |", "", self.body(finding, platform)]
        if missing:
            out += ["## Before submitting", "", *(f"- [ ] {item}" for item in missing),
                    "- [ ] Check that the asset and issue type are eligible under the current policy",
                    "- [ ] Check that it is not a known or duplicate issue",
                    "- [ ] Check the evidence and screenshots for secrets and personal data", ""]
        return "\n".join(out)


def _host(location: str) -> str:
    return urlsplit(location if "://" in location else f"//{location}").hostname or location


def shot_names(attachments: list[sqlite3.Row]) -> list[tuple[str, sqlite3.Row]]:
    """File names as used inside a report, numbered so that two uploads cannot collide."""
    return [(f"{index}-{row['name']}", row) for index, row in enumerate(attachments, 1)]


def _show(value: Any) -> str:
    text = ", ".join(map(str, value)) if isinstance(value, list) else str(value if value is not None else "")
    return text or "(empty)"
