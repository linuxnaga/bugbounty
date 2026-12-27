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
            out += ["| Severity | New | Check | Location | Draft |", "| --- | --- | --- | --- | --- |"]
            for f in findings:
                draft = drafts.get(f["id"])
                link = f"[draft]({draft.relative_to(self.out_dir).as_posix()})" if draft else ""
                label = f["data"].get("name") or f["template_id"]
                if f["matcher"]:
                    label += f" ({f['matcher']})"
                fresh = "yes" if (f["template_id"], f["matcher"], f["location"]) in new else ""
                out.append(f"| {f['severity']} | {fresh} | {md(label)} | {code(f['location'])} | {link} |")
        else:
            out.append("None.")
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
            if SEVERITIES.index(finding["severity"]) < floor:
                continue
            identity = f"{finding['template_id']}|{finding['matcher']}|{finding['location']}"
            digest = hashlib.sha256(identity.encode()).hexdigest()[:8]
            name = f"drafts/{finding['severity']}-{_slug(finding['template_id'])}-{digest}.md"
            drafts[finding["id"]] = self._write(name, self.draft(run, finding))
        return drafts

    def draft(self, run: sqlite3.Row, finding: dict[str, Any]) -> str:
        data, location = finding["data"], finding["location"]
        host = urlsplit(location if "://" in location else f"//{location}").hostname or location
        out = [
            f"# {md(data.get('name') or finding['template_id'])} on {md(host)}", "",
            "> **Draft for manual review.** An automated check produced this. Reproduce it by hand, "
            "confirm the impact and check the program policy before submitting.", "",
            "## Overview", "",
            "| Field | Value |", "| --- | --- |",
            f"| Program | {md(self.program.name)} |",
            f"| Policy | {md(self.program.policy_url)} |",
            f"| Asset | {code(host)} |",
            f"| Location | {code(location)} |",
            f"| Suggested severity | {finding['severity']} (from the check, not assessed) |",
            f"| Weakness | {md(', '.join(data.get('cwe') or [])) or 'TODO'} |",
            f"| Check | {code(finding['template_id'])}{' / ' + code(finding['matcher']) if finding['matcher'] else ''} |",
            f"| Run | {code(run['id'])} |", "",
            "## Summary", "", md(data.get("description")) or "TODO: describe the issue in your own words.", "",
            "## Steps to reproduce", "",
            f"1. Request {code(location)}." if "://" in location else f"1. Open a TLS connection to {code(location)}.",
            "2. Compare the response with the evidence below.",
            "3. TODO: add the exact steps you used to confirm it by hand.", "",
            "## Evidence", "", "Likely secrets and personal data are masked.", "",
        ]
        if data.get("extracted"):
            out += ["Extracted values:", "", *[f"- {code(e)}" for e in data["extracted"]], ""]
        for label in ("request", "response"):
            if data.get(label):
                out += [f"{label.capitalize()}:", "", fence(data[label]), ""]
        out += [
            "## Impact", "", "TODO: state what an attacker gains here, based on what you confirmed.", "",
            "## Suggested fix", "", md(data.get("remediation")) or "TODO", "",
        ]
        if data.get("reference"):
            out += ["## References", "", *[f"- {md(r)}" for r in data["reference"]], ""]
        out += [
            "## Before submitting", "",
            "- [ ] Reproduced by hand", "- [ ] Asset and issue type are eligible under the current policy",
            "- [ ] Not a known or duplicate issue", "- [ ] No secrets or personal data left in the evidence", "",
        ]
        return "\n".join(out)


def _show(value: Any) -> str:
    text = ", ".join(map(str, value)) if isinstance(value, list) else str(value if value is not None else "")
    return text or "(empty)"
