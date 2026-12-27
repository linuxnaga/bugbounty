"""Compare a run with what was already known.

"New" means never seen in an earlier finished run, and "changed" compares with the last
time the item was seen. A host that drops out for one run therefore does not alert again.
Dismissed findings never appear.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass, field
from typing import Any

from .db import FINAL, Database

BUILT_IN = "bountyflow-"  # prefix of findings made by the passive stage rather than by nuclei
# IP addresses and response bodies rotate constantly, so they are stored but not compared.
WATCHED = ("status", "title", "server", "tech", "location", "cname")


@dataclass
class Diff:
    program: str
    run_id: str
    baseline_id: str | None
    new_hosts: list[str] = field(default_factory=list)
    new_services: list[dict[str, Any]] = field(default_factory=list)
    changed_services: list[dict[str, Any]] = field(default_factory=list)
    gone_services: list[str] = field(default_factory=list)
    new_endpoints: list[str] = field(default_factory=list)
    new_findings: list[dict[str, Any]] = field(default_factory=list)
    resolved_findings: list[dict[str, Any]] = field(default_factory=list)

    @property
    def is_baseline(self) -> bool:
        return self.baseline_id is None

    @property
    def alertable(self) -> bool:
        return bool(self.new_hosts or self.new_services or self.changed_services
                    or self.new_endpoints or self.new_findings)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute(db: Database, run: sqlite3.Row, base: sqlite3.Row | None = None) -> Diff:
    program, seq = run["program"], run["seq"]
    if base is None:
        base = db.latest_final(program, before=seq)
    elif base["program"] != program or base["seq"] >= seq:
        raise ValueError("the baseline must be an earlier run of the same program")
    diff = Diff(program, run["id"], base["id"] if base else None)
    cutoff = base["seq"] if base else 0

    def unseen(kind: str) -> list[sqlite3.Row]:
        """Rows of this run whose item appears in no finished run up to the cutoff."""
        table, item, columns = {
            "host": ("asset_seen", "asset_id", "i.value, i.kind, s.data"),
            "endpoint": ("endpoint_seen", "endpoint_id", "i.method, i.url"),
            "finding": ("finding_seen", "finding_id", "i.template_id, i.matcher, i.location, s.severity, s.data"),
        }[kind]
        hidden = ("AND NOT EXISTS (SELECT 1 FROM reviews v WHERE v.finding_id = i.id AND v.status = 'dismissed')"
                  if kind == "finding" else "")
        parent = {"host": "assets", "endpoint": "endpoints", "finding": "findings"}[kind]
        return db.conn.execute(
            f"SELECT {columns} FROM {table} s JOIN {parent} i ON i.id = s.{item} "
            f"WHERE s.run_seq = ? AND NOT EXISTS (SELECT 1 FROM {table} p JOIN runs r ON r.seq = p.run_seq "
            f"WHERE p.{item} = s.{item} AND p.run_seq <= ? AND r.status IN (?,?)) {hidden} ORDER BY i.id",
            (seq, cutoff, *FINAL)).fetchall()

    for row in unseen("host"):
        if row["kind"] == "host":
            diff.new_hosts.append(row["value"])
        else:
            diff.new_services.append({"url": row["value"], **json.loads(row["data"])})
    diff.new_endpoints = [f"{r['method']} {r['url']}" for r in unseen("endpoint")]
    diff.new_findings = [_finding(r) for r in unseen("finding")]
    if base is None:
        return diff

    last_seen = db.conn.execute(
        "SELECT a.value, s.data AS now, (SELECT p.data FROM asset_seen p JOIN runs r ON r.seq = p.run_seq "
        " WHERE p.asset_id = s.asset_id AND p.run_seq <= ? AND r.status IN (?,?) "
        " ORDER BY p.run_seq DESC LIMIT 1) AS before "
        "FROM asset_seen s JOIN assets a ON a.id = s.asset_id "
        "WHERE s.run_seq = ? AND a.kind = 'service' ORDER BY a.value", (cutoff, *FINAL, seq))
    for row in last_seen:
        if row["before"] is None:
            continue
        old, new = json.loads(row["before"]), json.loads(row["now"])
        changes = {k: [old.get(k), new.get(k)] for k in WATCHED if old.get(k) != new.get(k)}
        if changes:
            diff.changed_services.append({"url": row["value"], "changes": changes})

    # Absence only means something when the stage finished in full.
    if db.stage_complete(seq, "probe"):
        current = db.assets(seq, "service")
        diff.gone_services = [u for u in db.assets(cutoff, "service") if u not in current]
    complete = {stage for stage in ("passive", "check") if db.stage_complete(seq, stage)}
    if complete:
        current_ids = {f["id"] for f in db.findings(seq)}
        diff.resolved_findings = [
            {k: f[k] for k in ("template_id", "matcher", "location", "severity")}
            for f in db.findings(cutoff) if f["id"] not in current_ids and f["status"] != "dismissed"
            and ("passive" if f["template_id"].startswith(BUILT_IN) else "check") in complete]
    return diff


def _finding(row: sqlite3.Row) -> dict[str, Any]:
    return {"template_id": row["template_id"], "matcher": row["matcher"], "location": row["location"],
            "severity": row["severity"], "name": json.loads(row["data"]).get("name", "")}
