"""SQLite state: runs, resumable tasks, assets, endpoints, findings, notifications."""
from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 1
# Runs whose results were finalised. Only these count as "already seen" when diffing.
FINAL = ("completed", "partial")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    program TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running','interrupted','completed','partial','abandoned')),
    started_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS runs_program ON runs(program, seq);
CREATE TABLE IF NOT EXISTS tasks (
    run_seq INTEGER NOT NULL REFERENCES runs(seq) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    key TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','done','failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    PRIMARY KEY (run_seq, stage, key)
);
CREATE TABLE IF NOT EXISTS stages (
    run_seq INTEGER NOT NULL REFERENCES runs(seq) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    PRIMARY KEY (run_seq, stage)
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('host','service')),
    value TEXT NOT NULL,
    UNIQUE (program, kind, value)
);
CREATE TABLE IF NOT EXISTS asset_seen (
    run_seq INTEGER NOT NULL REFERENCES runs(seq) ON DELETE CASCADE,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    data TEXT NOT NULL,
    PRIMARY KEY (asset_id, run_seq)
);
CREATE INDEX IF NOT EXISTS asset_seen_run ON asset_seen(run_seq);
CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    UNIQUE (program, method, url)
);
CREATE TABLE IF NOT EXISTS endpoint_seen (
    run_seq INTEGER NOT NULL REFERENCES runs(seq) ON DELETE CASCADE,
    endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    PRIMARY KEY (endpoint_id, run_seq)
);
CREATE INDEX IF NOT EXISTS endpoint_seen_run ON endpoint_seen(run_seq);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    template_id TEXT NOT NULL,
    matcher TEXT NOT NULL,
    location TEXT NOT NULL,
    UNIQUE (program, template_id, matcher, location)
);
CREATE TABLE IF NOT EXISTS finding_seen (
    run_seq INTEGER NOT NULL REFERENCES runs(seq) ON DELETE CASCADE,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    severity TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (finding_id, run_seq)
);
CREATE INDEX IF NOT EXISTS finding_seen_run ON finding_seen(run_seq);
CREATE TABLE IF NOT EXISTS notifications (
    run_seq INTEGER PRIMARY KEY REFERENCES runs(seq) ON DELETE CASCADE,
    program TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent')),
    attempts INTEGER NOT NULL DEFAULT 0
);
"""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Database:
    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), timeout=30, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA synchronous = NORMAL")
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, SCHEMA_VERSION):
            raise RuntimeError(f"database schema {version} is not supported by this version")
        self.conn.executescript(_SCHEMA)
        self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Database":
        self.conn.execute("BEGIN IMMEDIATE")
        return self

    def __exit__(self, exc_type: object, *_: object) -> None:
        self.conn.execute("ROLLBACK" if exc_type else "COMMIT")

    # --- runs ---------------------------------------------------------------
    def create_run(self, program: str, scope_hash: str) -> sqlite3.Row:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run_id = f"{stamp}-{secrets.token_hex(2)}"
        self.conn.execute(
            "INSERT INTO runs (id, program, scope_hash, status, started_at) VALUES (?,?,?,'running',?)",
            (run_id, program, scope_hash, now()),
        )
        return self.get_run(program, run_id)

    def get_run(self, program: str, run_id: str) -> sqlite3.Row:
        row = self.conn.execute("SELECT * FROM runs WHERE program=? AND id=?", (program, run_id)).fetchone()
        if row is None:
            raise LookupError(f"no run {run_id} for {program}")
        return row

    def runs(self, program: str) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM runs WHERE program=? ORDER BY seq DESC", (program,)).fetchall()

    def latest_final(self, program: str, before: int | None = None) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM runs WHERE program=? AND status IN (?,?) AND seq < ? ORDER BY seq DESC LIMIT 1",
            (program, *FINAL, before if before is not None else 1 << 62),
        ).fetchone()

    def set_status(self, seq: int, status: str) -> None:
        finished = now() if status in FINAL + ("abandoned",) else None
        self.conn.execute("UPDATE runs SET status=?, finished_at=? WHERE seq=?", (status, finished, seq))

    def resumable(self, program: str, scope_hash: str, max_age_hours: int) -> sqlite3.Row | None:
        """Newest unfinished run with the same scope. Call only while holding the program lock."""
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=max_age_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self.conn.execute(
            "SELECT * FROM runs WHERE program=? AND scope_hash=? AND status IN ('running','interrupted') "
            "AND started_at >= ? ORDER BY seq DESC LIMIT 1", (program, scope_hash, cutoff),
        ).fetchone()

    def abandon_unfinished(self, program: str, keep: int | None = None) -> None:
        self.conn.execute(
            "UPDATE runs SET status='abandoned', finished_at=? "
            "WHERE program=? AND status IN ('running','interrupted') AND seq IS NOT ?", (now(), program, keep),
        )

    # --- tasks --------------------------------------------------------------
    def stage_planned(self, seq: int, stage: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM stages WHERE run_seq=? AND stage=?", (seq, stage)).fetchone() is not None

    def plan_stage(self, seq: int, stage: str, tasks: dict[str, Any]) -> None:
        """Record a stage's work list once, so a resumed run continues the same list."""
        with self:
            self.conn.execute("INSERT INTO stages (run_seq, stage) VALUES (?,?)", (seq, stage))
            self.conn.executemany(
                "INSERT INTO tasks (run_seq, stage, key, payload) VALUES (?,?,?,?)",
                [(seq, stage, key, json.dumps(payload)) for key, payload in tasks.items()],
            )

    def open_tasks(self, seq: int, stage: str) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM tasks WHERE run_seq=? AND stage=? AND status != 'done' ORDER BY rowid", (seq, stage),
        ).fetchall()

    def finish_task(self, seq: int, stage: str, key: str, error: str | None = None) -> None:
        self.conn.execute(
            "UPDATE tasks SET status=?, error=?, attempts=attempts+1 WHERE run_seq=? AND stage=? AND key=?",
            ("failed" if error else "done", error, seq, stage, key),
        )

    def task_summary(self, seq: int) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT stage, SUM(status='done') AS done, SUM(status='failed') AS failed, "
            "SUM(status='pending') AS pending, MAX(error) AS error FROM tasks WHERE run_seq=? "
            "GROUP BY stage ORDER BY MIN(rowid)", (seq,),
        ).fetchall()

    def stage_complete(self, seq: int, stage: str) -> bool:
        """True when the stage ran and every one of its tasks succeeded."""
        return self.stage_planned(seq, stage) and not self.open_tasks(seq, stage)

    # --- observations -------------------------------------------------------
    def see_asset(self, seq: int, program: str, kind: str, value: str, data: dict[str, Any],
                  overwrite: bool = True) -> None:
        conflict = "DO UPDATE SET data=excluded.data" if overwrite else "DO NOTHING"
        self.conn.execute(
            "INSERT INTO assets (program, kind, value) VALUES (?,?,?) ON CONFLICT DO NOTHING", (program, kind, value))
        self.conn.execute(
            "INSERT INTO asset_seen (run_seq, asset_id, data) "
            "SELECT ?, id, ? FROM assets WHERE program=? AND kind=? AND value=? "
            f"ON CONFLICT {conflict}",
            (seq, json.dumps(data, sort_keys=True), program, kind, value),
        )

    def see_endpoint(self, seq: int, program: str, method: str, url: str, source: str) -> None:
        self.conn.execute(
            "INSERT INTO endpoints (program, method, url) VALUES (?,?,?) ON CONFLICT DO NOTHING", (program, method, url))
        self.conn.execute(
            "INSERT INTO endpoint_seen (run_seq, endpoint_id, source) "
            "SELECT ?, id, ? FROM endpoints WHERE program=? AND method=? AND url=? ON CONFLICT DO NOTHING",
            (seq, source, program, method, url),
        )

    def see_finding(self, seq: int, program: str, template_id: str, matcher: str, location: str,
                    severity: str, data: dict[str, Any]) -> None:
        identity = (program, template_id, matcher, location)
        self.conn.execute(
            "INSERT INTO findings (program, template_id, matcher, location) VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
            identity)
        self.conn.execute(
            "INSERT INTO finding_seen (run_seq, finding_id, severity, data) SELECT ?, id, ?, ? FROM findings "
            "WHERE program=? AND template_id=? AND matcher=? AND location=? "
            "ON CONFLICT DO UPDATE SET severity=excluded.severity, data=excluded.data",
            (seq, severity, json.dumps(data, sort_keys=True), *identity),
        )

    def assets(self, seq: int, kind: str) -> dict[str, dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT a.value, s.data FROM asset_seen s JOIN assets a ON a.id=s.asset_id "
            "WHERE s.run_seq=? AND a.kind=? ORDER BY a.value", (seq, kind))
        return {r["value"]: json.loads(r["data"]) for r in rows}

    def known_hosts(self, program: str) -> list[str]:
        rows = self.conn.execute("SELECT value FROM assets WHERE program=? AND kind='host' ORDER BY value", (program,))
        return [r["value"] for r in rows]

    def endpoints(self, seq: int) -> Iterator[sqlite3.Row]:
        return self.conn.execute(
            "SELECT e.method, e.url, s.source FROM endpoint_seen s JOIN endpoints e ON e.id=s.endpoint_id "
            "WHERE s.run_seq=? ORDER BY e.url, e.method", (seq,))

    def findings(self, seq: int) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT f.id, f.template_id, f.matcher, f.location, s.severity, s.data "
            "FROM finding_seen s JOIN findings f ON f.id=s.finding_id WHERE s.run_seq=? "
            "ORDER BY CASE s.severity WHEN 'medium' THEN 0 WHEN 'low' THEN 1 ELSE 2 END, f.template_id, f.location",
            (seq,))
        return [{**dict(r), "data": json.loads(r["data"])} for r in rows]

    # --- notifications ------------------------------------------------------
    def queue_notification(self, seq: int, program: str, message: str) -> None:
        self.conn.execute(
            "INSERT INTO notifications (run_seq, program, message) VALUES (?,?,?) ON CONFLICT DO NOTHING",
            (seq, program, message))

    def pending_notifications(self, program: str) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM notifications WHERE program=? AND status='pending' ORDER BY run_seq", (program,)).fetchall()

    def notification_result(self, seq: int, sent: bool) -> None:
        self.conn.execute(
            "UPDATE notifications SET status=?, attempts=attempts+1 WHERE run_seq=?",
            ("sent" if sent else "pending", seq))
