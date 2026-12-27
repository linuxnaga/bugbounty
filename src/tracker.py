"""Submitted reports: status, payouts and response times. Everything is entered by hand."""
from __future__ import annotations

import re
import sqlite3
from datetime import date
from decimal import Decimal, InvalidOperation
from statistics import median
from typing import Any

from .db import SUBMISSION_STATUSES, Database
from .redactor import Redactor

OPEN = ("submitted", "needs info", "triaged")
_FIELDS = ("finding_id", "title", "reference", "status", "submitted_on", "responded_on", "closed_on", "payout_cents",
           "currency", "note")


def _day(values: dict[str, Any], key: str) -> str | None:
    value = values.get(key)
    if not value:
        return None
    try:
        return date.fromisoformat(value).isoformat()
    except (TypeError, ValueError):
        raise ValueError(f"{key.replace('_', ' ')} must be a date such as 2026-01-31") from None


def _cents(value: Any) -> int:
    text = str(value or "0").strip()
    try:
        cents = Decimal(text) * 100
    except InvalidOperation:
        raise ValueError(f"the payout must be a number, not {text!r}") from None
    if not cents.is_finite() or cents != cents.to_integral_value() or not 0 <= cents <= 10**11:
        raise ValueError("the payout must be a positive amount with at most two decimals")
    return int(cents)


def save(db: Database, redactor: Redactor, program: str, values: dict[str, Any], submission_id: int | None = None) -> int:
    before = get(db, program, submission_id) if submission_id is not None else None
    title = redactor.text(" ".join(str(values.get("title") or "").split()))[:300]
    status = values.get("status") or "submitted"
    submitted, responded, closed = (_day(values, k) for k in ("submitted_on", "responded_on", "closed_on"))
    if not title:
        raise ValueError("give the report a title")
    if status not in SUBMISSION_STATUSES:
        raise ValueError(f"status must be one of {', '.join(SUBMISSION_STATUSES)}")
    today = date.today().isoformat()
    submitted = submitted or today
    # Changing the status today normally means that the platform answered today. A report that
    # is entered later keeps empty dates, so that it cannot distort the response times.
    if before and before["status"] != status:
        if status != "submitted":
            responded = responded or max(today, submitted)
        if status not in OPEN:
            closed = closed or max(today, submitted)
    if any(day and day < submitted for day in (responded, closed)):
        raise ValueError("a response or closing date cannot be before the submission date")
    currency = str(values.get("currency") or "USD").upper()
    if not re.fullmatch(r"[A-Z]{3,5}", currency):
        raise ValueError("the currency must be a code such as USD")
    finding_id = values.get("finding_id")
    if finding_id is not None and (not isinstance(finding_id, int) or db.finding_program(finding_id) != program):
        raise ValueError("no such finding in this program")
    row = (finding_id, title, str(values.get("reference") or "").strip()[:500], status, submitted, responded, closed,
           _cents(values.get("payout")), currency, redactor.text(str(values.get("note") or ""))[:5000])
    with db:
        if before:
            db.conn.execute(f"UPDATE submissions SET {', '.join(f'{f}=?' for f in _FIELDS)} WHERE id=?", (*row, submission_id))
        else:
            submission_id = db.conn.execute(
                f"INSERT INTO submissions (program, {', '.join(_FIELDS)}) VALUES (?{',?' * len(_FIELDS)})", (program, *row)).lastrowid
            if finding_id is not None:
                db.review(finding_id, status="reported")
    return submission_id or 0


def get(db: Database, program: str, submission_id: int) -> sqlite3.Row:
    row = db.conn.execute("SELECT * FROM submissions WHERE id=? AND program=?", (submission_id, program)).fetchone()
    if row is None:
        raise LookupError("no such submission")
    return row


def delete(db: Database, program: str, submission_id: int) -> None:
    get(db, program, submission_id)
    db.conn.execute("DELETE FROM submissions WHERE id=?", (submission_id,))


def listing(db: Database, program: str) -> list[dict[str, Any]]:
    rows = db.conn.execute("SELECT * FROM submissions WHERE program=? ORDER BY submitted_on DESC, id DESC", (program,))
    return [{**{k: r[k] for k in r.keys() if k != "payout_cents"}, "payout": f"{Decimal(r['payout_cents']) / 100:.2f}"}
            for r in rows]


def summary(db: Database, program: str) -> dict[str, Any]:
    rows = db.conn.execute("SELECT * FROM submissions WHERE program=?", (program,)).fetchall()

    def days(field: str) -> float | None:
        gaps = [(date.fromisoformat(r[field]) - date.fromisoformat(r["submitted_on"])).days for r in rows if r[field]]
        return median(gaps) if gaps else None

    paid: dict[str, int] = {}
    for r in rows:
        if r["payout_cents"]:
            paid[r["currency"]] = paid.get(r["currency"], 0) + r["payout_cents"]
    return {"program": program, "total": len(rows), "open": sum(r["status"] in OPEN for r in rows),
            "resolved": sum(r["status"] == "resolved" for r in rows),
            "paid": {c: f"{Decimal(v) / 100:.2f}" for c, v in sorted(paid.items())},
            "response_days": days("responded_on"), "closing_days": days("closed_on")}


def programs(db: Database) -> list[str]:
    return [r["program"] for r in db.conn.execute("SELECT DISTINCT program FROM submissions ORDER BY program")]
