"""Local web dashboard: a small JSON API plus static files, standard library only.

It binds to 127.0.0.1 and needs an access key. Because any website can send requests to
localhost, it also checks the Host header (DNS rebinding) and, for changes, the Origin
header and a custom header (cross-site requests). Runs are started through the same CLI
command a person would use, so every scope and safety rule applies unchanged.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import zipfile
from contextlib import closing
from dataclasses import dataclass, field
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from . import cvss, schedule, scope_import, tracker
from . import diff as diffing
from .config import PLATFORMS, ConfigError, check_name, load_env_file, load_program, load_settings, raw_program
from .db import Database, now
from .pipeline import running_pid
from .redactor import Redactor
from .reporter import Reporter, shot_names
from .scope import ScopeError

log = logging.getLogger("bountyflow")
WEB = Path(__file__).resolve().parent / "web"
DEFAULTS = Path(__file__).resolve().parent / "defaults"
STATIC = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}
MAX_BODY = 256 * 1024
MAX_IMAGE = 10 * 1024 * 1024
MAX_IMAGES = 20
# Recognised by content, never by the name or type the browser sends. SVG is not accepted because it can hold scripts.
IMAGES = {"png": (b"\x89PNG\r\n\x1a\n", "image/png"), "jpg": (b"\xff\xd8\xff", "image/jpeg"), "gif": (b"GIF8", "image/gif")}
PAGE = 200
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class Download:
    """A response that is not JSON."""
    body: bytes
    kind: str
    headers: dict[str, str] = field(default_factory=dict)


class Dashboard:
    """Everything the API can do, independent of HTTP."""

    def __init__(self, home: Path) -> None:
        self.home = home.resolve()
        self._children: dict[str, subprocess.Popen[bytes]] = {}
        self._stopping: set[str] = set()
        self._lock = threading.Lock()

    # --- helpers ------------------------------------------------------------
    def _db(self) -> "closing[Database]":
        return closing(Database(self.home / "data" / "bountyflow.db"))

    def _path(self, name: str) -> Path:
        try:
            check_name(name)
        except ConfigError as exc:
            raise ApiError(404, str(exc)) from exc
        path = self.home / "config" / "programs" / f"{name}.yaml"
        if not path.is_file():
            raise ApiError(404, f"no program named {name}")
        return path

    def _run(self, db: Database, name: str, run_id: str) -> sqlite3.Row:
        try:
            return db.get_run(name, run_id)
        except LookupError as exc:
            raise ApiError(404, str(exc)) from exc

    # --- reads --------------------------------------------------------------
    def programs(self) -> list[dict[str, Any]]:
        out = []
        with self._db() as db:
            for path in sorted((self.home / "config" / "programs").glob("*.yaml")):
                try:
                    check_name(path.stem)
                except ConfigError:
                    continue
                out.append(self._program(db, path.stem))
        return out

    def _program(self, db: Database, name: str) -> dict[str, Any]:
        info: dict[str, Any] = {"name": name, "error": None, "authorized": False, "policy_url": "", "rps": None}
        try:
            program = load_program(self.home, name)
            info.update(authorized=program.authorized, policy_url=program.policy_url,
                        rps=program.rps(load_settings(self.home)))
        except ConfigError as exc:
            info["error"] = str(exc)
        latest = db.latest_final(name)
        info["findings"] = {}
        if latest:
            info["findings"] = {r["severity"]: r["n"] for r in db.conn.execute(
                "SELECT severity, COUNT(*) AS n FROM finding_seen s LEFT JOIN reviews r ON r.finding_id=s.finding_id "
                "WHERE run_seq=? AND COALESCE(r.status,'new') IN ('new','confirmed') GROUP BY severity", (latest["seq"],))}
        info["state"] = self._state(name)
        return info

    def program(self, name: str) -> dict[str, Any]:
        path = self._path(name)
        with self._db() as db:
            info = self._program(db, name)
            info["runs"] = [self._run_info(db, r) for r in db.runs(name)[:100]]
            info["schedule"] = schedule.describe(db.schedule(name))
            info["submissions"] = tracker.listing(db, name)
            info["tracker"] = tracker.summary(db, name)
        info["background"] = self._background()
        text = path.read_text(encoding="utf-8")
        return info | {"config": text, "config_hash": _hash(text), "activity": self.activity(name)}

    @staticmethod
    def _run_info(db: Database, row: sqlite3.Row) -> dict[str, Any]:
        return {**{k: row[k] for k in ("id", "seq", "status", "started_at", "finished_at")},
                "stages": [dict(t) for t in db.task_summary(row["seq"])]}

    def run_detail(self, name: str, run_id: str, base_id: str | None) -> dict[str, Any]:
        self._path(name)
        with self._db() as db:
            row = self._run(db, name, run_id)
            try:
                diff = diffing.compute(db, row, self._run(db, name, base_id) if base_id else None).to_dict()
            except ValueError as exc:
                raise ApiError(400, str(exc)) from exc
            seq = row["seq"]
            services = [{"url": u, **d} for u, d in db.assets(seq, "service").items()]
            findings = [{**{k: f[k] for k in ("id", "template_id", "matcher", "location", "severity", "status")},
                         "name": f["data"].get("name", "")} for f in db.findings(seq)]
            count = lambda sql: db.conn.execute(sql, (seq,)).fetchone()[0]  # noqa: E731
            totals = {
                "hosts": count("SELECT COUNT(*) FROM asset_seen s JOIN assets a ON a.id=s.asset_id "
                               "WHERE s.run_seq=? AND a.kind='host'"),
                "endpoints": count("SELECT COUNT(*) FROM endpoint_seen WHERE run_seq=?"),
                "new_endpoints": len(diff["new_endpoints"]), "new_hosts": len(diff["new_hosts"]),
            }
            for key in ("new_endpoints", "new_hosts"):
                diff[key] = diff[key][:PAGE]
            return {"run": self._run_info(db, row), "diff": diff, "services": services, "findings": findings, "totals": totals}

    def endpoints(self, name: str, run_id: str, query: str, offset: int) -> dict[str, Any]:
        self._path(name)
        like = "%" + re.sub(r"([\\%_])", r"\\\1", query) + "%"
        with self._db() as db:
            seq = self._run(db, name, run_id)["seq"]
            tail = ("FROM endpoint_seen s JOIN endpoints e ON e.id=s.endpoint_id "
                    "WHERE s.run_seq=? AND e.url LIKE ? ESCAPE '\\'")
            total = db.conn.execute(f"SELECT COUNT(*) {tail}", (seq, like)).fetchone()[0]
            rows = db.conn.execute(
                f"SELECT e.method, e.url, s.source {tail} ORDER BY e.url, e.method LIMIT ? OFFSET ?",
                (seq, like, PAGE, max(0, offset))).fetchall()
        return {"total": total, "offset": offset, "items": [dict(r) for r in rows]}

    def _open_finding(self, db: Database, name: str, run_id: str, finding_id: int) -> tuple[sqlite3.Row, dict[str, Any], Reporter]:
        row = self._run(db, name, run_id)
        finding = next((f for f in db.findings(row["seq"]) if f["id"] == finding_id), None)
        if finding is None:
            raise ApiError(404, "no such finding in this run")
        return row, finding, Reporter(db, load_program(self.home, name), load_settings(self.home), self.home)

    @staticmethod
    def _platform(wanted: str | None, reporter: Reporter) -> str:
        platform = wanted or reporter.program.platform
        if platform not in PLATFORMS:
            raise ApiError(400, "unknown platform")
        return platform

    def finding(self, name: str, run_id: str, finding_id: int, platform: str | None = None) -> dict[str, Any]:
        self._path(name)
        with self._db() as db:
            _, finding, reporter = self._open_finding(db, name, run_id, finding_id)
            platform = self._platform(platform, reporter)
            text = reporter.redactor.text
            clean = reporter.redactor.data(finding)
            return {**clean, "platform": platform, "score": cvss.score(finding["cvss"]) if finding["cvss"] else None,
                    "fields": [[k, text(v)] for k, v in reporter.fields(finding, platform)],
                    "draft": text(reporter.body(finding, platform)), "missing": reporter.missing(finding),
                    "attachments": [{"id": a["id"], "name": label} for label, a in shot_names(db.attachments(finding_id))]}

    def bundle(self, name: str, run_id: str, finding_id: int, platform: str | None) -> Download:
        """The report and its screenshots in one zip file."""
        self._path(name)
        out = io.BytesIO()
        with self._db() as db, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            row, finding, reporter = self._open_finding(db, name, run_id, finding_id)
            archive.writestr("report.md", reporter.redactor.text(reporter.draft(row, finding, self._platform(platform, reporter))))
            for label, shot in shot_names(db.attachments(finding_id)):
                archive.writestr(label, self._shot_path(shot).read_bytes())
        return Download(out.getvalue(), "application/zip",
                        {"Content-Disposition": f'attachment; filename="{name}-finding-{finding_id}.zip"'})

    # --- reviews ------------------------------------------------------------
    def _redactor(self, name: str) -> Redactor:
        return Redactor(load_program(self.home, name).secret_literals, load_settings(self.home).report.extra_redact_patterns)

    def _own_finding(self, db: Database, name: str, finding_id: int) -> None:
        if db.finding_program(finding_id) != name:
            raise ApiError(404, "no such finding")

    def review(self, name: str, finding_id: int, body: dict[str, Any]) -> dict[str, Any]:
        self._path(name)
        if not all(isinstance(v, str) and len(v) <= 50000 for v in body.values()):
            raise ApiError(400, "expected text")
        if body.get("cvss"):
            cvss.score(body["cvss"])
        redact = self._redactor(name).text
        changes = {k: redact(v) if k in ("note", "steps", "impact") else v for k, v in body.items()}
        with self._db() as db:
            self._own_finding(db, name, finding_id)
            db.review(finding_id, **changes)
        return changes

    def _shot_path(self, row: sqlite3.Row) -> Path:
        return self.home / "data" / "attachments" / str(row["finding_id"]) / row["file"]

    def attach(self, name: str, finding_id: int, label: str, content: bytes) -> dict[str, Any]:
        self._path(name)
        extension = next((e for e, (magic, _) in IMAGES.items() if content.startswith(magic)), None)
        if extension is None:
            raise ApiError(400, "only PNG, JPEG and GIF images can be attached")
        stem = re.sub(r"[^A-Za-z0-9_-]+", "-", Path(label).stem).strip("-")[:60] or "screenshot"
        file = f"{hashlib.sha256(content).hexdigest()[:24]}.{extension}"
        with self._db() as db:
            self._own_finding(db, name, finding_id)
            if len(db.attachments(finding_id)) >= MAX_IMAGES:
                raise ApiError(409, f"a finding can hold {MAX_IMAGES} images")
            path = self.home / "data" / "attachments" / str(finding_id) / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            db.conn.execute("INSERT INTO attachments (finding_id, name, file, created_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
                            (finding_id, f"{stem}.{extension}", file, now()))
        return {"ok": True}

    def _attachment(self, db: Database, name: str, attachment_id: int) -> sqlite3.Row:
        row = db.attachment(name, attachment_id)
        if row is None:
            raise ApiError(404, "no such image")
        return row

    def attachment(self, name: str, attachment_id: int) -> Download:
        self._path(name)
        with self._db() as db:
            path = self._shot_path(self._attachment(db, name, attachment_id))
        if not path.is_file():
            raise ApiError(404, "the image file is gone")
        return Download(path.read_bytes(), IMAGES[path.suffix[1:]][1])

    def detach(self, name: str, attachment_id: int) -> dict[str, Any]:
        self._path(name)
        with self._db() as db:
            row = self._attachment(db, name, attachment_id)
            db.conn.execute("DELETE FROM attachments WHERE id=?", (attachment_id,))
        self._shot_path(row).unlink(missing_ok=True)
        return {"ok": True}

    # --- submissions and schedule -------------------------------------------
    def overview(self) -> list[dict[str, Any]]:
        with self._db() as db:
            return [tracker.summary(db, name) for name in tracker.programs(db)]

    def save_submission(self, name: str, body: dict[str, Any], submission_id: int | None = None) -> dict[str, Any]:
        self._path(name)
        with self._db() as db:
            try:
                return {"id": tracker.save(db, self._redactor(name), name, body, submission_id)}
            except LookupError as exc:
                raise ApiError(404, str(exc)) from exc

    def delete_submission(self, name: str, submission_id: int) -> dict[str, Any]:
        self._path(name)
        with self._db() as db:
            try:
                tracker.delete(db, name, submission_id)
            except LookupError as exc:
                raise ApiError(404, str(exc)) from exc
        return {"ok": True}

    def _background(self) -> dict[str, Any]:
        try:
            return schedule.Background(self.home).status()
        except (schedule.ScheduleError, OSError, subprocess.SubprocessError) as exc:
            return {"supported": False, "installed": False, "warning": str(exc)}

    def save_schedule(self, name: str, body: dict[str, Any]) -> dict[str, Any]:
        self._path(name)
        with self._db() as db:
            schedule.save(db, name, body.get("enabled"), body.get("weekday"), body.get("at"))
            return schedule.describe(db.schedule(name)) or {}

    def set_background(self, enabled: Any) -> dict[str, Any]:
        job = schedule.Background(self.home)
        try:
            job.install() if enabled is True else job.remove()
        except (schedule.ScheduleError, OSError, subprocess.SubprocessError) as exc:
            raise ApiError(409, str(exc)) from exc
        return job.status()

    # --- scope import -------------------------------------------------------
    def read_scope(self, name: str, text: Any) -> dict[str, Any]:
        self._path(name)
        if not isinstance(text, str):
            raise ApiError(400, "paste the table as text")
        return {"entries": scope_import.to_dicts(scope_import.parse(text)),
                "platform": "hackerone" if scope_import.looks_like_hackerone(text) else None}

    def build_scope(self, name: str, body: dict[str, Any]) -> dict[str, Any]:
        """Return a proposed scope file. Saving it is a separate step that the person takes."""
        self._path(name)
        choices = body.get("choices")
        if not isinstance(choices, list) or not all(
                isinstance(c, list) and len(c) == 2 and all(isinstance(x, str) for x in c) for c in choices):
            raise ApiError(400, "expected a list of targets")
        platform = body.get("platform") if body.get("platform") in PLATFORMS else None
        return {"text": scope_import.build(name, raw_program(self.home, name), [(a, b) for a, b in choices], platform)}

    def scope_check(self, name: str, targets: Any) -> list[dict[str, Any]]:
        self._path(name)
        if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets) or len(targets) > 500:
            raise ApiError(400, "send up to 500 targets")
        scope = load_program(self.home, name).scope
        return [{"target": t, "allowed": bool(d), "reason": d.reason} for t in targets for d in [scope.check(t)]]

    # --- config -------------------------------------------------------------
    def create_program(self, name: Any) -> dict[str, Any]:
        check_name(str(name))
        path = self.home / "config" / "programs" / f"{name}.yaml"
        text = (DEFAULTS / "example_prog.yaml").read_text(encoding="utf-8")
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(path, "x", encoding="utf-8") as handle:
                handle.write(text.replace("name: example_prog", f"name: {name}"))
        except FileExistsError as exc:
            raise ApiError(409, f"{name} already exists") from exc
        return {"name": name}

    def save_config(self, name: str, text: Any, expected: Any) -> dict[str, Any]:
        """Validate with the normal loader, then replace the file in one step."""
        path = self._path(name)
        if not isinstance(text, str):
            raise ApiError(400, "config must be text")
        with self._lock:
            if _hash(path.read_text(encoding="utf-8")) != expected:
                raise ApiError(409, "the file changed on disk since you opened it; reload before saving")
            with tempfile.TemporaryDirectory() as tmp:
                trial = Path(tmp) / "config" / "programs" / path.name
                trial.parent.mkdir(parents=True)
                trial.write_text(text, encoding="utf-8")
                load_env_file(self.home)
                load_program(Path(tmp), name)
            staged = path.with_name(f".{path.name}.tmp")
            staged.write_text(text, encoding="utf-8")
            os.replace(staged, path)
        return {"config_hash": _hash(text), "running": self._state(name) != "idle"}

    # --- runs ---------------------------------------------------------------
    def _state(self, name: str) -> str:
        child = self._children.get(name)
        alive = child is not None and child.poll() is None
        if running_pid(self.home, name) is not None:
            return "stopping" if name in self._stopping else "running"
        if alive:
            return "stopping" if name in self._stopping else "starting"
        self._stopping.discard(name)
        return "idle"

    def activity(self, name: str) -> dict[str, Any]:
        self._path(name)
        child = self._children.get(name)
        lines: list[str] = []
        if child is not None:
            with open(self._log_path(name), "rb") as handle:
                handle.seek(max(0, os.fstat(handle.fileno()).st_size - 16384))
                lines = handle.read().decode("utf-8", "replace").splitlines()[-60:]
        with self._db() as db:
            rows = db.runs(name)[:1]
            run = self._run_info(db, rows[0]) if rows else None
        return {"state": self._state(name), "exit_code": child.poll() if child else None, "log": lines, "run": run}

    def _log_path(self, name: str) -> Path:
        return self.home / "data" / f"{name}.dashboard.log"

    def start(self, name: str, fresh: bool) -> dict[str, Any]:
        self._path(name)
        program = load_program(self.home, name)
        load_settings(self.home)
        if not program.authorized:
            raise ApiError(409, "Set authorization.confirmed to true in the scope file first, once you have read the policy.")
        with self._lock:
            if self._state(name) != "idle":
                raise ApiError(409, f"a run of {name} is already active")
            self._log_path(name).parent.mkdir(parents=True, exist_ok=True)
            with open(self._log_path(name), "wb") as output:
                self._children[name] = subprocess.Popen(
                    [sys.executable, "-m", "bountyflow.cli", "run", name, "--home", str(self.home),
                     *(["--fresh"] if fresh else [])],
                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        return self.activity(name)

    def stop(self, name: str) -> dict[str, Any]:
        self._path(name)
        child = self._children.get(name)
        if child is not None and child.poll() is None:
            pid = child.pid
        else:
            pid = running_pid(self.home, name) or 0
            if not pid or not _is_our_run(pid, name):
                raise ApiError(409, "no run that the dashboard can stop; a leftover tool may still be finishing")
        self._stopping.add(name)
        os.kill(pid, signal.SIGTERM)
        return self.activity(name)


def _is_our_run(pid: int, name: str) -> bool:
    """Guard against a recycled process id before sending a signal."""
    out = subprocess.run(["ps", "-ww", "-p", str(pid), "-o", "command="], capture_output=True, text=True)
    words = out.stdout.split()
    return "run" in words and name in words and "bountyflow" in out.stdout


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _int(value: str) -> int:
    try:
        return int(value)
    except ValueError as exc:
        raise ApiError(400, "expected a number") from exc


class Handler(BaseHTTPRequestHandler):
    server: "Server"
    server_version = "bountyflow"
    sys_version = ""
    timeout = 30

    def log_message(self, *_: Any) -> None:
        pass  # request lines can contain the access key

    # --- guards -------------------------------------------------------------
    def _refusal(self) -> str | None:
        if self.headers.get("Host", "") not in self.server.hosts:
            return "unexpected Host header"
        if self.command != "GET":
            if self.headers.get("Origin") not in {f"http://{h}" for h in self.server.hosts}:
                return "unexpected Origin header"
            if self.headers.get("X-BountyFlow") != "1":
                return "missing request header"
        return None

    def _signed_in(self) -> bool:
        try:
            morsel = SimpleCookie(self.headers.get("Cookie", "")).get(self.server.cookie)
        except CookieError:
            return False
        return morsel is not None and hmac.compare_digest(morsel.value.encode(), self.server.key.encode())

    # --- responses ----------------------------------------------------------
    def _send(self, status: int, body: bytes, kind: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        headers = {
            "Content-Type": f"{kind}; charset=utf-8" if kind.startswith(("text/", "application/json")) else kind, "Content-Length": str(len(body)), "Cache-Control": "no-store",
            "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
            "Cross-Origin-Resource-Policy": "same-origin", **(extra or {}),
        }
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _download(self, item: Download) -> None:
        self._send(200, item.body, item.kind, item.headers)

    def _json(self, status: int, value: Any) -> None:
        self._send(status, json.dumps(value).encode(), "application/json")

    def do_GET(self) -> None:
        self._handle()

    do_POST = do_PUT = do_DELETE = do_GET

    def _handle(self) -> None:
        try:
            refusal = self._refusal()
            if refusal:
                return self._json(403, {"error": refusal})
            url = urlsplit(self.path)
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            if self.command == "GET" and url.path == "/" and "key" in query:
                if hmac.compare_digest(query["key"].encode(), self.server.key.encode()):
                    cookie = f"{self.server.cookie}={self.server.key}; HttpOnly; SameSite=Strict; Path=/"
                    return self._send(303, b"", "text/plain", {"Location": "/", "Set-Cookie": cookie})
            if not self._signed_in():
                text = "Open the dashboard with the link that 'bountyflow serve' printed in your terminal."
                return self._send(401, text.encode(), "text/plain")
            if self.command == "GET" and url.path in STATIC:
                name, kind = STATIC[url.path]
                return self._send(200, (WEB / name).read_bytes(), kind)
            result = self._route(url.path, query)
            self._download(result) if isinstance(result, Download) else self._json(200, result)
        except ApiError as exc:
            self._json(exc.status, {"error": str(exc)})
        except (ConfigError, ScopeError) as exc:
            self._json(422, {"error": str(exc)})
        except ValueError as exc:
            log.debug("refused input", exc_info=True)
            self._json(400, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except Exception:
            log.exception("dashboard request failed")
            self._json(500, {"error": "Something went wrong. Details are in the terminal running the dashboard."})

    def _read(self, limit: int) -> bytes:
        length = _int(self.headers.get("Content-Length") or "0")
        if not 0 <= length <= limit:
            raise ApiError(413, f"too large; the limit is {limit // 1024} KB")
        return self.rfile.read(length)

    def _body(self) -> dict[str, Any]:
        try:
            value = json.loads(self._read(MAX_BODY) or b"{}")
        except ValueError as exc:
            raise ApiError(400, "invalid JSON") from exc
        if not isinstance(value, dict):
            raise ApiError(400, "expected a JSON object")
        return value

    def _route(self, path: str, query: dict[str, str]) -> Any:
        app = self.server.dashboard
        parts = [unquote(p) for p in path.strip("/").split("/")]
        name = parts[2] if len(parts) > 2 else ""
        # Images arrive as they are; everything else is JSON.
        if self.command == "POST" and len(parts) == 6 and parts[:2] == ["api", "programs"] \
                and (parts[3], parts[5]) == ("findings", "attachments"):
            return app.attach(name, _int(parts[4]), query.get("name", ""), self._read(MAX_IMAGE))
        body = self._body() if self.command != "GET" else {}
        top: dict[tuple[str, ...], Callable[[], Any]] = {
            ("GET", "overview"): app.overview,
            ("GET", "cvss"): lambda: cvss.score(query.get("vector", "")),
            ("PUT", "background"): lambda: app.set_background(body.get("enabled")),
        }
        if len(parts) == 2 and parts[0] == "api" and (self.command, parts[1]) in top:
            return top[self.command, parts[1]]()
        # (method, number of parts, 4th part, 6th part)
        routes: dict[tuple[str, int, str, str], Callable[[], Any]] = {
            ("GET", 2, "", ""): app.programs,
            ("POST", 2, "", ""): lambda: app.create_program(body.get("name")),
            ("GET", 3, "", ""): lambda: app.program(name),
            ("GET", 4, "activity", ""): lambda: app.activity(name),
            ("POST", 4, "start", ""): lambda: app.start(name, body.get("fresh") is True),
            ("POST", 4, "stop", ""): lambda: app.stop(name),
            ("POST", 4, "scope", ""): lambda: app.scope_check(name, body.get("targets")),
            ("POST", 4, "import", ""): lambda: app.read_scope(name, body.get("text")),
            ("POST", 4, "proposal", ""): lambda: app.build_scope(name, body),
            ("PUT", 4, "config", ""): lambda: app.save_config(name, body.get("text"), body.get("config_hash")),
            ("PUT", 4, "schedule", ""): lambda: app.save_schedule(name, body),
            ("POST", 4, "submissions", ""): lambda: app.save_submission(name, body),
            ("PUT", 5, "submissions", ""): lambda: app.save_submission(name, body, _int(parts[4])),
            ("DELETE", 5, "submissions", ""): lambda: app.delete_submission(name, _int(parts[4])),
            ("PUT", 5, "findings", ""): lambda: app.review(name, _int(parts[4]), body),
            ("GET", 5, "attachments", ""): lambda: app.attachment(name, _int(parts[4])),
            ("DELETE", 5, "attachments", ""): lambda: app.detach(name, _int(parts[4])),
            ("GET", 5, "runs", ""): lambda: app.run_detail(name, parts[4], query.get("base")),
            ("GET", 6, "runs", "endpoints"): lambda: app.endpoints(name, parts[4], query.get("q", ""), _int(query.get("offset", "0"))),
            ("GET", 7, "runs", "findings"): lambda: app.finding(name, parts[4], _int(parts[6]), query.get("platform")),
            ("GET", 8, "runs", "findings"): lambda: app.bundle(name, parts[4], _int(parts[6]), query.get("platform"))
            if parts[7] == "bundle" else None,
        }
        action = routes.get((self.command, len(parts), parts[3] if len(parts) > 3 else "", parts[5] if len(parts) > 5 else ""))
        result = action() if action and parts[:2] == ["api", "programs"] else None
        if result is None:
            raise ApiError(404, "not found")
        return result


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, home: Path, port: int) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self.dashboard = Dashboard(home)
        self.key = secrets.token_urlsafe(32)
        real_port = self.server_address[1]
        # Browsers share cookies between ports, so keep two dashboards apart by name.
        self.cookie = f"bountyflow_{real_port}"
        self.hosts = {f"127.0.0.1:{real_port}", f"localhost:{real_port}"}


def create_server(home: Path, port: int) -> tuple[Server, str]:
    server = Server(home, port)
    return server, f"http://127.0.0.1:{server.server_address[1]}/?key={server.key}"
