"""Run the stages in order, with locking, resume and finalisation."""
from __future__ import annotations

import fcntl
import json
import logging
import os
import signal
import sqlite3
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from . import diff as diffing
from . import notify
from .config import Program, Settings
from .db import Database
from .redactor import Redactor
from .reporter import Reporter
from .runner import Runner, ToolError, verify_tool
from .scope import Resolver, system_resolver
from .stages.base import Context, DanglingLookup, Stage
from .stages.check import Check, select_templates
from .stages.discover import Discover
from .stages.passive import Passive, dangling_alias
from .stages.probe import Probe
from .stages.recon import Recon

log = logging.getLogger("bountyflow")
MAX_CONSECUTIVE_FAILURES = 5


class PipelineError(RuntimeError):
    pass


@dataclass
class Outcome:
    run: sqlite3.Row
    diff: diffing.Diff
    out_dir: Path
    resumed: bool


def stages_for(settings: Settings) -> list[Stage]:
    return [s for s in (Recon(), Probe(), Passive(), Discover(), Check()) if getattr(settings.stages, s.name)]


@contextmanager
def program_lock(home: Path, program: str) -> Iterator[int]:
    """Allow one run per program, so overlapping cron jobs cannot double the request rate."""
    path = home / "data" / f"{program}.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PipelineError(f"another run of {program} is in progress, or a tool it started is still finishing") from None
        handle.truncate(0)
        handle.write(str(os.getpid()))  # lets the dashboard stop a run it did not start
        handle.flush()
        yield handle.fileno()


def running_pid(home: Path, program: str) -> int | None:
    """Return the process holding the program lock (0 when unknown), or None when idle."""
    path = home / "data" / f"{program}.lock"
    try:
        with open(path, encoding="utf-8") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                text = handle.read().strip()
                return int(text) if text.isdigit() else 0
    except FileNotFoundError:
        pass
    return None


@contextmanager
def sigterm_as_interrupt() -> Iterator[None]:
    def handler(*_: object) -> None:
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def execute(home: Path, db: Database, settings: Settings, program: Program, *, fresh: bool = False,
            resolver: Resolver = system_resolver, dangling: DanglingLookup = dangling_alias) -> Outcome:
    if not program.authorized:
        raise PipelineError(
            f"{program.name}: set authorization.confirmed to true once you have read the program policy "
            "and confirmed that it permits this testing")
    stages = stages_for(settings)
    if not stages:
        raise PipelineError("every stage is disabled in settings.yaml")
    tools = {name: verify_tool(name, getattr(settings.tools, name)) for s in stages for name in s.tools(settings)}
    if any(s.name == "check" for s in stages) and not select_templates(settings)[0]:
        raise PipelineError("no nuclei templates passed the safety rules; review the check section of settings.yaml")

    with program_lock(home, program.name) as lock_fd, sigterm_as_interrupt():
        scope_hash = program.scope.fingerprint()
        run = None if fresh else db.resumable(program.name, scope_hash, settings.resume_max_age_hours)
        resumed = run is not None
        db.abandon_unfinished(program.name, keep=run["seq"] if run else None)
        if run is None:
            run = db.create_run(program.name, scope_hash)
        else:
            db.set_status(run["seq"], "running")
        log.info("%s run %s at up to %g requests/s", "resuming" if resumed else "starting", run["id"],
                 program.rps(settings))
        out_dir = home / "outputs" / program.name / run["id"]
        redactor = Redactor(program.secret_literals, settings.report.extra_redact_patterns)
        runner = Runner(out_dir / "raw", redactor, settings.limits.command_timeout,
                        settings.limits.max_output_mb * 1024 * 1024, lock_fd)
        try:
            with tempfile.TemporaryDirectory(prefix="bountyflow-") as tmp:
                ctx = Context(program, settings, db, run, runner, tools, Path(tmp), resolver, dangling)
                clean = all([_run_stage(ctx, stage) for stage in stages])
        except BaseException:
            db.set_status(run["seq"], "interrupted")
            raise
        return _finalise(db, settings, program, run, out_dir, "completed" if clean else "partial", resumed)


def _run_stage(ctx: Context, stage: Stage) -> bool:
    if not ctx.db.stage_planned(ctx.seq, stage.name):
        ctx.db.plan_stage(ctx.seq, stage.name, stage.plan(ctx))
    tasks = ctx.db.open_tasks(ctx.seq, stage.name)
    log.info("%s: %d task(s)", stage.name, len(tasks))
    failures = 0
    for task in tasks:
        try:
            error = stage.execute(ctx, task["key"], json.loads(task["payload"]))
        except ToolError as exc:
            error = str(exc)
        ctx.db.finish_task(ctx.seq, stage.name, task["key"], error)
        if error:
            log.warning("%s %s: %s", stage.name, task["key"], error)
            failures += 1
            if failures >= MAX_CONSECUTIVE_FAILURES:
                log.warning("%s: stopping after %d failures in a row", stage.name, failures)
                break
        else:
            failures = 0
    return ctx.db.stage_complete(ctx.seq, stage.name)


def _finalise(db: Database, settings: Settings, program: Program, run: sqlite3.Row, out_dir: Path,
              status: str, resumed: bool) -> Outcome:
    diff = diffing.compute(db, run)
    message = notify.build_message(diff, status, settings.notify.max_items)
    # Status and alert are committed together: an item is either still "unseen" or queued.
    with db:
        db.set_status(run["seq"], status)
        if message and settings.notify.webhook_url:
            db.queue_notification(run["seq"], program.name, message)
    run = db.get_run(program.name, run["id"])
    Reporter(db, program, settings, out_dir).write_all(run, diff)
    notify.flush(db, program.name, settings.notify)
    return Outcome(run, diff, out_dir, resumed)
