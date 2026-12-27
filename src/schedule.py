"""Daily and weekly runs.

Schedules live in the database. Something has to look at them regularly: the dashboard does
while it is open, and an optional background job (launchd on macOS, cron elsewhere) does the
rest of the time. Both call start_due, and claiming a slot in the database makes sure that
only one of them starts it.
"""
from __future__ import annotations

import hashlib
import logging
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .db import Database
from .pipeline import running_pid

log = logging.getLogger("bountyflow")
DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_TIME = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
_EVERY_MINUTES = 5


class ScheduleError(RuntimeError):
    pass


def latest_slot(weekday: int | None, at: str, now: datetime | None = None) -> datetime:
    """The most recent moment, in local time, at which this schedule was due."""
    now = now or datetime.now()
    hour, minute = map(int, at.split(":"))
    slot = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if slot > now:
        slot -= timedelta(days=1)
    while weekday is not None and slot.weekday() != weekday:
        slot -= timedelta(days=1)
    return slot


def next_slot(weekday: int | None, at: str, now: datetime | None = None) -> datetime:
    return latest_slot(weekday, at, now) + timedelta(days=1 if weekday is None else 7)


def _utc(local: datetime) -> str:
    return local.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def save(db: Database, program: str, enabled: Any, weekday: Any, at: Any) -> None:
    if not isinstance(at, str) or not _TIME.match(at):
        raise ValueError("the time must look like 06:30")
    if weekday is not None and (isinstance(weekday, bool) or weekday not in range(7)):
        raise ValueError("the day must be 0 (Monday) to 6 (Sunday), or empty for every day")
    # Mark the past slot as handled, so saving a schedule does not start a run at once.
    db.set_schedule(program, enabled is True, weekday, at, _utc(latest_slot(weekday, at)))


def describe(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    return {"enabled": bool(row["enabled"]), "weekday": row["weekday"], "at": row["at"], "last_result": row["last_result"],
            "next": _utc(next_slot(row["weekday"], row["at"])) if row["enabled"] else None}


def start_due(home: Path) -> list[str]:
    """Start every due run in the background and return the program names.

    A slot missed while the computer was off or asleep is started once, late.
    """
    path = home / "data" / "bountyflow.db"
    if not path.exists():
        return []
    started = []
    with closing(Database(path)) as db:
        for row in db.schedules():
            name = row["program"]
            if not row["enabled"] or not db.claim_slot(name, _utc(latest_slot(row["weekday"], row["at"]))):
                continue
            if not (home / "config" / "programs" / f"{name}.yaml").is_file():
                db.schedule_result(name, "failed: the scope file no longer exists")
                continue
            if running_pid(home, name) is not None:
                db.schedule_result(name, "skipped: another run was in progress")
                continue
            db.schedule_result(name, "started")
            with open(home / "data" / f"{name}.scheduled.log", "wb") as output:
                # The run records its own result, so nothing has to wait for it.
                child = subprocess.Popen(
                    [sys.executable, "-m", "bountyflow.cli", "run", name, "--home", str(home.resolve()), "--scheduled"],
                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
            threading.Thread(target=child.wait, daemon=True).start()  # reap it if we live long enough
            started.append(name)
    return started


def watch(home: Path) -> None:
    """Keep looking for due runs for as long as this process lives."""
    def loop() -> None:
        while True:
            try:
                for name in start_due(home):
                    log.info("scheduled run of %s started", name)
            except Exception:
                log.exception("could not check the schedules")
            time.sleep(30)

    threading.Thread(target=loop, daemon=True, name="scheduler").start()


def desktop_notify(message: str) -> None:
    """Show a macOS notification. The text is an argument, never part of the script."""
    if sys.platform != "darwin":
        return
    script = ["on run argv", 'display notification (item 1 of argv) with title "BountyFlow"', "end run"]
    try:
        subprocess.run(["/usr/bin/osascript", *(part for line in script for part in ("-e", line)), message[:300]],
                       capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.debug("no desktop notification: %s", exc)


# --- the background job -----------------------------------------------------
class Background:
    """Installs, removes and reports the job that checks schedules while the dashboard is closed."""

    def __init__(self, home: Path) -> None:
        self.home = home.resolve()
        self.label = "bountyflow." + hashlib.sha256(str(self.home).encode()).hexdigest()[:10]
        self.command = [sys.executable, "-m", "bountyflow.cli", "schedule", "tick", "--home", str(self.home)]
        self.plist = Path.home() / "Library" / "LaunchAgents" / f"{self.label}.plist"

    @property
    def supported(self) -> bool:
        return sys.platform == "darwin" or shutil.which("crontab") is not None

    def status(self) -> dict[str, Any]:
        warning = ""
        if sys.platform == "darwin":
            installed = self.plist.exists()
            guarded = [n for n in ("Desktop", "Documents", "Downloads") if self.home.is_relative_to(Path.home() / n)]
            if guarded:
                warning = (f"macOS may block background access to your {guarded[0]} folder. If scheduled runs do not start, "
                           "move the bountyflow folder to your home folder, reinstall it there and turn this on again.")
        else:
            installed = self.supported and self._marker in self._crontab()
        return {"supported": self.supported, "installed": installed, "warning": warning}

    def install(self) -> None:
        if not self.supported:
            raise ScheduleError("no background scheduler was found; keep the dashboard open instead")
        (self.home / "data").mkdir(parents=True, exist_ok=True)
        if sys.platform == "darwin":
            self._install_launchd()
        else:
            path = f"PATH={shlex.quote(os.environ.get('PATH', os.defpath))}"
            line = f"*/{_EVERY_MINUTES} * * * * {path} {shlex.join(self.command)} >/dev/null 2>&1".replace("%", r"\%")
            self._write_crontab([*self._other_lines(), f"{line} {self._marker}"])

    def remove(self) -> None:
        if sys.platform == "darwin":
            self._launchctl("bootout", f"gui/{os.getuid()}/{self.label}")
            self.plist.unlink(missing_ok=True)
        elif self._marker in self._crontab():
            self._write_crontab(self._other_lines())

    # launchd starts a job that was due during sleep as soon as the Mac wakes.
    def _install_launchd(self) -> None:
        self.plist.parent.mkdir(parents=True, exist_ok=True)
        self.plist.write_bytes(plistlib.dumps({
            "Label": self.label, "ProgramArguments": self.command, "RunAtLoad": True,
            "StartInterval": _EVERY_MINUTES * 60, "AbandonProcessGroup": True, "ProcessType": "Background",
            "EnvironmentVariables": {"PATH": os.environ.get("PATH", os.defpath)},
            "StandardOutPath": str(self.home / "data" / "schedule.log"),
            "StandardErrorPath": str(self.home / "data" / "schedule.log"),
        }))
        domain = f"gui/{os.getuid()}"
        self._launchctl("bootout", f"{domain}/{self.label}")
        for wait in (0, 1, 2):  # an earlier copy can take a moment to unload
            time.sleep(wait)
            result = self._launchctl("bootstrap", domain, str(self.plist))
            if result.returncode == 0:
                return
        self.plist.unlink(missing_ok=True)
        raise ScheduleError(f"launchd refused the job: {result.stderr.strip() or result.returncode}")

    @staticmethod
    def _launchctl(*args: str) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(["/bin/launchctl", *args], capture_output=True, text=True, timeout=30)

    @property
    def _marker(self) -> str:
        return f"# {self.label}"

    @staticmethod
    def _crontab() -> str:
        result = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=30)
        if result.returncode and "no crontab" not in result.stderr.lower():
            # Going on would replace a crontab that we failed to read.
            raise ScheduleError(f"cannot read your crontab: {result.stderr.strip()}")
        return result.stdout

    def _other_lines(self) -> list[str]:
        return [line for line in self._crontab().splitlines() if not line.endswith(self._marker)]

    @staticmethod
    def _write_crontab(lines: list[str]) -> None:
        result = subprocess.run(["crontab", "-"], input="".join(f"{line}\n" for line in lines), capture_output=True,
                                text=True, timeout=30)
        if result.returncode:
            raise ScheduleError(f"crontab refused the change: {result.stderr.strip()}")
