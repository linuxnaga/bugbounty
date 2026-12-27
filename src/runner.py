"""The only place that starts external programs.

Every command gets a timeout, an output cap, its own process group and a minimal
environment. Output is redacted before it reaches a log file or a caller.
"""
from __future__ import annotations

import json
import logging
import math
import os
import queue
import shlex
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .redactor import LineRedactor, Redactor

log = logging.getLogger("bountyflow")

# Tools read many variables that change behaviour (cloud upload, for instance), so pass
# only what they need. Provider API keys belong in each tool's own config file.
_ENV_KEEP = (
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
)
_MAX_LINE = 8 * 1024 * 1024


class ToolError(RuntimeError):
    pass


@dataclass
class RunResult:
    returncode: int | None
    timed_out: bool = False
    truncated: bool = False
    seconds: float = 0.0
    records: list[Any] = field(default_factory=list)
    stderr_tail: str = ""

    @property
    def error(self) -> str | None:
        if self.timed_out:
            return f"timed out after {self.seconds:.0f}s"
        if self.truncated:
            return "stopped: output limit reached"
        if self.returncode != 0:
            return f"exit code {self.returncode}: {self.stderr_tail[-300:].strip()}"
        return None


def rate_flags(rps: float, concurrency: int, delay_flag: str, thread_flag: str, unit: str = "") -> list[str]:
    """Rate and concurrency flags for httpx and katana. Always rounds towards fewer requests.

    Both tools refill their allowance once per window, so a rolling second that spans two
    windows can briefly hold up to twice the limit. Below 1 request/s their per-minute limit
    would release a whole minute's allowance at once, so use one worker and a delay instead.
    """
    if rps >= 1:
        return ["-rl", str(int(rps)), thread_flag, str(concurrency)]
    return ["-rl", "1", thread_flag, "1", delay_flag, f"{math.ceil(1 / rps)}{unit}"]


class Runner:
    def __init__(self, log_dir: Path, redactor: Redactor, timeout: int, max_output_bytes: int,
                 lock_fd: int | None = None) -> None:
        self.log_dir = log_dir
        self.redactor = redactor
        self.timeout = timeout
        self.max_output_bytes = max_output_bytes
        # Tools inherit the program lock. If we are killed outright, a surviving tool keeps it,
        # so a restarted run cannot add its own requests on top.
        self.pass_fds = (lock_fd,) if lock_fd is not None else ()
        log_dir.mkdir(parents=True, exist_ok=True)

    def run(self, argv: Sequence[str], label: str, parse: str = "json") -> RunResult:
        """Run argv without a shell. parse is "json" (one object per line) or "lines".

        Records produced before a timeout are kept: they are real observations.
        """
        argv = list(argv)
        shown = self.redactor.text(shlex.join(argv))
        log.debug("exec %s", shown)
        started = time.monotonic()
        result = RunResult(returncode=None)
        with open(self.log_dir / f"{label}.log", "a", encoding="utf-8") as errlog, \
                open(self.log_dir / f"{label}.out", "a", encoding="utf-8") as outlog:
            errlog.write(f"$ {shown}\n")
            try:
                proc = subprocess.Popen(
                    argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env={k: os.environ[k] for k in _ENV_KEEP if k in os.environ},
                    cwd=self.log_dir, start_new_session=True, pass_fds=self.pass_fds,
                )
            except OSError as exc:
                raise ToolError(f"cannot start {argv[0]}: {exc}") from exc
            lines: queue.Queue[tuple[str, bytes | None]] = queue.Queue(maxsize=1000)
            for name, stream in (("out", proc.stdout), ("err", proc.stderr)):
                threading.Thread(target=_pump, args=(name, stream, lines), daemon=True).start()
            redact = {"out": LineRedactor(self.redactor), "err": LineRedactor(self.redactor)}
            deadline = started + self.timeout
            total, open_streams, tail = 0, 2, []
            try:
                while open_streams:
                    try:
                        name, chunk = lines.get(timeout=max(0.0, min(1.0, deadline - time.monotonic())))
                    except queue.Empty:
                        chunk = b""
                        name = ""
                    if time.monotonic() >= deadline:
                        result.timed_out = True
                        break
                    if not name:
                        continue
                    if chunk is None:
                        open_streams -= 1
                        continue
                    total += len(chunk)
                    if total > self.max_output_bytes:
                        result.truncated = True
                        break
                    text = chunk.decode("utf-8", "replace").rstrip("\r\n")
                    if name == "err":
                        clean = redact["err"](text)
                        if clean is not None:
                            errlog.write(clean + "\n")
                            tail = (tail + [clean])[-10:]
                    elif text.strip():
                        record, clean = self._parse(text, parse, redact["out"])
                        if clean is not None:
                            outlog.write(clean + "\n")
                        if record is not None:
                            result.records.append(record)
                if not (result.timed_out or result.truncated):
                    result.returncode = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                result.timed_out = True
            finally:
                # Also reached on Ctrl-C and SIGTERM: never leave a scanner running.
                _stop_group(proc)
            result.seconds = time.monotonic() - started
            result.stderr_tail = "\n".join(tail)
            errlog.write(f"# finished in {result.seconds:.1f}s: {result.error or 'ok'}\n")
        return result

    def _parse(self, text: str, parse: str, redact_line: LineRedactor) -> tuple[Any, str | None]:
        if parse == "json":
            try:
                value = self.redactor.record(json.loads(text))
                return value, json.dumps(value, ensure_ascii=False)
            except ValueError:
                log.debug("ignoring non-JSON output line")
                return None, redact_line(text)
        clean = redact_line(text)
        return clean, clean


def _pump(name: str, stream: Any, out: "queue.Queue[tuple[str, bytes | None]]") -> None:
    try:
        while chunk := stream.readline(_MAX_LINE):
            out.put((name, chunk))
    except ValueError:
        pass  # stream closed while stopping
    finally:
        out.put((name, None))


def _stop_group(proc: "subprocess.Popen[bytes]") -> None:
    """Terminate the whole process group, including children the tool started."""
    for sig, wait in ((signal.SIGTERM, 3.0), (signal.SIGKILL, 3.0)):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            break
        if proc.poll() is None:
            try:
                proc.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                continue
    proc.poll()


# Text each tool prints for its version flag. PyPI's "httpx" installs a different CLI with
# the same name, so finding a binary is not enough.
_IDENTITY = {
    "subfinder": (["-version"], "subfinder"),
    "httpx": (["-version"], "projectdiscovery"),
    "katana": (["-version"], "projectdiscovery"),
    "nuclei": (["-version"], "nuclei"),
    "gau": (["--version"], "gau version"),
}


def go_bin() -> Path:
    """Where 'go install' puts programs."""
    if os.environ.get("GOBIN"):
        return Path(os.environ["GOBIN"])
    gopath = os.environ.get("GOPATH", "").split(os.pathsep)[0]
    return (Path(gopath) if gopath else Path.home() / "go") / "bin"


def verify_tool(name: str, command: str) -> str:
    """Return the resolved path of a tool, or raise ToolError if it is missing or an impostor.

    A plain command name is looked up on PATH and then in Go's own folder, which is rarely on
    PATH for background jobs and new terminals.
    """
    found = [shutil.which(command)]
    if os.sep not in command:
        found.append(shutil.which(command, path=str(go_bin())))
    problem = None
    for path in dict.fromkeys(p for p in found if p):
        try:
            return _identify(name, path)
        except ToolError as exc:
            problem = problem or exc
    raise problem or ToolError(f"{name} not found (looked for {command!r}); run 'bountyflow setup' or set tools.{name}")


def _identify(name: str, path: str) -> str:
    args, marker = _IDENTITY[name]
    try:
        out = subprocess.run([path, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToolError(f"{name}: {path} did not run: {exc}") from exc
    if marker not in (out.stdout + out.stderr).lower():
        raise ToolError(f"{path} is not the expected {name} tool; run 'bountyflow setup' or set tools.{name} to the right path")
    return os.path.abspath(path)
