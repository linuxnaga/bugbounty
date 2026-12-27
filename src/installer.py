"""Install Go, when it is missing, and the scanning tools. Used by 'bountyflow setup'."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .config import Settings
from .runner import ToolError, go_bin, verify_tool

MODULES = {
    "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder",
    "httpx": "github.com/projectdiscovery/httpx/cmd/httpx",
    "katana": "github.com/projectdiscovery/katana/cmd/katana",
    "nuclei": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei",
    "gau": "github.com/lc/gau/v2/cmd/gau",
}
_DOWNLOADS = "https://go.dev/dl/"
# From this version on, Go fetches a newer toolchain by itself when a tool needs one.
_MIN_GO = (1, 21)
Say = Callable[[str], None]


class SetupError(RuntimeError):
    pass


def _own_go() -> Path:
    return Path.home() / ".local" / "share" / "bountyflow" / "go"


def _go_version(path: str) -> tuple[int, int] | None:
    try:
        out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"\bgo(\d+)\.(\d+)", out)
    return (int(match.group(1)), int(match.group(2))) if match else None


def find_go() -> str | None:
    """A usable Go, including common install folders that a terminal may not have on its PATH."""
    places = [shutil.which("go"), _own_go() / "bin" / "go", "/usr/local/go/bin/go", "/opt/homebrew/bin/go"]
    return next((str(p) for p in places if p and (_go_version(str(p)) or (0, 0)) >= _MIN_GO), None)


def pick_release(releases: Any, system: str, machine: str) -> dict[str, str]:
    """Choose the newest stable archive for this computer from Go's download list."""
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine.lower())
    for release in releases:
        if not release.get("stable"):
            continue
        for item in release["files"]:
            if (item["os"], item["arch"], item["kind"]) == (system.lower(), arch, "archive"):
                if not re.fullmatch(r"go[\w.-]+\.tar\.gz", item["filename"]) or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"]):
                    break
                return item
    raise SetupError(f"Go has no download for {system} {machine}; install it from https://go.dev/dl/ and run this again")


def install_go(say: Say) -> str:
    """Download Go from go.dev, check its published checksum and unpack it in the home folder."""
    target = _own_go()
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with urllib.request.urlopen(f"{_DOWNLOADS}?mode=json", timeout=30) as reply:
            item = pick_release(json.load(reply), platform.system(), platform.machine())
        say(f"downloading {item['filename']} from go.dev")
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            archive = Path(tmp) / item["filename"]
            digest = hashlib.sha256()
            with urllib.request.urlopen(_DOWNLOADS + item["filename"], timeout=60) as reply, open(archive, "wb") as out:
                while chunk := reply.read(1 << 20):
                    digest.update(chunk)
                    out.write(chunk)
            if digest.hexdigest() != item["sha256"]:
                raise SetupError("the Go download does not match its published checksum, so it was not installed; try again")
            with tarfile.open(archive) as tar:
                if hasattr(tarfile, "data_filter"):
                    tar.extractall(tmp, filter="data")
                else:
                    tar.extractall(tmp)
            if target.exists():
                shutil.rmtree(target)
            os.rename(Path(tmp) / "go", target)
    except urllib.error.URLError as exc:
        hint = ""
        if "CERTIFICATE_VERIFY_FAILED" in str(exc) and sys.platform == "darwin":
            hint = ". Run 'Install Certificates.command' in your Applications/Python folder, then try again"
        raise SetupError(f"could not download Go: {getattr(exc, 'reason', exc)}{hint}") from exc
    go = str(target / "bin" / "go")
    if not _go_version(go):
        raise SetupError(f"Go was unpacked to {target} but does not start")
    return go


def _has_compiler() -> bool:
    if sys.platform == "darwin":  # /usr/bin/cc exists on every Mac but only works with these tools
        return subprocess.run(["/usr/bin/xcode-select", "-p"], capture_output=True).returncode == 0
    return any(map(shutil.which, ("cc", "gcc", "clang")))


def install_tools(settings: Settings, say: Say, upgrade: bool = False) -> list[str]:
    """Install what is missing. Returns the names that still do not work."""
    def working(name: str) -> str | None:
        try:
            return verify_tool(name, getattr(settings.tools, name))
        except ToolError:
            return None

    wanted = []
    for name in MODULES:
        path = None if upgrade else working(name)
        if path:
            say(f"ok       {name}: {path}")
        else:
            wanted.append(name)
    if not wanted:
        return []
    go = find_go()
    if go:
        say(f"ok       Go: {go}")
    else:
        say("Go is missing, installing it")
        go = install_go(say)
        say(f"ok       Go: {go}")
    folder = go_bin()
    folder.mkdir(parents=True, exist_ok=True)
    failed = []
    for index, name in enumerate(wanted, 1):
        if name == "katana" and not _has_compiler():
            how = "run: xcode-select --install" if sys.platform == "darwin" else "install gcc"
            say(f"FAILED   katana needs a C compiler; {how}, then run 'bountyflow setup' again")
            failed.append(name)
            continue
        say(f"building {name} ({index} of {len(wanted)}); the first ones take a few minutes")
        env = {**os.environ, "GOBIN": str(folder), "GOTOOLCHAIN": "auto", "GOFLAGS": ""}
        done = subprocess.run([go, "install", f"{MODULES[name]}@latest"], env=env, cwd=folder,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)
        if done.returncode:
            say(f"FAILED   {name}: {' '.join(done.stderr.strip().splitlines()[-3:])[:500]}")
            failed.append(name)
        elif path := working(name):
            say(f"ok       {name}: {path}")
        else:
            say(f"FAILED   {name} was built in {folder}, but tools.{name} in settings.yaml points somewhere else")
            failed.append(name)
    return failed


def install_templates(settings: Settings, say: Say) -> bool:
    say("downloading the nuclei templates")
    try:
        nuclei = verify_tool("nuclei", settings.tools.nuclei)
        done = subprocess.run([nuclei, "-update-templates", "-nc"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
    except (ToolError, OSError, subprocess.TimeoutExpired) as exc:
        say(f"FAILED   templates: {exc}")
        return False
    # nuclei can exit cleanly without having downloaded anything, so look at the files.
    root = Path(settings.check.templates_dir).expanduser()
    if done.returncode or not any(next((root / p).rglob("*.yaml"), None) for p in settings.check.template_paths if (root / p).is_dir()):
        say(f"FAILED   templates: nothing usable in {root}. nuclei said: {' '.join((done.stderr or done.stdout).split())[-300:]}")
        return False
    return True
