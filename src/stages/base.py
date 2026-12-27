"""Shared stage context and helpers."""
from __future__ import annotations

import logging
import re
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Protocol

from ..config import Program, Settings
from ..db import Database
from ..runner import Runner
from ..scope import Resolver, Scope, system_resolver

# Returns the alias a missing name ends at, or None when the name exists or the lookup is unclear.
DanglingLookup = Callable[[str], "str | None"]

log = logging.getLogger("bountyflow")

# Address ranges tools must not connect to unless in_scope lists them.
PRIVATE_RANGES = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+")


@dataclass
class Context:
    program: Program
    settings: Settings
    db: Database
    run: sqlite3.Row
    runner: Runner
    tools: dict[str, str]
    workdir: Path
    resolver: Resolver = system_resolver
    dangling: DanglingLookup | None = None

    @property
    def scope(self) -> Scope:
        return self.program.scope

    @property
    def seq(self) -> int:
        return self.run["seq"]

    @property
    def rps(self) -> float:
        return self.program.rps(self.settings)

    def header_flags(self) -> list[str]:
        return [part for k, v in self.program.headers.items() for part in ("-H", f"{k}: {v}")]

    def empty_config(self, name: str = "empty.yaml") -> str:
        """An empty config file, so personal tool defaults cannot override our limits."""
        path = self.workdir / name
        path.touch()
        return str(path)

    def reachable(self, hosts: Iterable[str]) -> set[str]:
        """Re-check scope and DNS for hosts right before a tool contacts them."""
        unique = list(dict.fromkeys(hosts))
        allow_private = self.settings.probe.allow_private
        with ThreadPoolExecutor(max_workers=min(10, self.settings.limits.concurrency)) as pool:
            decisions = pool.map(lambda h: self.scope.check_resolved(h, self.resolver, allow_private), unique)
            allowed = set()
            for host, decision in zip(unique, decisions):
                if decision:
                    allowed.add(host)
                else:
                    log.info("skip %s: %s", host, decision.reason)
            return allowed

    def denied_ranges(self) -> list[str]:
        ranges = [str(n) for n in self.scope.deny.cidrs]
        if not self.settings.probe.allow_private and not self.scope.allow.cidrs:
            ranges += PRIVATE_RANGES
        return ranges


class Stage(Protocol):
    name: str

    def tools(self, settings: Settings) -> list[str]: ...
    def plan(self, ctx: Context) -> dict[str, Any]: ...
    def execute(self, ctx: Context, key: str, payload: Any) -> str | None:
        """Run one task. Return an error message, or None on success."""


@contextmanager
def target_file(ctx: Context, lines: Iterable[str]) -> Iterator[str]:
    with tempfile.NamedTemporaryFile("w", dir=ctx.workdir, suffix=".txt", encoding="utf-8") as handle:
        handle.write("".join(f"{line}\n" for line in lines))
        handle.flush()
        yield handle.name


def clean(value: Any, limit: int = 300) -> str:
    """Flatten target-controlled text: no control or bidi characters, bounded length."""
    return _CONTROL.sub(" ", str(value or "")).strip()[:limit]


def batches(items: list[str], size: int) -> dict[str, list[str]]:
    return {f"batch-{i // size + 1:04d}": items[i:i + size] for i in range(0, len(items), size)}
