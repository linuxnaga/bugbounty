"""Stage 1: collect host names passively. Nothing here contacts the target."""
from __future__ import annotations

import logging
from typing import Any

from ..config import Settings
from ..scope import ScopeError, normalize_host
from .base import Context

log = logging.getLogger("bountyflow")


class Recon:
    name = "recon"

    def tools(self, settings: Settings) -> list[str]:
        return ["subfinder"]

    def plan(self, ctx: Context) -> dict[str, Any]:
        seeds = {"seed": None}
        return seeds | {f"subfinder:{root}": root for root in ctx.scope.enum_roots()}

    def execute(self, ctx: Context, key: str, payload: Any) -> str | None:
        if payload is None:
            with ctx.db:
                for host in ctx.scope.seed_hosts():
                    ctx.db.see_asset(ctx.seq, ctx.program.name, "host", host, {"source": "scope"})
            return None
        limits = ctx.settings.limits
        result = ctx.runner.run([
            ctx.tools["subfinder"], "-d", payload, "-silent", "-json", "-duc", "-nc",
            "-config", ctx.empty_config(),
            "-rl", str(max(1, int(ctx.rps))), "-t", str(limits.concurrency),
            "-timeout", str(limits.request_timeout), "-max-time", str(max(1, limits.command_timeout // 60)),
        ], "recon-subfinder")
        if not result.records and not result.error:
            # subfinder exits cleanly even when every source was unreachable.
            log.warning("subfinder returned nothing for %s; check network access and provider keys", payload)
        dropped = 0
        with ctx.db:
            for record in result.records:
                raw = record.get("host", "") if isinstance(record, dict) else ""
                if not ctx.scope.check(raw):
                    dropped += 1
                    continue
                try:
                    host = normalize_host(raw)
                except ScopeError:
                    continue
                ctx.db.see_asset(ctx.seq, ctx.program.name, "host", host, {"source": "subfinder"})
        if dropped:
            log.info("recon %s: dropped %d out-of-scope names", payload, dropped)
        return result.error
