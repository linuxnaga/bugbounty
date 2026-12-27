"""Stage 3: collect URLs by a shallow GET-only crawl (katana) and from archives (gau)."""
from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlsplit

from ..config import Settings
from ..runner import rate_flags
from ..scope import ScopeError, parse_target
from .base import Context, target_file

log = logging.getLogger("bountyflow")

# An encoded letter, digit or percent sign has no honest use in a link, but would let
# /%61dmin slip past an exclusion written for /admin. The crawler cannot decode, so skip them.
_NEEDLESS_ENCODING = r"%(?:25|2[def]|3[0-9]|[46][1-9a-f]|50|[57][0-9a]|5f|7e)"
_PARAM = re.compile(r"^[\w.\[\]-]{1,60}$")


def canonical_endpoint(raw: str) -> str:
    """Reduce a URL to its path and sorted parameter names.

    Values are dropped: they create endless duplicates and are where secrets tend to sit.
    """
    parsed = parse_target(raw)
    parts = urlsplit(parsed.url or "")
    names = {p.partition("=")[0] for p in parts.query.split("&") if p}
    query = "&".join(f"{n}=" for n in sorted(names) if _PARAM.match(n))
    return f"{parts.scheme}://{parts.netloc}{parts.path}" + (f"?{query}" if query else "")


class Discover:
    name = "discover"

    def tools(self, settings: Settings) -> list[str]:
        config = settings.discover
        return (["katana"] if config.crawl else []) + (["gau"] if config.archives else [])

    def plan(self, ctx: Context) -> dict[str, Any]:
        tasks: dict[str, Any] = {}
        if ctx.settings.discover.crawl:
            services, _ = ctx.scope.filter(ctx.db.assets(ctx.seq, "service"))
            tasks |= {f"katana:{url}": url for url in services}
        if ctx.settings.discover.archives:
            tasks |= {f"gau:*.{root}": ["--subs", root] for root in ctx.scope.enum_roots()}
            covered = ctx.scope.allow.wildcards
            for host in sorted(ctx.scope.allow.exact):
                if host not in covered and ctx.scope.check(host):
                    tasks[f"gau:{host}"] = [host]
        return tasks

    def execute(self, ctx: Context, key: str, payload: Any) -> str | None:
        return self._crawl(ctx, payload) if key.startswith("katana:") else self._archives(ctx, payload)

    def _crawl(self, ctx: Context, url: str) -> str | None:
        parts = urlsplit(url)
        if not ctx.scope.check(url + "/") or not ctx.reachable([parts.hostname or ""]):
            return None
        config, limits = ctx.settings.discover, ctx.settings.limits
        blocked = [p.pattern for p in ctx.scope.deny.regexes] + config.skip_urls + [_NEEDLESS_ENCODING]
        # Rules go through a file because the flag itself splits values on commas.
        with target_file(ctx, [f"(?i){p}" for p in blocked]) as deny_file:
            result = ctx.runner.run([
                ctx.tools["katana"], "-u", url, "-jsonl", "-silent", "-nc", "-duc", "-or", "-ob",
                "-config", ctx.empty_config(),
                "-d", str(config.depth), "-mdp", str(config.max_pages_per_host),
                "-ct", f"{config.crawl_minutes}m",
                "-fs", "fqdn", "-cs", f"^{re.escape(url)}(?:[/?#]|$)", "-dr",
                "-cos", deny_file,
                *rate_flags(ctx.rps, limits.concurrency, "-rd", "-c"), "-p", "1",
                "-timeout", str(limits.request_timeout), "-retry", str(limits.retries),
                *ctx.header_flags(),
            ], "discover-katana")
        found = []
        for record in result.records:
            request = record.get("request") if isinstance(record, dict) else None
            response = (record.get("response") or {}) if isinstance(record, dict) else {}
            if isinstance(request, dict) and response.get("status_code") != 404:
                found.append((str(request.get("method") or "GET").upper()[:10], str(request.get("endpoint") or "")))
        self._store(ctx, found, "crawl")
        return result.error

    def _archives(self, ctx: Context, target: list[str]) -> str | None:
        limits = ctx.settings.limits
        result = ctx.runner.run([
            ctx.tools["gau"], "--config", ctx.empty_config("empty.toml"), "--threads", "1",
            "--timeout", str(max(30, limits.request_timeout)), "--retries", str(limits.retries),
            "--blacklist", "png,jpg,jpeg,gif,svg,webp,ico,css,woff,woff2,ttf,eot,mp4", *target,
        ], "discover-gau", parse="lines")
        if not result.records and not result.error:
            # gau exits cleanly even when every archive was unreachable.
            log.warning("gau returned nothing for %s; check network access if that is unexpected", target[-1])
        self._store(ctx, [("GET", line) for line in result.records], "archive")
        return result.error

    @staticmethod
    def _store(ctx: Context, found: list[tuple[str, str]], source: str) -> None:
        with ctx.db:
            for method, raw in found:
                if not ctx.scope.check(raw):
                    continue
                try:
                    url = canonical_endpoint(raw)
                except ScopeError:
                    continue
                ctx.db.see_endpoint(ctx.seq, ctx.program.name, method, url, source)
                host = parse_target(raw).host
                # Newly learned hosts are only recorded here. They get probed on the next run.
                ctx.db.see_asset(ctx.seq, ctx.program.name, "host", host, {"source": source}, overwrite=False)
