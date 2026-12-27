"""Stage 2: find live web services and fingerprint them with httpx."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from ..config import Settings
from ..runner import rate_flags
from ..scope import ScopeError, parse_target
from .base import Context, batches, clean, target_file

# Names as httpx writes them.
SECURITY_HEADERS = ("strict_transport_security", "content_security_policy", "x_content_type_options",
                    "x_frame_options", "referrer_policy")


class Probe:
    name = "probe"

    def tools(self, settings: Settings) -> list[str]:
        return ["httpx"]

    def plan(self, ctx: Context) -> dict[str, Any]:
        # Include every host seen in earlier runs, so a passive source having a bad day
        # does not make live services look as if they disappeared.
        hosts, _ = ctx.scope.filter(ctx.db.known_hosts(ctx.program.name))
        return batches(hosts, ctx.settings.limits.batch_size)

    def execute(self, ctx: Context, key: str, payload: Any) -> str | None:
        allowed = ctx.reachable(payload)
        hosts = [h for h in payload if h in allowed]
        if not hosts:
            return None
        limits = ctx.settings.limits
        denied = ctx.denied_ranges()
        with target_file(ctx, hosts) as path:
            result = ctx.runner.run([
                ctx.tools["httpx"], "-l", path, "-json", "-silent", "-nc", "-duc", "-no-stdin",
                "-config", ctx.empty_config(),
                "-p", ",".join(ctx.settings.probe.ports),
                "-sc", "-title", "-server", "-td", "-location", "-ip", "-cname", "-ct",
                "-irh", "-tls-grab",  # read from the same response, so no extra requests
                *rate_flags(ctx.rps, limits.concurrency, "-delay", "-t", unit="s"),
                "-timeout", str(limits.request_timeout), "-retries", str(limits.retries),
                *(["-deny", ",".join(denied)] if denied else []),
                *ctx.header_flags(),
            ], "probe-httpx")
        with ctx.db:
            for record in result.records:
                self._store(ctx, record)
        return result.error

    @staticmethod
    def _store(ctx: Context, record: Any) -> None:
        if not isinstance(record, dict) or record.get("failed") or not ctx.scope.check(record.get("url", "")):
            return
        try:
            url = parse_target(record["url"]).url or ""
        except ScopeError:
            return
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        cname = record.get("cname") or []
        headers = record.get("header") if isinstance(record.get("header"), dict) else None
        tls = record.get("tls") if isinstance(record.get("tls"), dict) else {}
        ctx.db.see_asset(ctx.seq, ctx.program.name, "service", origin, {
            "status": record.get("status_code"),
            "title": clean(record.get("title")),
            "server": clean(record.get("webserver"), 100),
            "tech": sorted({clean(t, 80) for t in record.get("tech") or []}),
            "location": clean(record.get("location")),
            "content_type": clean(record.get("content_type"), 80),
            "cname": sorted(clean(c, 253) for c in cname),
            "ip": clean(record.get("host_ip") or record.get("host"), 64),
            # None means that httpx did not report headers, which is not the same as having none.
            "headers": None if headers is None else {
                n: clean(headers[n], 500) for n in SECURITY_HEADERS if headers.get(n)},
            "cert": {k: clean(tls.get(k), 200) for k in ("not_after", "subject_cn", "issuer_cn") if tls.get(k)},
        })
