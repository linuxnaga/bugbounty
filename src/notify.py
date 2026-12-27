"""Send one summary per run to a webhook. Unsent messages stay queued for the next run."""
from __future__ import annotations

import html
import json
import logging
import urllib.error
import urllib.request

from .config import Notify
from .db import Database
from .diff import Diff

log = logging.getLogger("bountyflow")


def build_message(diff: Diff, status: str, max_items: int) -> str | None:
    """Return the alert text, or None when nothing is new or changed."""
    counts = [
        (len(diff.new_findings), "new findings"), (len(diff.new_services), "new services"),
        (len(diff.changed_services), "changed services"), (len(diff.new_hosts), "new hosts"),
        (len(diff.new_endpoints), "new endpoints"),
    ]
    summary = ", ".join(f"{n} {label}" for n, label in counts if n)
    if not summary:
        return None
    note = " (incomplete run)" if status == "partial" else ""
    if diff.is_baseline:
        return f"BountyFlow {diff.program}: baseline recorded{note}. {summary}."
    lines = [f"- [{f['severity']}] {f['name'] or f['template_id']} at {f['location']}" for f in diff.new_findings]
    lines += [f"- new service {s['url']} ({s.get('status')}) {s.get('title', '')}".rstrip() for s in diff.new_services]
    lines += [f"- changed {s['url']}: {', '.join(s['changes'])}" for s in diff.changed_services]
    lines += [f"- new host {h}" for h in diff.new_hosts]
    extra = [f"- and {len(lines) - max_items} more"] if len(lines) > max_items else []
    return "\n".join([f"BountyFlow {diff.program}: {summary}{note}. Run {diff.run_id}.", *lines[:max_items], *extra])


def payload(message: str, style: str) -> dict[str, object]:
    # Page titles are written by the target, so make sure they cannot ping a channel.
    if style == "slack":
        return {"text": html.escape(message, quote=False)[:3900], "unfurl_links": False}
    if style == "discord":
        return {"content": message[:1900], "allowed_mentions": {"parse": []}, "flags": 4}
    return {"source": "bountyflow", "text": message}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def flush(db: Database, program: str, config: Notify) -> int:
    """Try to deliver queued messages. Returns how many are still waiting."""
    if not config.webhook_url:
        return 0
    opener = urllib.request.build_opener(_NoRedirect)
    pending = db.pending_notifications(program)
    for index, row in enumerate(pending):
        request = urllib.request.Request(
            config.webhook_url, data=json.dumps(payload(row["message"], config.format)).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "bountyflow"}, method="POST")
        try:
            with opener.open(request, timeout=15):
                db.notification_result(row["run_seq"], sent=True)
        except (urllib.error.URLError, OSError) as exc:
            db.notification_result(row["run_seq"], sent=False)
            # The URL is itself a secret, so log only the reason.
            log.warning("webhook delivery failed (%s); it will be retried on the next run",
                        getattr(exc, "code", None) or type(exc).__name__)
            return len(pending) - index
    return 0
