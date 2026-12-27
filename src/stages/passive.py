"""Certificate, header and DNS checks that send the target nothing new.

Headers and certificates come from the response that the probe stage already received. The DNS
check asks your own resolver. Every result is a hint to verify by hand, not a confirmed bug.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import dns.exception
import dns.resolver

from ..config import Settings
from .base import Context, batches, clean

log = logging.getLogger("bountyflow")

# Hosting services where an alias can outlive the site or app it was made for.
_HOSTED = (
    "github.io", "gitlab.io", "herokuapp.com", "herokudns.com", "azurewebsites.net", "cloudapp.net",
    "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net", "azureedge.net", "azurefd.net",
    "amazonaws.com", "elasticbeanstalk.com", "cloudfront.net", "netlify.app", "vercel.app", "vercel-dns.com",
    "pages.dev", "fly.dev", "surge.sh", "readthedocs.io", "myshopify.com", "zendesk.com", "ghost.io",
    "wpengine.com", "pantheonsite.io", "webflow.io", "bitbucket.io", "statuspage.io", "fastly.net",
)


def dangling_alias(host: str) -> str | None:
    """Return the missing name that host's CNAME chain ends at.

    Only a definite "no such name" counts. Timeouts and server errors say nothing.
    """
    try:
        dns.resolver.resolve(host + ".", "A", lifetime=6, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN as exc:
        end = exc.canonical_name.to_text(omit_final_dot=True).lower()
        return end if end != host.lower() else None
    except (dns.exception.DNSException, OSError):
        pass
    return None


def hosted_on(name: str) -> str | None:
    return next((s for s in _HOSTED if name == s or name.endswith("." + s)), None)


class Passive:
    name = "passive"

    def tools(self, settings: Settings) -> list[str]:
        return []

    def plan(self, ctx: Context) -> dict[str, Any]:
        hosts, _ = ctx.scope.filter(ctx.db.known_hosts(ctx.program.name))
        names = [h for h in hosts if ":" not in h and not h.replace(".", "").isdigit()]
        return {"services": None} | {f"dns:{k}": v for k, v in batches(names, 100).items()}

    def execute(self, ctx: Context, key: str, payload: Any) -> str | None:
        if payload is None:
            with ctx.db:
                for url, data in ctx.db.assets(ctx.seq, "service").items():
                    if ctx.scope.check(url):
                        self._certificate(ctx, url, data)
                        self._headers(ctx, url, data)
                        self._unclaimed(ctx, url, data)
            return None
        hosts = [h for h in payload if ctx.scope.check(h)]
        with ThreadPoolExecutor(max_workers=min(10, ctx.settings.limits.concurrency)) as pool:
            ends = list(pool.map(ctx.dangling or dangling_alias, hosts))
        with ctx.db:
            for host, end in zip(hosts, ends):
                if end:
                    self._dangling(ctx, host, clean(end, 253))
        return None

    @staticmethod
    def _add(ctx: Context, check: str, matcher: str, location: str, severity: str, kind: str, **data: Any) -> None:
        if severity not in ctx.settings.check.severities:
            return
        ctx.db.see_finding(ctx.seq, ctx.program.name, f"bountyflow-{check}", matcher, location, severity,
                           {"type": kind, "cwe": [], "reference": [], "extracted": [], **data})

    def _certificate(self, ctx: Context, url: str, data: dict[str, Any]) -> None:
        cert = data.get("cert") or {}
        try:
            end = datetime.fromisoformat(cert.get("not_after", "").replace("Z", "+00:00"))
        except ValueError:
            return
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        left = (end - datetime.now(timezone.utc)).total_seconds() / 86400
        if left > ctx.settings.passive.cert_days:
            return
        expired = left < 0
        day = f"{end:%Y-%m-%d}"
        # The date is part of the identity, so dismissing this one does not hide next year's.
        self._add(ctx, "certificate-expired" if expired else "certificate-expiring", day, url,
                  "low" if expired else "info", "tls",
                  name="TLS certificate has expired" if expired else "TLS certificate expires soon",
                  description=f"The certificate for {cert.get('subject_cn') or url} "
                              f"{'expired' if expired else 'expires'} on {day}.",
                  remediation="Renew the certificate and automate its renewal.",
                  cwe=["CWE-298"] if expired else [],
                  extracted=[f"valid until {day}", f"issued by {cert.get('issuer_cn') or 'unknown'}"])

    def _headers(self, ctx: Context, url: str, data: dict[str, Any]) -> None:
        headers, status = data.get("headers"), data.get("status")
        if headers is None or not isinstance(status, int) or not 200 <= status < 300 \
                or "html" not in (data.get("content_type") or "").lower():
            return
        policy = headers.get("content_security_policy", "").lower()
        missing = [label for label, present in (
            ("Strict-Transport-Security", "strict_transport_security" in headers or not url.startswith("https:")),
            ("Content-Security-Policy", bool(policy)),
            ("X-Content-Type-Options", "x_content_type_options" in headers),
            ("X-Frame-Options or CSP frame-ancestors", "x_frame_options" in headers or "frame-ancestors" in policy),
            ("Referrer-Policy", "referrer_policy" in headers),
        ) if not present]
        if missing:
            self._add(ctx, "missing-security-headers", "", url, "info", "http",
                      name="Security headers are missing", cwe=["CWE-693"], extracted=missing,
                      description="The start page does not send some recommended security headers. Many programs do not "
                                  "accept this without a demonstrated impact, so check the policy first.",
                      remediation="Add the listed headers with values that suit the application.")

    def _unclaimed(self, ctx: Context, url: str, data: dict[str, Any]) -> None:
        """A hosting service that answers 404 may no longer know the site."""
        if data.get("status") != 404:
            return
        for alias in data.get("cname") or []:
            service = hosted_on(alias)
            if service:
                self._add(ctx, "unclaimed-service", alias, url, "info", "http",
                          name="DNS points to a hosting service that answers 404",
                          description=f"This name is an alias of {alias} on {service}, which answered 404. The site may "
                                      "have been removed while the DNS record stayed. A 404 is often normal, so look at "
                                      "the page and the service's documentation. " + _DO_NOT_CLAIM,
                          remediation="Remove the DNS record if the site is no longer used.")
                return

    def _dangling(self, ctx: Context, host: str, end: str) -> None:
        service = hosted_on(end)
        self._add(ctx, "dangling-dns", end, host, "low", "dns",
                  name="DNS alias points to a name that does not exist", cwe=["CWE-350"],
                  description=f"{host} is an alias that ends at {end}, and that name does not exist"
                              f"{f'. It belonged to the hosting service {service}' if service else ''}. If someone else can "
                              "register the missing name, they could serve content under this host. " + _DO_NOT_CLAIM,
                  remediation="Remove the DNS record, or restore the resource it points to.",
                  extracted=[f"{host} CNAME ... {end}: NXDOMAIN"])


_DO_NOT_CLAIM = "Do not register or claim anything unless the program's policy allows it."
