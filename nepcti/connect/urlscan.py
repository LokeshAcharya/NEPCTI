"""urlscan.io, searched and never submitted.

It produced three of the four confirmed phishing hosts in this project, which
makes it the highest-yielding single source here, and it covers `.com.np`
properly where registration data does not.

**Lookup only. Nothing is ever submitted.** Submitting a URL to urlscan makes
it public, and a URL found while investigating a Nepali bank's customers can
carry a victim's session or details in its query string. The research behind
this tool took that position and recorded 21 of its own 578 collected URLs as
having kept a query string, which it reports as a failure of its own
minimisation. So this connector reads the search index and the query string is
dropped on the way in.

The paging gotcha is real and is handled: the free Search API returns no
`has_more` flag, so the only way to know a result set has ended is to page
until a short page comes back.

**What changed since the 2026 run, measured rather than assumed.** The research
queried `task.url:*keyword*`, and that form is now refused outright:

    http 403  "Regular Expressions and leading wildcard searches are ..."

A trailing wildcard is still allowed, so `page.domain:keyword*` works and
still finds things, including one host this project had never seen. But a
leading wildcard is what catches a brand in the *middle* of a name, as in
`login-connectips-sample.netlify.app`, and those are no longer reachable here without
a paid key.

So this connector is honest about covering less than it used to: it searches
brand-prefix names, reports in its detail that infix names are out of reach,
and the generate-and-probe arm through the variant generator and DNS is what
covers the rest. An operator with a key gets the wider search by supplying it.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import safety
from . import base
from .registry import register

ENDPOINT = "https://urlscan.io/api/v1/search/"
PAGE_SIZE = 100


@register
class UrlscanConnector(base.Connector):
    """Searches pages that others have scanned on urlscan.io for a brand keyword."""
    id = "urlscan"
    name = "Scanned pages (urlscan.io search)"
    kind = "scan"
    supports = frozenset({"keyword", "domain"})
    produces = frozenset({"hostname"})
    # a scan index, which finds a live imitation and says what it
    # resolved to at the time
    answers = frozenset({"dns_evidence", "lookalike_discovery"})
    requires = {"network": True}
    risk = "low"
    risk_note = ("searches a public index; nothing is ever submitted, because "
                 "submitting a URL makes it public and a URL found while "
                 "investigating may carry a victim's details")
    rate = {"per_minute": 10, "per_day": 1000}
    can_verify_empty = True

    # A brand that certainly has scanned pages. If this returns nothing the
    # service is not answering, whatever it says about anything else.
    CANARY = "esewa.com.np"

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 45.0))
        self.lookback_days = int(self.settings.get("lookback_days", 7))
        self.token = str(self.settings.get("api_key", "") or "")

    def _fetch(self, query: str, offset_after: str = ""):
        params = {"q": query, "size": PAGE_SIZE}
        if offset_after:
            params["search_after"] = offset_after
        headers = {"User-Agent": "nepcti/0.1 (threat intelligence research)",
                   "Accept": "application/json"}
        if self.token:
            headers["API-Key"] = self.token
        request = urllib.request.Request(
            f"{ENDPOINT}?{urllib.parse.urlencode(params)}", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(16 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return None, "rate limited"
            return None, f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return None, str(exc)[:120]
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return None, "the response was not JSON"
        results = body.get("results") if isinstance(body, dict) else None
        if not isinstance(results, list):
            return None, "unexpected response shape"
        return results, ""

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        started = time.monotonic()
        results, error = self._fetch(f"page.domain:{self.CANARY}")
        elapsed = int((time.monotonic() - started) * 1000)
        if results is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        if not results:
            return base.Health(
                base.DOWN,
                f"the canary {self.CANARY} returned nothing, so an empty "
                "answer cannot be told from a throttled service",
                latency_ms=elapsed)
        return base.Health(base.UP, f"canary returned {len(results)} scans",
                           latency_ms=elapsed)

    # A leading wildcard is refused on the free tier, so a brand in the middle
    # of a name is only reachable with a key.
    INFIX_NOTE = ("the free tier refuses leading wildcards, so a brand in the "
                  "middle of a name is not reachable here; the variant "
                  "generator and DNS cover those")

    def _query_for(self, selector) -> str:
        if selector.type == "domain":
            return f"page.domain:{selector.value}"
        window = f" AND date:>now-{self.lookback_days}d" \
            if self.lookback_days else ""
        if self.token:
            # A key permits the wider search the 2026 run used.
            return f"task.url:*{selector.value}*{window}"
        return f"page.domain:{selector.value}*{window}"

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"urlscan does not take {selector.type}")
        self._pace()

        query = self._query_for(selector)
        results, error = self._fetch(query)
        if results is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)

        # There is no has_more flag, so the end of a result set is a short
        # page and nothing else.
        pages, collected = 1, list(results)
        while len(results) == PAGE_SIZE and pages < 5:
            cursor = results[-1].get("sort")
            if not cursor:
                break
            self._pace()
            results, error = self._fetch(
                query, offset_after=",".join(str(part) for part in cursor))
            if results is None:
                break
            collected.extend(results)
            pages += 1

        found, seen = [], set()
        for record in collected[:5000]:
            if not isinstance(record, dict):
                continue
            page = record.get("page") or {}
            host = str(page.get("domain", "")).strip().lower().rstrip(".")
            if host != safety.remove_control(host):
                continue
            if not host or host in seen or not safety.is_valid_hostname(host):
                continue
            seen.add(host)
            found.append(base.Observation(
                type="hostname",
                value=host,
                connector=self.id,
                selector=selector.value,
                first_seen=str(record.get("task", {}).get("time", ""))[:19],
                source_ref=f"urlscan:{record.get('_id', '')}"[:120],
                confidence=0.7,
                extra={
                    "page_title": safety.remove_control(
                        str(page.get("title", "")))[:200],
                    "ip": str(page.get("ip", ""))[:64],
                    "asn": str(page.get("asn", ""))[:32],
                    "server": str(page.get("server", ""))[:80],
                    # Named so minimise drops it. A victim's details ride in
                    # the query string, and this project reported 21 of its own
                    # collected URLs as having kept one.
                    "query_string": _query_of(str(record.get("task", {})
                                                  .get("url", ""))),
                },
            ))

        partial = (selector.type == "keyword" and not self.token)
        note = f"; {self.INFIX_NOTE}" if partial else ""

        if not found:
            health = self.cached_health()
            if health.trusts_empty:
                # Not a clean zero when the search could not reach infix
                # names: the source answered, but it was asked less.
                if partial:
                    return base.Result(
                        base.EMPTY_UNVERIFIED,
                        detail=f"no brand-prefix match{note}",
                        queries=pages + 1)
                return base.Result(base.EMPTY_VERIFIED, queries=pages + 1)
            return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail,
                               queries=pages + 1)
        return base.Result(base.OK, found, queries=pages,
                           detail=f"{pages} pages read{note}")


def _query_of(url: str) -> str:
    return url.split("?", 1)[1][:300] if "?" in url else ""
