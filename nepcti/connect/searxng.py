"""A search engine, through a self-hosted SearXNG rather than a paid API.

This is the honest partial answer to social media monitoring. Meta's API will
not permit searching pages by keyword for this purpose and X's is paid, so a
fake page is not findable directly. But most of them eventually point at a
domain, and a search engine finds the page that points there. The free search
APIs have closed: one is metered, another is being switched off, and a
self-hosted SearXNG is the only option with no quota and no expiry date
(COLLECTION.md section 7).

Shipped **disabled**, because it needs an instance. Without a base URL the
requirement reports uncovered, which is true: nothing is being searched.

What comes back is a title, a snippet and a URL, so this is a text source and
goes through the extraction pipeline rather than being trusted as structured
data. A result is a candidate for a person.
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


@register
class SearxngConnector(base.Connector):
    """Runs web searches through a self-hosted SearXNG instance."""
    id = "search"
    name = "Search engine (self-hosted SearXNG)"
    kind = "search"
    supports = frozenset({"keyword", "domain"})
    produces = frozenset({"url", "text_post"})
    # general discovery, and the honest partial for platforms this
    # tool cannot watch directly
    answers = frozenset({"text_mentions", "web_search"})
    requires = {"network": True, "credentials": ["base_url"]}
    risk = "low"
    risk_note = ("queries an instance the institution runs itself, so no "
                 "third party learns which brands are being watched")
    rate = {"per_minute": 20, "per_day": 5000}
    can_verify_empty = True

    # A term that certainly returns results anywhere. A real brand is not used
    # as a canary, because a canary runs on every empty answer and that would
    # tell the instance's logs which institution is being watched.
    CANARY = "wikipedia"

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 20.0))
        self.base_url = str(self.settings.get("base_url", "") or "").rstrip("/")

    def configured(self) -> bool:
        """Return True when the base URL of a SearXNG instance is set."""
        return bool(self.base_url)

    def _query(self, term: str):
        params = urllib.parse.urlencode({"q": term, "format": "json"})
        request = urllib.request.Request(
            f"{self.base_url}/search?{params}",
            headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                     "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(4 * 1024 * 1024)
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
        if not self.configured():
            return base.Health(
                base.NEEDS_CREDENTIALS,
                "needs the base URL of a SearXNG instance; the free search "
                "APIs are metered or being withdrawn")
        started = time.monotonic()
        results, error = self._query(self.CANARY)
        elapsed = int((time.monotonic() - started) * 1000)
        if results is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        if not results:
            return base.Health(
                base.DOWN,
                f"the canary {self.CANARY} returned nothing, so an empty "
                "answer cannot be told from a broken instance",
                latency_ms=elapsed)
        return base.Health(base.UP, f"{len(results)} results for the canary",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"search does not take {selector.type}")
        if not self.configured():
            return base.Result(
                base.NOT_COVERED,
                detail="no SearXNG instance is configured, so nothing is "
                       "being searched")

        self._pace()
        results, error = self._query(selector.value)
        if results is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)
        if not results:
            health = self.cached_health()
            if health.trusts_empty:
                return base.Result(base.EMPTY_VERIFIED)
            return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail)

        found = []
        for item in results[:50]:
            if not isinstance(item, dict):
                continue
            url = safety.remove_control(str(item.get("url", "")))[:500]
            if not url.startswith(("http://", "https://")):
                continue
            # The title and snippet are text, not structured data, so they go
            # to the extraction pipeline. Only what it recovers is kept.
            blob = " ".join(str(item.get(key, "")) for key in
                            ("title", "content"))[:2000]
            found.append(base.Observation(
                type="text_post",
                value=url,
                connector=self.id,
                selector=selector.value,
                source_ref=f"searxng:{item.get('engine', '')}"[:80],
                confidence=0.3,
                extra={
                    "text": blob,
                    "engine": safety.remove_control(
                        str(item.get("engine", "")))[:40],
                },
            ))
        if not found:
            return base.Result(base.EMPTY_VERIFIED,
                               detail="no usable results in the response")
        return base.Result(base.OK, found)
