"""Fake banking applications, which is where South Asia actually gets hurt.

Google Play has no official free search API, so this needs a scraper, and the
scraper is **not a dependency of this tool**. It is imported if the operator
installed it and reported as missing otherwise, for a reason worth stating in
the code rather than only in a document: a PyPI package named
`google-play-store` was flagged malicious, being a copy of a legitimate scraper
with added telemetry that exfiltrated the hostname, the IP and the scraped app
id (COLLECTION.md section 2.9).

So the package name and version are pinned here, nothing is installed
automatically, and the connector reports what it needs rather than reaching for
whatever is available under a similar name.

Third-party APK indexes are where fake banking apps actually circulate, and
they are future work: without an API each one is a bespoke scraper that breaks.
What this does is the part that can be done properly, which is Play itself,
matched on title, developer and a package id near the official one.

A developer name is a company name, so it goes through the same fuzzy entity
matching as a leak-site victim and produces a candidate for an analyst.
"""

from __future__ import annotations

import time

from .. import safety
from . import base
from .registry import register

# Pinned deliberately. Anything resembling this name that is not exactly this
# is not installed by this tool and must not be substituted.
REQUIRED_PACKAGE = "google-play-scraper"
KNOWN_MALICIOUS = ("google-play-store",)


@register
class AppStoreConnector(base.Connector):
    """Searches Google Play for apps that use a protected brand name."""
    id = "appstore"
    name = "Application stores (Google Play)"
    kind = "app"
    supports = frozenset({"keyword", "package"})
    produces = frozenset({"app_package"})
    # a store listing is the only place a fake package shows up
    answers = frozenset({"app_listings"})
    requires = {"network": True, "package": REQUIRED_PACKAGE}
    risk = "medium"
    risk_note = ("needs a third-party scraper that this tool does not install; "
                 f"a package imitating it ({KNOWN_MALICIOUS[0]}) was flagged "
                 "malicious, so the name and version are pinned")
    rate = {"per_minute": 10, "per_day": 500}
    can_verify_empty = True

    CANARY = "bank"

    def __init__(self, settings=None):
        super().__init__(settings)
        self._scraper = None
        self._import_error = ""

    def _load(self):
        """Import the scraper if it is installed. Never install it."""
        if self._scraper is not None or self._import_error:
            return self._scraper
        try:
            from google_play_scraper import search as play_search
        except ImportError as exc:
            self._import_error = (
                f"{REQUIRED_PACKAGE} is not installed. Install exactly that "
                f"name and pin its version; do not install "
                f"{KNOWN_MALICIOUS[0]}, which imitates it and was flagged "
                f"malicious ({exc})")
            return None
        self._scraper = play_search
        return self._scraper

    def configured(self) -> bool:
        """Return True when a working Google Play scraper library is installed."""
        return self._load() is not None

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        if not self.configured():
            return base.Health(base.NEEDS_CREDENTIALS, self._import_error)
        started = time.monotonic()
        try:
            results = self._scraper(self.CANARY, n_hits=5, lang="en",
                                    country="np")
        except Exception as error:                      # noqa: BLE001
            return base.Health(
                base.DOWN, f"{type(error).__name__}: {error}"[:160],
                latency_ms=int((time.monotonic() - started) * 1000))
        elapsed = int((time.monotonic() - started) * 1000)
        if not results:
            return base.Health(
                base.DOWN,
                f"the canary '{self.CANARY}' returned nothing, so an empty "
                "answer cannot be told from a blocked scraper",
                latency_ms=elapsed)
        return base.Health(base.UP, f"{len(results)} results for the canary",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"appstore does not take {selector.type}")
        if not self.configured():
            return base.Result(base.NOT_COVERED, detail=self._import_error)

        self._pace()
        try:
            results = self._scraper(selector.value, n_hits=20, lang="en",
                                    country="np")
        except Exception as error:                      # noqa: BLE001
            return base.Result(base.FAILED,
                               detail=f"{type(error).__name__}: {error}"[:200])

        found = []
        for item in (results or [])[:20]:
            if not isinstance(item, dict):
                continue
            package = safety.remove_control(str(item.get("appId", "")))[:200]
            if not package or "." not in package:
                continue
            found.append(base.Observation(
                type="app_package",
                value=package.lower(),
                connector=self.id,
                selector=selector.value,
                source_ref="play",
                # An app carrying a brand in its title is a candidate and not
                # a conclusion: the institution's own app matches too.
                confidence=0.4,
                extra={
                    "title": safety.remove_control(
                        str(item.get("title", "")))[:200],
                    "developer": safety.remove_control(
                        str(item.get("developer", "")))[:200],
                    "installs": str(item.get("installs", ""))[:40],
                    "score": str(item.get("score", ""))[:8],
                },
            ))
        if not found:
            health = self.cached_health()
            if health.trusts_empty:
                return base.Result(base.EMPTY_VERIFIED)
            return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail)
        return base.Result(base.OK, found)
