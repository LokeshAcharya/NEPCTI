"""Finding onion pages that name us, through the OnionLand search engine.

This fills the gap COLLECTION.md section 6.1 names: onion addresses have no
directory, so a crawler is only as good as its seed list, and seed lists go
stale (tested 8 December 2026: 7 of 14 well-known forum addresses from
deepdarkCTI were unreachable, and 5 more were on Ahmia's blacklist). Ahmia's
own search now needs JavaScript; OnionLand answers a plain request.

A result is kept only when its title or description names the brand that was
searched for, which drops the marketplace advertisements OnionLand puts at the
top of every query. An onion on Ahmia's blacklist is dropped before anything is
recorded. Nothing on the onion service itself is contacted: only the search
engine is asked, so the brand being searched for is visible to OnionLand.
"""

from __future__ import annotations

import html
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import text as text_module
from . import base
from .registry import register

ENDPOINT = "https://onionlandsearchengine.net/search?"
BLOCK = re.compile(r'class="result-block"(.*?)(?=class="result-block"|$)', re.S)
TITLE = re.compile(r'<div class="title">.*?<a[^>]*>(.*?)</a>', re.S)
DESC = re.compile(r'<div class="desc">(.*?)</div>', re.S)
ONION = re.compile(r"(?:https?://)?([a-z2-7]{56}\.onion)(/[^\s\"'<]*)?")


# Onion mirrors of news organisations and archives. They mention people and
# places named like our brands ("Nabil", "Laxmi") and are never a threat.
NEWS_MIRRORS = ("bbcnews", "bbcweb", "dwnews", "nytimes", "propub", "archivep",
                "archiveiya", "theguardian", "voanews", "rferl", "jvarch")


def _clean(fragment: str) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def results(page: str) -> list:
    """(onion host, path, title, description) for each result on a page."""
    out = []
    for block in BLOCK.findall(page):
        link = ONION.search(block)
        if not link:
            continue
        title = TITLE.search(block)
        desc = DESC.search(block)
        out.append((link.group(1), link.group(2) or "/",
                    _clean(title.group(1)) if title else "",
                    _clean(desc.group(1)) if desc else ""))
    return out


@register
class OnionSearchConnector(base.Connector):
    """Searches the OnionLand onion search engine for pages naming a brand."""
    id = "onionsearch"
    name = "Onion search engine (OnionLand)"
    kind = "darkweb"
    supports = frozenset({"keyword"})
    produces = frozenset({"text_post"})
    answers = frozenset({"darkweb_mentions"})
    requires = {"network": True}
    risk = "medium"
    risk_note = ("asks a clear-web search engine about onion pages; the brand "
                 "searched for is visible to it; no onion service is contacted, "
                 "blacklisted onions are dropped, and no page is stored")
    rate = {"per_minute": 6, "per_day": 400}
    can_verify_empty = True
    CANARY = "bitcoin"

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 40.0))
        self.blacklist_path = str(self.settings.get(
            "blacklist", "data/suppression/ahmia.bin"))

    def _search(self, term: str):
        url = ENDPOINT + urllib.parse.urlencode({"q": term})
        request = urllib.request.Request(url, headers={
            "User-Agent": "Mozilla/5.0 (nepcti threat intelligence research)",
            "Accept": "text/html"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read(4 * 1024 * 1024).decode("utf-8", "replace"), ""
        except urllib.error.HTTPError as exc:
            return None, "rate limited" if exc.code == 429 else f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return None, str(exc)[:120]

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        started = time.monotonic()
        page, error = self._search(self.CANARY)
        elapsed = int((time.monotonic() - started) * 1000)
        if page is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        if not results(page):
            return base.Health(base.DOWN, "the canary search returned no results, "
                               "so the page shape may have changed", latency_ms=elapsed)
        return base.Health(base.UP, "search answers", latency_ms=elapsed)

    def _blacklist(self):
        try:
            from ..prose import onions
            listing = onions.Blacklist(self.blacklist_path)
            return listing if listing.ready else None
        except Exception:                               # noqa: BLE001
            return None

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"onionsearch does not take {selector.type}")
        term = selector.value.strip()
        if len(term) < 4:
            # Short keywords match unrelated words on every page.
            return base.Result(base.NOT_COVERED, detail="keyword too short to search")
        self._pace()
        page, error = self._search(term)
        if page is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)
        blacklist = self._blacklist()
        found, dropped, seen = [], 0, set()
        for host, path, title, desc in results(page):
            if blacklist is not None and blacklist.banned(host):
                dropped += 1
                continue
            if host.startswith(NEWS_MIRRORS):
                continue
            if not text_module.mentions(f"{title} {desc}", {term.lower(): term}):
                continue
            ref = f"http://{host}{path}"[:200]
            if ref in seen:
                continue
            seen.add(ref)
            found.append(base.Observation(
                type="text_post", value=ref, connector=self.id,
                selector=selector.value, source_ref=ref, confidence=0.3,
                extra={"title": title[:160], "brands": term,
                       "message_body": desc}))
        detail = (f"{len(found)} onion pages name '{term}'"
                  + (f", {dropped} blacklisted dropped" if dropped else ""))
        if found:
            return base.Result(base.OK, found, detail=detail)
        return base.Result(base.EMPTY_VERIFIED, detail=detail)
