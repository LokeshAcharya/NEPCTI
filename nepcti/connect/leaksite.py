"""Ransomware leak sites, through a published API rather than by crawling Tor.

The part of the dark web that needs no account. Every major ransomware group
runs a public site listing its victims, and they want it read. Monitoring those
listings is standard practice and ethically clean: it is reading what criminals
published. Crawling onion services directly would mean seed lists, a Tor
daemon, classifiers and upkeep, for findings this API already carries
(COLLECTION.md section 2.8).

The value for a Nepali bank is mostly indirect and that is the point. A bank's
core banking supplier, card processor or telecommunications provider appearing
on a leak site is the earliest warning the bank will get of its own exposure,
and it arrives days before anything reaches the bank's own network.

Two things make this different from every other connector here.

A victim is a **company name**, not an identifier, so this is the first source
that cannot be canonicalised. Matching goes through fuzzy entity resolution and
produces a candidate for an analyst. A leak-site match can never become an
indicator on its own: the cost of being wrong is telling a bank it was breached
when it was not.

And the data carries an **attribution obligation**. ransomware.live requires
attribution on any dashboard or report built from it, so the attribution is
emitted with the observation rather than left in a document nobody reads.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from .. import safety, text as text_module
from . import base
from .registry import register

# The host and the paths, corrected 30 November 2026. The old
# `api.ransomware.live/v2` answers **404 with 28 KB of HTML** on every route
# while this project's documents described the connector as working, which is
# the reason `health()` below exists at all. The API moved to
# `api-pro.ransomware.live`, documented by a Swagger spec, and the name reads
# like a paid tier but is not one: the key is free from `ransomware.live/my`
# at 60 requests a minute and 500,000 a month, which is far above this tool's
# volume. The key moves from optional to required, and a connector without one
# answers `needs_credentials` rather than pretending.
#
# `/csirt/{country}` is why this matters for Nepal. The old route returned a
# global recent list that had to be filtered in the hope that Nepal appeared
# in it; this one asks the question directly.
ENDPOINT = "https://api-pro.ransomware.live"
# Corrected 11 Dec 2026 against the API's own swagger.json: /csirt/{country}
# lists CERT contacts, not victims, and /recentvictims does not exist.
RECENT_PATH = "/victims/recent"
SEARCH_PATH = "/victims/search?q=%s"
ATTRIBUTION = "data from ransomware.live"

# Required by the terms on anything built from this source.
ATTRIBUTION_NOTICE = (
    "Leak-site data from ransomware.live. Attribution is required by their "
    "terms on any dashboard or report that uses it, and commercial use needs "
    "their explicit authorisation."
)


@register
class LeakSiteConnector(base.Connector):
    """Searches ransomware leak-site listings through the ransomware.live API."""
    id = "leaksite"
    name = "Ransomware leak sites (ransomware.live)"
    kind = "leak"
    supports = frozenset({"keyword", "domain"})
    produces = frozenset({"leak_mention"})
    # victim listings, which is a different question from whether a
    # name imitates ours
    answers = frozenset({"leak_mentions"})
    # The free key from ransomware.live/my. Declared so the registry stops
    # calling this source ready when every request it makes will be refused.
    requires = {"network": True, "credentials": ["api_key"]}
    risk = "low"
    risk_note = ("a published read-only API; no onion service is contacted and "
                 "nothing is submitted. Attribution to ransomware.live is "
                 "required on anything built from it")
    # One request a minute per endpoint without a key, which is the tier this
    # ships on. A key raises it, and the operator supplies their own.
    rate = {"per_minute": 3, "per_day": 1000}
    can_verify_empty = True

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 30.0))
        # credentials.example.json names the key `api_key`; `token` is the
        # older name and still read so an existing setup keeps working.
        self.token = str(self.settings.get("api_key")
                         or self.settings.get("token", "") or "")
        self._recent = None

    def _get(self, path: str, retried: bool = False):
        """GET through http.client, which keeps the header name as written.

        urllib sends "X-api-key", and the API accepts only "X-API-KEY": tested
        11 Dec 2026, the same valid key was refused in any other spelling.
        """
        import http.client
        import urllib.parse as up

        parts = up.urlsplit(ENDPOINT)
        conn = http.client.HTTPSConnection(parts.hostname, timeout=self.timeout)
        try:
            conn.putrequest("GET", path)
            conn.putheader("User-Agent", "nepcti/0.1 (threat intelligence research)")
            conn.putheader("Accept", "application/json")
            if self.token:
                conn.putheader("X-API-KEY", self.token)
            conn.endheaders()
            response = conn.getresponse()
            raw = response.read(8 * 1024 * 1024)
            status = response.status
        except (OSError, http.client.HTTPException, ValueError) as exc:
            return None, str(exc)[:120]
        finally:
            conn.close()
        if status == 429:
            return None, "rate limited"
        if status == 403:
            # Tested 11 Dec 2026: a key that /validate accepts is refused on
            # alternate requests a few seconds apart, so a 403 here is treated
            # as a rate limit and retried once after a pause.
            if not retried:
                import time as _time
                _time.sleep(20)
                return self._get(path, retried=True)
            return None, "rate limited"
        if status != 200:
            return None, f"http {status}"
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return None, "the response was not JSON"
        if isinstance(body, dict):
            for key in ("results", "victims", "data"):
                if isinstance(body.get(key), list):
                    return body[key], ""
        return body, ""

    def recent(self, force: bool = False):
        """The recent victim list, fetched once per run.

        One list serves every selector. Asking per brand would spend the whole
        minute-rate on a single run and tell us nothing more.
        """
        if self._recent is not None and not force:
            return self._recent, ""
        body, error = self._get(RECENT_PATH)
        if body is None:
            return None, error
        if not isinstance(body, list):
            return None, "unexpected response shape"
        self._recent = body
        return body, ""

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        if not self.configured():
            return base.Health(
                base.NEEDS_CREDENTIALS,
                "no ransomware.live key is set, so the API refuses every "
                "request; get a free key at ransomware.live/my")
        started = time.monotonic()
        body, error = self.recent(force=True)
        elapsed = int((time.monotonic() - started) * 1000)
        if body is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        if not body:
            # The recent list is never legitimately empty: groups post daily.
            return base.Health(
                base.DOWN,
                "the recent victim list came back empty, which it is not, so "
                "an empty answer cannot be told from a broken one",
                latency_ms=elapsed)
        return base.Health(base.UP, f"{len(body)} recent posts, {ATTRIBUTION}",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"leaksite does not take {selector.type}")
        if not self.configured():
            return base.Result(
                base.NOT_COVERED,
                detail="no ransomware.live key is set; get a free one at "
                       "ransomware.live/my and put it in credentials.json")
        wanted = selector.value.strip().lower()
        if not wanted:
            return base.Result(base.FAILED, detail="empty selector")
        if selector.type == "domain":
            wanted = wanted.split(".")[0]
        self._pace()
        # The API searches every listing it holds, by victim name and
        # website, so a brand is checked against the whole history rather
        # than the latest 100. The whole-word check below still applies.
        import urllib.parse
        posts, error = self._get(SEARCH_PATH % urllib.parse.quote(wanted))
        if posts is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)
        if not isinstance(posts, list):
            return base.Result(base.FAILED, detail="the search did not return a list")

        found = []
        for post in posts[:500]:
            if not isinstance(post, dict):
                continue
            # /victims/search answers with the older names (post_title,
            # group_name, published); /victims/recent with the newer ones.
            victim = safety.remove_control(str(
                post.get("victim") or post.get("post_title") or ""))[:200]
            group = str(post.get("group") or post.get("group_name") or "")
            if not victim:
                continue
            # Whole words, not a substring. A selector of "nic" matched
            # "Technical Industries Inc", which is the same mistake as a short
            # brand matching inside a longer unrelated word. The text module
            # already matches a form against the words a text contains, so it
            # does the matching here too rather than a third hand-written
            # version of it.
            # The description is read for matching and never stored: it is
            # how "Laxmi Capital Market Limited" is found behind the listing
            # "laxmicapital.com.np".
            about = f"{victim} {post.get('website', '')} {post.get('description', '')}"
            if not text_module.mentions(about, {wanted: selector.value}):
                continue
            found.append(base.Observation(
                type="leak_mention",
                value=victim,
                connector=self.id,
                selector=selector.value,
                first_seen=str(post.get("attackdate") or post.get("published")
                               or post.get("discovered") or "")[:19],
                source_ref=f"ransomware.live:{group}",
                # Deliberately not high. A name appearing in a victim list is a
                # candidate for a person, never a conclusion.
                confidence=0.5,
                extra={
                    "group": safety.remove_control(group)[:80],
                    "country": safety.remove_control(
                        str(post.get("country", "")))[:8],
                    "activity": safety.remove_control(
                        str(post.get("activity", "")))[:80],
                    "attribution": ATTRIBUTION,
                    # The post body and any screenshot are somebody's stolen
                    # data. Only the fact of the listing is kept.
                    "page_content": "",
                },
            ))
            if len(found) >= 50:
                break

        if not found:
            health = self.cached_health()
            if health.trusts_empty:
                return base.Result(base.EMPTY_VERIFIED,
                                   detail=f"no match in {len(posts)} recent "
                                          f"posts, {ATTRIBUTION}")
            return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail)
        return base.Result(base.OK, found,
                           detail=f"{len(found)} matched, {ATTRIBUTION}")


def candidates(conn, posts, matcher) -> list:
    """Victim names that might be an institution on the asset register.

    `matcher` is assets.match_entity, passed in so this module does not reach
    back into the asset register itself. Every result is a candidate for an
    analyst: a company name is not an identifier, and announcing a breach that
    did not happen is worse than missing one that did.
    """
    out = []
    for post in posts:
        victim = str(post.get("victim", "")).strip()
        if not victim:
            continue
        for hit in matcher(conn, victim):
            out.append({
                "victim": victim,
                "group": str(post.get("group", ""))[:80],
                "attackdate": str(post.get("attackdate", ""))[:19],
                "country": str(post.get("country", ""))[:8],
                "institution": hit["institution"],
                "asset": hit["asset"],
                "score": hit["score"],
                "strength": hit["strength"],
                "ambiguous": hit["ambiguous"],
                "attribution": ATTRIBUTION,
                "kind": "candidate",
            })
    out.sort(key=lambda item: -item["score"])
    return out
