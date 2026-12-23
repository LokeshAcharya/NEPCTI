"""Reddit, through two community archives with opposite strengths.

Reddit's own endpoints refuse scripted access. Tested 29 and 30 November 2026
from this machine, with a browser user agent:

```
GET www.reddit.com/search.json?q=esewa      http 403, an HTML wall of 190 KB
GET www.reddit.com/r/Nepal/new.json         http 403
GET www.reddit.com/search.rss?q=esewa       http 404
GET www.reddit.com/r/Nepal/new.rss          http 429
```

So the archives are the route, and the division of labour between them is the
**opposite** of what an external guide recommended, which is why it was
measured rather than taken on trust.

**Arctic Shift is near live and cannot search globally.** The newest post in
`r/Nepal` was 0.5 hours old, `r/NepalStock` 1.1 hours, and a keyword-scoped
search returned a hit 5.6 hours old. But `query` without a scope answers
`400` with `'query' query parameter requires one of: author, subreddit`, so a
brand sweep across all of Reddit is not available here. It also **refuses some
terms outright**: `nepal`, `bank` and `khata` each answered `422`
deterministically while `kathmandu`, `esewa` and `bank fraud` worked. A
collector that read `422` as "no mentions" would record the absence of exactly
the words this project cares about most, so it is a failure and never an empty
result.

**PullPush searches globally and is weeks behind.** Submissions and comments
are both reachable with no key, and on 29 November the newest global hit for
`esewa` was 11 October and for `nabil` 13 October: roughly seven weeks of lag,
stated here because a stale source silently treated as fresh would corrupt the
one metric this tool is judged on.

So: PullPush for the global brand sweep with its staleness declared, Arctic
Shift for near-live watching of named Nepali subreddits, merged by post id.

**Why Reddit at all, when the other global sources are a control arm.** This
is where Nepalis discuss Nepali banks. The probes that settled the mechanics
also surfaced, unprompted, a scam warning about a named local company in
`r/Nepal` and "Why is our bank information leaking so easily in Nepal?" in
`r/NepalSocial`. That is local signal, which is the test every source here has
to pass.
"""

from __future__ import annotations

import datetime as dt
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import settings as conf
from .. import source

ARCTIC = "https://arctic-shift.photon-reddit.com"
PULLPUSH = "https://api.pullpush.io"
ALLOWED_HOSTS = ("arctic-shift.photon-reddit.com", "api.pullpush.io")
MAX_BYTES = 4 * 1024 * 1024

# Measured, and carried in the code because a number in a document does not
# reach a reader of the code.
ARCTIC_LAG_HOURS = 6
PULLPUSH_LAG_DAYS = 49


def _get(url: str, timeout: float) -> tuple:
    """Returns (parsed, outcome, detail). Never raises on a hostile answer."""
    host = urllib.parse.urlsplit(url).hostname or ""
    if host not in ALLOWED_HOSTS:
        return None, source.FAILED, f"refusing a host this source does not own: {host}"
    request = urllib.request.Request(   # noqa: S310
        url, headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                      "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read(MAX_BYTES)
    except urllib.error.HTTPError as error:
        if error.code == 429:
            return None, source.RATE_LIMITED, "rate limited"
        if error.code == 422:
            # Deterministic on `nepal`, `bank` and `khata`. Reading this as an
            # empty result would record the absence of the words that matter
            # most, so it is a failure with the term named.
            return None, source.FAILED, "the archive refused this term (422)"
        if error.code == 400:
            return None, source.FAILED, "the archive rejected the query (400)"
        return None, source.FAILED, f"http {error.code}"
    except (urllib.error.URLError, OSError, ValueError) as error:
        return None, source.FAILED, str(error)[:120]
    try:
        body = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return None, source.FAILED, "the response was not JSON"
    return body, source.OK, ""


def _posts(body) -> list:
    """The rows, whichever archive answered."""
    if isinstance(body, dict):
        rows = body.get("data")
        return [row for row in (rows or []) if isinstance(row, dict)]
    if isinstance(body, list):
        return [row for row in body if isinstance(row, dict)]
    return []


def _item(row: dict, prefix: str) -> source.Item | None:
    """One post as an item, or None when the row carries no usable text."""
    text = " ".join(str(row.get(field) or "") for field in
                    ("title", "selftext", "body")).strip()
    if not text:
        return None
    created = row.get("created_utc")
    try:
        published = dt.datetime.fromtimestamp(
            float(created), dt.timezone.utc).isoformat(timespec="seconds")
    except (TypeError, ValueError, OSError):
        published = None
    ident = str(row.get("id") or "")
    subreddit = str(row.get("subreddit") or "")
    return source.Item(
        text=text,
        published_at=published,
        # The post id, prefixed by the archive that answered, so the same post
        # from both archives dedups on content rather than looking like two.
        ref=f"reddit/{subreddit}/{ident}" if ident else f"{prefix}/unknown",
        urls=tuple(u for u in (str(row.get("url") or ""),) if u.startswith("http")),
    )


class ArcticShift(source.Source):
    """Near live, and scoped: a subreddit or an author, never all of Reddit."""

    name = "reddit_live"
    canary = "Nepal"
    requires: dict = {}

    def __init__(self, settings: dict | None = None):
        self.settings = dict(settings or {})
        # Validated with a floor and a ceiling, like every other source: a
        # timeout of zero was accepted once and made every fetch fail while
        # reporting nothing about why.
        self.timeout = conf.number(self.settings, "timeout", 30.0, 1.0, 120.0)

    def health(self) -> source.Health:
        """Check the Arctic Shift Reddit archive with a known subreddit."""
        body, outcome, detail = _get(
            f"{ARCTIC}/api/posts/search?subreddit={urllib.parse.quote(self.canary)}"
            "&limit=1&sort=desc", self.timeout)
        if outcome != source.OK:
            return source.Health(source.DOWN, detail)
        rows = _posts(body)
        if not rows:
            return source.Health(
                source.DOWN,
                f"the canary subreddit {self.canary} returned nothing, so an"
                " empty answer cannot be told apart from a broken archive")
        return source.Health(source.UP, f"canary returned {len(rows)} posts")

    def fetch(self, target: str, marker: str = "") -> source.Result:
        """One subreddit, newest first, optionally narrowed by a term.

        `target` is `subreddit` or `subreddit:term`. The term is optional
        because watching a Nepali subreddit wholesale is useful on its own:
        the relevance gate drops what mentions no asset, before storage, so
        reading a local subreddit costs nothing but the fetch.

        `marker` is the newest post time already seen. Paging stops there,
        which is what makes this a watch rather than a repeated sweep.
        """
        started = time.monotonic()
        subreddit, _, term = target.partition(":")
        subreddit = subreddit.strip()
        if not subreddit:
            return source.Result(
                outcome=source.NOT_COVERED, items=[],
                detail="this archive cannot search without a subreddit or an"
                       " author, so a global brand sweep belongs to the other"
                       " one")
        # A window, always. Without one the archive searched a large
        # subreddit's whole history and answered 422 "Timeout. Maybe slow down
        # a bit" for r/Nepal (8 Dec 2026). A watch only needs what is recent.
        since = (marker or (dt.datetime.now(dt.timezone.utc)
                            - dt.timedelta(days=30)).isoformat(timespec="seconds"))
        query = {"subreddit": subreddit, "limit": "100", "sort": "desc",
                 "after": since[:19]}
        if term.strip():
            query["query"] = term.strip()
        body, outcome, detail = _get(
            f"{ARCTIC}/api/posts/search?" + urllib.parse.urlencode(query),
            self.timeout)
        ms = int((time.monotonic() - started) * 1000)
        if outcome != source.OK:
            return source.Result(outcome=outcome, items=[], detail=detail, ms=ms)

        rows = _posts(body)
        if not rows:
            # Only a source proven to be answering may claim a verified empty.
            health = self.health()
            return source.Result(
                outcome=(source.EMPTY_VERIFIED if health.state == source.UP
                         else source.EMPTY_UNVERIFIED),
                items=[], detail=health.detail, ms=ms)

        items = []
        for row in rows:
            item = _item(row, self.name)
            if item is None:
                continue
            if marker and item.published_at and item.published_at <= marker:
                break
            items.append(item)
        # The caller advances the checkpoint from the items, as the channel
        # path does: the newest publication time it has now seen.
        return source.Result(outcome=source.OK, items=items, detail="", ms=ms)


class PullPush(source.Source):
    """Global search across Reddit, and weeks behind.

    The staleness is declared rather than discovered: measured at roughly
    seven weeks on 29 November 2026. A stale source treated as fresh would
    corrupt the one metric this tool is judged on, so what this returns is
    history for a brand sweep and never evidence of what is happening now.
    """

    name = "reddit_archive"
    canary = "esewa"
    requires: dict = {}
    lag_days = PULLPUSH_LAG_DAYS

    def __init__(self, settings: dict | None = None):
        self.settings = dict(settings or {})
        self.timeout = conf.number(self.settings, "timeout", 45.0, 1.0, 180.0)

    def health(self) -> source.Health:
        """Check the PullPush Reddit archive with a known query."""
        body, outcome, detail = _get(
            f"{PULLPUSH}/reddit/search/submission/?q="
            f"{urllib.parse.quote(self.canary)}&size=1", self.timeout)
        if outcome != source.OK:
            return source.Health(source.DOWN, detail)
        rows = _posts(body)
        if not rows:
            return source.Health(
                source.DOWN,
                f"the canary term {self.canary} returned nothing, so an empty"
                " answer cannot be told apart from a broken archive")
        newest = rows[0].get("created_utc")
        note = f"canary returned {len(rows)} posts"
        try:
            age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromtimestamp(
                float(newest), dt.timezone.utc)).days
            note += f", newest {age} days old"
        except (TypeError, ValueError, OSError):
            pass
        return source.Health(source.UP, note)

    def fetch(self, target: str, marker: str = "") -> source.Result:
        """One term, across all of Reddit, submissions and comments."""
        started = time.monotonic()
        term = target.strip()
        if not term:
            return source.Result(outcome=source.NOT_COVERED, items=[],
                                 detail="a global sweep needs a term")
        items, failures = [], []
        for kind in ("submission", "comment"):
            body, outcome, detail = _get(
                f"{PULLPUSH}/reddit/search/{kind}/?q="
                f"{urllib.parse.quote(term)}&size=100&sort=desc", self.timeout)
            if outcome != source.OK:
                failures.append(f"{kind}: {detail}")
                continue
            for row in _posts(body):
                item = _item(row, self.name)
                if item is not None:
                    items.append(item)
        ms = int((time.monotonic() - started) * 1000)
        if failures and not items:
            return source.Result(outcome=source.FAILED, items=[],
                                 detail="; ".join(failures), ms=ms)
        if not items:
            health = self.health()
            return source.Result(
                outcome=(source.EMPTY_VERIFIED if health.state == source.UP
                         else source.EMPTY_UNVERIFIED),
                items=[], detail=health.detail, ms=ms)
        detail = ("; ".join(failures) if failures else
                  f"history only: this archive runs about {self.lag_days} days behind")
        return source.Result(outcome=source.OK, items=items, detail=detail, ms=ms)
