"""Ransomware leak-site posts through RansomLook, which needs no key.

RansomLook (ransomlook.io) is an open-source tracker that reads the ransomware
groups' onion leak sites and republishes the posts. Its `/api/recent/<n>`
endpoint is keyless; tested 8 December 2026, the latest 500 posts covered one
week, so a daily run misses nothing. The full export needs a key and is not
used. No onion service is contacted by this tool.

Only the fact of a listing is kept: the victim's name, the group and the date.
The post's description and any screenshot are somebody's stolen data.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from .. import safety, text as text_module
from . import base
from .registry import register

ENDPOINT = "https://www.ransomlook.io/api/recent/%d"
WINDOW = 500
ATTRIBUTION = "data from ransomlook.io"


@register
class RansomLookConnector(base.Connector):
    """Searches recent ransomware leak-site posts listed by RansomLook."""
    id = "ransomlook"
    name = "Ransomware leak sites (RansomLook)"
    kind = "leak"
    supports = frozenset({"keyword", "domain"})
    produces = frozenset({"leak_mention"})
    answers = frozenset({"leak_mentions"})
    requires = {"network": True}
    risk = "low"
    risk_note = ("a public read-only API that republishes leak-site posts; no "
                 "onion service is contacted and nothing is submitted")
    # One request per run; every brand is matched against that cached list.
    rate = {"per_minute": 600, "per_day": 20000}
    can_verify_empty = True

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 60.0))
        self._recent = None

    def recent(self, force: bool = False):
        """The latest posts, fetched once per run and reused for every brand."""
        if self._recent is not None and not force:
            return self._recent, ""
        request = urllib.request.Request(
            ENDPOINT % WINDOW,
            headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                     "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(16 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            return None, "rate limited" if exc.code == 429 else f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return None, str(exc)[:120]
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return None, "the response was not JSON"
        if not isinstance(body, list):
            return None, "the response was not a list of posts"
        self._recent = [post for post in body if isinstance(post, dict)]
        return self._recent, ""

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        started = time.monotonic()
        posts, error = self.recent(force=True)
        elapsed = int((time.monotonic() - started) * 1000)
        if posts is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        if not posts:
            return base.Health(
                base.DOWN, "the recent list came back empty, which it never is",
                latency_ms=elapsed)
        return base.Health(base.UP, f"{len(posts)} recent posts",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"ransomlook does not take {selector.type}")
        posts, error = self.recent()
        if posts is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)
        wanted = selector.value.strip().lower()
        if selector.type == "domain":
            wanted = wanted.split(".")[0]
        if len(wanted) < 3:
            return base.Result(base.FAILED, detail="selector too short to match")

        found = []
        for post in posts:
            victim = safety.remove_control(str(post.get("post_title", "")))[:200]
            about = f"{victim} {post.get('description', '')} {post.get('link', '')}"
            if not victim or not text_module.mentions(about, {wanted: selector.value}):
                continue
            found.append(base.Observation(
                type="leak_mention", value=victim, connector=self.id,
                selector=selector.value,
                first_seen=str(post.get("discovered", ""))[:19],
                source_ref=f"ransomlook:{post.get('group_name', '')}"[:200],
                confidence=0.5,
                extra={"group": safety.remove_control(
                           str(post.get("group_name", "")))[:80],
                       "attribution": ATTRIBUTION,
                       "page_content": ""},
            ))
            if len(found) >= 50:
                break
        if found:
            return base.Result(base.OK, found,
                               detail=f"{len(found)} matched, {ATTRIBUTION}")
        return base.Result(base.EMPTY_VERIFIED,
                           detail=f"no match in {len(posts)} recent posts, "
                                  f"{ATTRIBUTION}")
