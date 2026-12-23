"""Reddit, one subreddit at a time, through the near-live Arctic Shift archive.

The subreddits are named in the institution's question file, under a
`channels` selector, so what is read is decided by the bank and not by this
tool. No account and no key: the archive is public.
"""

from __future__ import annotations

from ..prose import source as prose_source
from ..prose.sources import reddit as reddit_source
from . import base, textposts
from .registry import register


@register
class RedditConnector(base.Connector):
    """Reads public subreddit posts and extracts hostnames from them."""
    id = "reddit"
    name = "Reddit (public subreddits)"
    kind = "chat"
    supports = frozenset({"subreddit"})
    produces = frozenset({"text_post", "hostname"})
    answers = frozenset({"text_mentions"})
    requires = {"network": True}
    risk = "low"
    risk_note = ("reads public posts through a public archive; no account is "
                 "used, nothing is posted, and no post text or author is stored")
    rate = {"per_minute": 10, "per_day": 2000}
    can_verify_empty = True

    def __init__(self, settings=None):
        super().__init__(settings)
        self._archive = reddit_source.ArcticShift(self.settings)

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        state = self._archive.health()
        if state.state == prose_source.UP:
            return base.Health(base.UP, state.detail)
        return base.Health(base.DOWN, state.detail)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"reddit does not take {selector.type}")
        self._pace()
        result = self._archive.fetch(selector.value)
        if result.outcome == prose_source.RATE_LIMITED:
            return base.Result(base.RATE_LIMITED, detail=result.detail)
        if result.outcome not in (prose_source.OK, prose_source.EMPTY_VERIFIED,
                                  prose_source.EMPTY_UNVERIFIED):
            return base.Result(base.FAILED, detail=result.detail or result.outcome)

        posts = ((item.text, item.ref, item.published_at) for item in result.items)
        found, refused, relevant = textposts.observations(
            self.id, selector.value, posts, textposts.brand_words(self.settings))
        read = len(result.items)
        detail = (f"r/{selector.value}: {read} posts read, {relevant} name an "
                  f"institution" + (f", {refused} refused" if refused else ""))
        if found:
            return base.Result(base.OK, found, detail=detail)
        if result.outcome == prose_source.EMPTY_UNVERIFIED:
            return base.Result(base.EMPTY_UNVERIFIED, detail=result.detail)
        return base.Result(base.EMPTY_VERIFIED, detail=detail)
