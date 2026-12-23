"""OpenPhish, kept for the negative result rather than for detection.

This source found nothing in this project and that is why it stays. The
research measured **0 matches against 79 Nepali official domains, and none of
the six confirmed hosts appeared in it or in PhishTank.** That is a finding
about global feeds and Nepal rather than a failure of the feed, and it is the
evidence behind the whole argument that Nepal has no supplier of this
intelligence.

A source kept for its negative result has to be run honestly or the negative
means nothing. So it is fetched, parsed, matched with the same whole-token rule
as everything else, and an empty answer is reported as a verified empty only
when the feed was actually retrieved and held entries.

The community feed is a plain URL list of roughly three hundred entries. Do not
expect detection from it.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request

from .. import safety
from . import base
from .registry import register

FEED = "https://openphish.com/feed.txt"
MAX_URLS = 20_000


@register
class OpenPhishConnector(base.Connector):
    """Matches brand keywords against the OpenPhish community feed of known phishing URLs."""
    id = "openphish"
    name = "Known phishing URLs (OpenPhish community feed)"
    kind = "feed"
    supports = frozenset({"keyword", "domain"})
    produces = frozenset({"hostname"})
    # somebody else's verdict. It discovers nothing itself, and the
    # project's own headline result is that it held none of the six
    # confirmed hosts
    answers = frozenset({"reputation"})
    requires = {"network": True}
    risk = "low"
    risk_note = "fetches a public list; nothing is submitted"
    rate = {"per_minute": 2, "per_day": 48}
    can_verify_empty = True

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 45.0))
        self.feed_url = str(self.settings.get("feed_url", FEED))
        self._hosts = None
        self._error = ""

    def hosts(self, force: bool = False):
        """The feed's hostnames, fetched once. One list serves every selector."""
        if self._hosts is not None and not force:
            return self._hosts, ""
        request = urllib.request.Request(
            self.feed_url,
            headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                     "Accept": "text/plain"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(8 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return None, "rate limited"
            return None, f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return None, str(exc)[:120]

        self._hosts = parse_feed(raw)
        if not self._hosts:
            return None, "the feed was fetched but held no usable hostnames"
        return self._hosts, ""

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        started = time.monotonic()
        hosts, error = self.hosts(force=True)
        elapsed = int((time.monotonic() - started) * 1000)
        if hosts is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        # The community feed is never legitimately empty.
        if len(hosts) < 20:
            return base.Health(
                base.DOWN,
                f"only {len(hosts)} hostnames in the feed, too few to be a "
                "real one, so an empty answer cannot be believed",
                latency_ms=elapsed)
        return base.Health(base.UP, f"{len(hosts)} hostnames in the feed",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(
                base.FAILED, detail=f"openphish does not take {selector.type}")
        wanted = selector.value.strip().lower().rstrip(".")
        if not wanted:
            return base.Result(base.FAILED, detail="empty selector")

        self._pace()
        hosts, error = self.hosts()
        if hosts is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)

        found = []
        for host, first_seen in hosts.items():
            if not _matches(host, wanted, selector.type):
                continue
            found.append(base.Observation(
                type="hostname",
                value=host,
                connector=self.id,
                selector=selector.value,
                first_seen=first_seen,
                source_ref="openphish:feed",
                # Already judged phishing by someone else, which corroborates
                # but does not substitute for this institution's analyst.
                confidence=0.85,
                extra={"on_global_feed": True},
            ))
            if len(found) >= 200:
                break

        if not found:
            health = self.cached_health()
            if health.trusts_empty:
                # The honest negative result, and the one worth recording.
                return base.Result(
                    base.EMPTY_VERIFIED,
                    detail=f"{selector.value} is not among {len(hosts)} "
                           f"hostnames on the global feed")
            return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail)
        return base.Result(base.OK, found)


def parse_feed(raw: bytes) -> dict:
    """Hostnames from a plain URL list, with the query strings left behind."""
    out: dict = {}
    for line in raw.decode("utf-8", errors="replace").splitlines()[:MAX_URLS]:
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        host = url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
        host = host.split("@")[-1].split(":")[0].strip().lower().rstrip(".")
        if host != safety.remove_control(host):
            continue
        if not host or not safety.is_valid_hostname(host):
            continue
        out.setdefault(host, "")
    return out


def _matches(host: str, wanted: str, selector_type: str) -> bool:
    if selector_type == "domain":
        return host == wanted or host.endswith("." + wanted)
    return wanted in set(host.replace("-", ".").split("."))
