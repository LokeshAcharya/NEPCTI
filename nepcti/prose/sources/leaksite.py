"""Ransomware leak sites, through ransomware.live's published API.

This is the part of the dark web that needs no Tor and no account beyond a free
key: groups publish victim lists because they want them read, so monitoring
those listings is reading what criminals published rather than crawling hidden
services. `COLLECTION.md` §11.6 prices the alternative.

**This connector exists because its predecessor broke silently.** The earlier
one requested `api.ransomware.live/v2/recentvictims`, which answers **404 with
28 KB of HTML** and did so for an unknown period while the project's documents
described the source as working. The API moved to `api-pro.ransomware.live`
and now requires a key, free from `ransomware.live/my`, at 60 requests a
minute and 500,000 a month.

So shape is asserted here harder than anywhere else. The spec documents
twenty-four endpoints and **no response schemas**, so field names are tried
from a list of aliases and a record that yields no victim name is a failure
with the reason attached, never an empty result.

A victim is a company name, not an identifier, so what this produces is a
**candidate for an analyst**: the cost of being wrong is telling a bank it was
breached when it was not.
"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import settings as conf
from .. import source

BASE = "https://api-pro.ransomware.live"
ALLOWED_HOST = "api-pro.ransomware.live"
MAX_BYTES = 8 * 1024 * 1024
ATTRIBUTION = "data from ransomware.live, attribution required"

# The spec documents no response schema, so every field is tried from a list.
# Order matters: the documented name first.
VICTIM_KEYS = ("victim", "post_title", "name", "title", "company")
GROUP_KEYS = ("group", "group_name", "gang")
PUBLISHED_KEYS = ("attackdate", "published", "date", "created")
DISCOVERED_KEYS = ("discovered", "discovered_at", "first_seen")
COUNTRY_KEYS = ("country", "country_code")
SECTOR_KEYS = ("sector", "activity", "industry")


def first(record: dict, keys) -> str:
    """Return the first non-empty text value among the given keys."""
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


class LeakSite(source.Source):
    """Ransomware leak-site listings from ransomware.live, filtered to Nepal."""
    name = "leaksite"
    # A country with listings, so an empty answer for Nepal can be told apart
    # from a broken key.
    canary = "US"
    requires = {"network": True, "credentials": ["ransomware_live"]}

    def __init__(self, settings: dict | None = None):
        self.settings = settings or {}
        self.token = conf.text(self.settings, "token", "")
        self.timeout = conf.number(self.settings, "timeout", 25.0, 1.0, 120.0)
        # The published limit is 60 a minute, so one second is the floor.
        self.delay = conf.number(self.settings, "delay", 1.1, 1.0, 60.0)
        self._last = 0.0

    # --- transport ---------------------------------------------------------

    def _get(self, path: str) -> tuple:
        if not self.token:
            return None, "needs_credentials", 0
        url = BASE + path
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or parts.hostname != ALLOWED_HOST:
            return None, "refused scheme or host", 0
        gap = self.delay - (time.monotonic() - self._last)
        if gap > 0:
            time.sleep(gap)
        request = urllib.request.Request(   # noqa: S310
            url, headers={"User-Agent": "chatter/0.1 (research)",
                          "Accept": "application/json",
                          "X-API-KEY": self.token})
        started = time.monotonic()
        try:
            with urllib.request.urlopen(   # noqa: S310
                    request, timeout=self.timeout) as response:
                raw = response.read(MAX_BYTES)
                ctype = response.headers.get("Content-Type", "")
            ms = int((time.monotonic() - started) * 1000)
            # The predecessor's failure: a body that is not JSON is not an
            # empty result, whatever the status line said.
            if "json" not in ctype.lower():
                return None, "content-type %r, not json" % ctype[:40], ms
            return json.loads(raw.decode("utf-8", "replace")), "", ms
        except urllib.error.HTTPError as exc:
            return None, "http %d" % exc.code, \
                int((time.monotonic() - started) * 1000)
        except (urllib.error.URLError, http.client.HTTPException, OSError,
                socket.timeout, ssl.SSLError, ValueError) as exc:
            return None, type(exc).__name__, \
                int((time.monotonic() - started) * 1000)
        finally:
            self._last = time.monotonic()

    # --- contract ----------------------------------------------------------

    def health(self) -> source.Health:
        """Check the key and the service with a country known to have listings."""
        if not self.token:
            return source.Health(
                source.UNKNOWN,
                "no key configured; get a free one at ransomware.live/my")
        parsed, err, _ms = self._get("/csirt/" + self.canary)
        if err:
            return source.Health(source.DOWN, err)
        try:
            records = self.check_shape(parsed)
        except source.ShapeError as exc:
            return source.Health(source.DOWN, str(exc))
        if not records:
            return source.Health(source.DOWN, "canary country returned none")
        return source.Health(source.UP, "canary returned %d victims, %s"
                             % (len(records), ATTRIBUTION))

    def check_shape(self, parsed):
        """Returns the records, or raises with what was wrong."""
        if parsed is None:
            raise source.ShapeError("no body")
        records = parsed
        if isinstance(parsed, dict):
            for key in ("data", "victims", "results", "items"):
                if isinstance(parsed.get(key), list):
                    records = parsed[key]
                    break
            else:
                raise source.ShapeError(
                    "object with no list under data, victims, results or "
                    "items; keys were %s" % sorted(parsed)[:8])
        if not isinstance(records, list):
            raise source.ShapeError("body is %s, not a list"
                                    % type(records).__name__)
        for record in records[:5]:
            if not isinstance(record, dict):
                raise source.ShapeError("record is %s, not an object"
                                        % type(record).__name__)
            if not first(record, VICTIM_KEYS):
                raise source.ShapeError(
                    "no victim name in a record; keys were %s"
                    % sorted(record)[:10])
        return records

    def fetch(self, target: str, marker: str = "") -> source.Result:
        """Victims for one ISO country code."""
        code = (target or "").strip().upper()
        if len(code) != 2 or not code.isalpha():
            return source.Result(source.FAILED,
                                 detail="not an ISO 3166-1 alpha-2 code")
        parsed, err, ms = self._get("/csirt/" + code)
        if err == "needs_credentials":
            return source.Result(source.NOT_COVERED,
                                 detail="no key configured", ms=ms)
        if err:
            if "429" in err:
                return source.Result(source.RATE_LIMITED, detail=err, ms=ms)
            return source.Result(source.FAILED, detail=err, ms=ms)
        try:
            records = self.check_shape(parsed)
        except source.ShapeError as exc:
            return source.Result(source.FAILED, detail=str(exc), ms=ms)
        if not records:
            return source.Result(source.EMPTY_VERIFIED,
                                 detail="no victims listed for " + code, ms=ms)
        items = tuple(self.to_item(record, code) for record in records)
        return source.Result(source.OK, items=items, ms=ms,
                             detail="%d victims, %s" % (len(items),
                                                        ATTRIBUTION))

    def to_item(self, record: dict, code: str) -> source.Item:
        """A victim listing as text, carrying both of the source's clocks."""
        victim = first(record, VICTIM_KEYS)
        group = first(record, GROUP_KEYS)
        sector = first(record, SECTOR_KEYS)
        text = " ".join(p for p in (victim, sector) if p)
        return source.Item(
            text=text,
            published_at=first(record, PUBLISHED_KEYS) or None,
            ref="ransomware.live/%s/%s" % (code, group or "unknown"),
            # The source's own clock, declared on Item rather than attached.
            source_seen_at=first(record, DISCOVERED_KEYS) or None,
            victim=victim,
            group=group,
        )
