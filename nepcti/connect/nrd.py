"""Newly registered domains: the only source that detects at registration.

Every other source here waits for the attacker to do something. A certificate
is requested after a name is registered and often after the site is built, DNS
answers only once a record exists, and a scan happens only once somebody looks.
A newly-registered-domain list fires on the registration itself, which is the
earliest observable moment there is for a gTLD.

It is also where the attacks in this project actually landed. Of the seven
registered lookalikes found, one is `.com` and six are `.ph`, so all seven sit
in namespaces a daily gTLD list can cover and none in `.np`.

Which is the limit that has to be said out loud rather than left as a silence.
**These feeds are built from gTLD zone data and carry no `.np` at all.** A
Nepali institution watching only this source would see nothing and could read
that as safety. So an answer about a `.np` selector is `not_covered`, not an
empty, and discovery for `.np` stays generate-and-probe through DNS and
certificate transparency.

The whole-token rule applies at feed scale or not at all. Substring matching on
196 brand keywords produced 2,348 raw candidates from one week of this
project's own collection; against a daily feed of a hundred thousand names it
would produce noise and nothing else.
"""

from __future__ import annotations

import datetime as dt
import io
import time
import urllib.error
import urllib.request
import zipfile

from .. import safety
from . import base
from .registry import register

# The free daily list, which needs no registration and no approval wait. CZDS
# is the upgrade: per-TLD application, a few days for approval, and it returns
# full zone snapshots rather than a new-domain list, so the daily diff would
# be ours to compute.
DEFAULT_FEED = "https://www.whoisds.com/whois-database/newly-registered-domains"

# Namespaces these feeds are built from. Anything else is not covered, and
# saying so is the point.
NOT_IN_FEEDS = (".np", ".pk", ".bd", ".lk", ".bt", ".mv", ".af")

MAX_NAMES = 400_000


@register
class NrdConnector(base.Connector):
    """Matches brand keywords against a daily list of newly registered domains."""
    id = "nrd"
    name = "Newly registered domains (daily list)"
    kind = "feed"
    supports = frozenset({"keyword", "domain"})
    produces = frozenset({"hostname"})
    # a feed of names at the moment they are registered
    answers = frozenset({"lookalike_discovery", "registration_evidence"})
    requires = {"network": True, "credentials": ["feed_url"]}
    risk = "low"
    risk_note = ("fetches a public daily list; nothing is submitted and the "
                 "institution's brands are never sent anywhere")
    rate = {"per_minute": 2, "per_day": 48}
    can_verify_empty = True

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 60.0))
        self.feed_url = str(self.settings.get("feed_url", "") or "")
        self.local = str(self.settings.get("local_file", "") or "")
        self._names = None
        self._error = ""
        self._fetched_for = ""

    def configured(self) -> bool:
        """Return True when a feed URL or a local daily file is set."""
        return bool(self.feed_url or self.local)

    def _read_local(self):
        try:
            with open(self.local, "rb") as handle:
                return handle.read(64 * 1024 * 1024), ""
        except OSError as error:
            return None, str(error)[:160]

    def _candidates(self) -> list:
        """The address to fetch. whoisds.com publishes each day's list at a
        link holding the base64 of "YYYY-MM-DD.zip", so its landing page is
        turned into today's link, then yesterday's in case today's is not out
        yet. Any other address is used as given."""
        if "whoisds.com" not in self.feed_url or self.feed_url.rstrip("/").endswith("/nrd"):
            return [self.feed_url]
        import base64
        out = []
        for days in (0, 1):
            day = (dt.date.today() - dt.timedelta(days=days)).isoformat()
            code = base64.b64encode(f"{day}.zip".encode()).decode()
            out.append("https://www.whoisds.com//whois-database/"
                       f"newly-registered-domains/{code}/nrd")
        return out

    def _download(self):
        error = "no address"
        for url in self._candidates():
            raw, error = self._fetch(url)
            if raw and parse_feed(raw):
                return raw, ""
        return None, error

    def _fetch(self, url):
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                     "Accept": "application/zip, text/plain"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read(64 * 1024 * 1024), ""
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return None, "rate limited"
            return None, f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return None, str(exc)[:160]

    def names(self, force: bool = False):
        """Today's list, fetched once. One list serves every selector."""
        today = dt.date.today().isoformat()
        if self._names is not None and self._fetched_for == today and not force:
            return self._names, ""

        raw, error = self._read_local() if self.local else self._download()
        if raw is None:
            self._error = error
            return None, error

        self._names = parse_feed(raw)
        self._fetched_for = today
        if not self._names:
            return None, "the list was fetched but held no usable names"
        return self._names, ""

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        if not self.configured():
            return base.Health(
                base.NEEDS_CREDENTIALS,
                "needs a feed URL or a local daily file; the free list needs "
                "no registration but its address has to be given")
        started = time.monotonic()
        names, error = self.names()
        elapsed = int((time.monotonic() - started) * 1000)
        if names is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        # A daily list is never legitimately tiny: tens of thousands of names
        # are registered every day.
        if len(names) < 1000:
            return base.Health(
                base.DOWN,
                f"only {len(names)} names in today's list, which is too few to "
                "be a real day, so an empty answer cannot be believed",
                latency_ms=elapsed)
        return base.Health(base.UP, f"{len(names)} names in today's list",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"nrd does not take {selector.type}")

        wanted = selector.value.strip().lower().rstrip(".")
        if not wanted:
            return base.Result(base.FAILED, detail="empty selector")

        # Said out loud rather than returned as an empty. A Nepali institution
        # watching only this source would otherwise read a silence as safety.
        if wanted.endswith(NOT_IN_FEEDS):
            suffix = next(s for s in NOT_IN_FEEDS if wanted.endswith(s))
            return base.Result(
                base.NOT_COVERED,
                detail=f"newly-registered-domain feeds are built from gTLD "
                       f"zone data and carry no {suffix}, so registration-time "
                       f"detection is not available for this namespace")

        if not self.configured():
            return base.Result(
                base.NOT_COVERED,
                detail="no newly-registered-domain feed is configured, so "
                       "nothing is being watched at registration time")

        self._pace()
        names, error = self.names()
        if names is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)

        today = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        found = []
        for host in names:
            if not _matches(host, wanted, selector.type):
                continue
            found.append(base.Observation(
                type="hostname",
                value=host,
                connector=self.id,
                selector=selector.value,
                # Registered today, which is the whole value of this source.
                first_seen=today,
                source_ref="nrd:daily",
                confidence=0.6,
                extra={"registered": today, "registration_source": "nrd",
                       "seen_in": "today's newly registered domain list"},
            ))
            if len(found) >= 500:
                break

        if not found:
            health = self.cached_health()
            if health.trusts_empty:
                return base.Result(
                    base.EMPTY_VERIFIED,
                    detail=f"no match for {selector.value} in "
                           f"{len(names)} names registered today")
            return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail)
        return base.Result(base.OK, found)


def parse_feed(raw: bytes) -> list:
    """One hostname per line, from a zip or a plain list.

    Bounded, and every name is validated before it is kept. A feed is a large
    file from a third party and is the least trustworthy bulk input the tool
    takes.
    """
    body = raw
    if raw[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as bundle:
                names = [name for name in bundle.namelist()
                         if not name.endswith("/")]
                if not names:
                    return []
                with bundle.open(names[0]) as handle:
                    body = handle.read(64 * 1024 * 1024)
        except (zipfile.BadZipFile, OSError, ValueError):
            return []

    out, seen = [], set()
    for line in body.decode("utf-8", errors="replace").splitlines():
        if len(out) >= MAX_NAMES:
            break
        host = line.strip().lower().rstrip(".")
        if not host or host.startswith("#"):
            continue
        # Refuse rather than clean: a control character in a feed line is
        # anomalous and stripping it would produce a name that passes every
        # later check.
        if host != safety.remove_control(host):
            continue
        if not safety.is_valid_hostname(host) or host in seen:
            continue
        seen.add(host)
        out.append(host)
    return out


def _matches(host: str, wanted: str, selector_type: str) -> bool:
    """Whole tokens only. Substrings at feed scale are noise and nothing else."""
    if selector_type == "domain":
        return host == wanted or host.endswith("." + wanted)
    labels = set(host.replace("-", ".").split("."))
    return wanted in labels
