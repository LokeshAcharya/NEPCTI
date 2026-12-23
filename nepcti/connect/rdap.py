"""Registration dates by RDAP, for the half of the portfolio that has them.

Of 81 official domains, 30 sit on .com, .org or a brand TLD and are served by
RDAP; the other 51 sit under .np and are not served at all (COLLECTION.md
section 1). The split falls along sector lines: commercial banks mostly hold
.com, microfinance institutions mostly hold .com.np, so the better-resourced
sector is again the one reachable by a standards-based protocol.

The bootstrap registry is single-label only, so "com.np" could never appear in
it. A .np or .ph name therefore returns not_covered rather than an empty: no
registration date is obtainable by this route, which is a different statement
from "this name has no registration".
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from .. import safety
from . import base
from .registry import register

BOOTSTRAP = "https://data.iana.org/rdap/dns.json"


@register
class RdapConnector(base.Connector):
    """Looks up domain registration dates through RDAP."""
    id = "rdap"
    name = "Registration data (RDAP)"
    kind = "registration"
    supports = frozenset({"domain"})
    produces = frozenset({"hostname"})
    # registration dates for the gTLD half of the asset list
    answers = frozenset({"registration_evidence"})
    requires = {"network": True}
    risk = "low"
    risk_note = "a public registration lookup; nothing is submitted"
    rate = {"per_minute": 30, "per_day": 10000}
    can_verify_empty = True

    # IANA-reserved and certainly registered. A real institution is not named
    # to an outside service just to prove the service is up.
    CANARY = "example.com"

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 20.0))
        self._bootstrap = None
        self._bootstrap_error = ""

    def _get(self, url: str):
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                     "Accept": "application/rdap+json, application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return None, "rate limited"
            if exc.code == 404:
                return None, "not found"
            return None, f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return None, str(exc)[:120]
        try:
            return json.loads(raw.decode("utf-8", errors="replace")), ""
        except ValueError:
            return None, "the response was not JSON"

    def _services(self):
        """The TLD to RDAP base map, fetched once per process."""
        if self._bootstrap is not None:
            return self._bootstrap
        body, error = self._get(BOOTSTRAP)
        if body is None:
            self._bootstrap_error = error
            return None
        table = {}
        for entry in body.get("services", []):
            if len(entry) != 2:
                continue
            tlds, bases = entry
            base_url = next((str(url) for url in bases
                             if str(url).startswith("https://")), "")
            if not base_url:
                continue
            for tld in tlds:
                table[str(tld).lower()] = base_url.rstrip("/")
        self._bootstrap = table
        return table

    def base_for(self, host: str) -> str:
        """The RDAP base serving this name, or empty if none does."""
        table = self._services()
        if not table:
            return ""
        # The registry holds single labels only, so only the last one can match.
        label = host.rstrip(".").rsplit(".", 1)[-1].lower()
        return table.get(label, "")

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        started = time.monotonic()
        table = self._services()
        elapsed = int((time.monotonic() - started) * 1000)
        if not table:
            return base.Health(base.DOWN,
                               self._bootstrap_error or "the bootstrap was empty",
                               latency_ms=elapsed)
        canary_base = self.base_for(self.CANARY)
        if not canary_base:
            return base.Health(base.DOWN, "the bootstrap carries no entry for com",
                               latency_ms=elapsed)
        body, error = self._get(f"{canary_base}/domain/{self.CANARY}")
        elapsed = int((time.monotonic() - started) * 1000)
        if body is None:
            return base.Health(base.DOWN, f"the canary failed: {error}",
                               latency_ms=elapsed)
        if not registration_date(body):
            return base.Health(base.DOWN,
                               "the canary returned no registration event",
                               latency_ms=elapsed)
        return base.Health(base.UP, f"{len(table)} TLDs served, canary answered",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"rdap does not take {selector.type}")
        host = selector.value.strip().rstrip(".").lower()
        if not safety.is_valid_hostname(host):
            return base.Result(base.FAILED, detail="not a usable name")

        service = self.base_for(host)
        if not service:
            if self._bootstrap is None:
                return base.Result(base.FAILED,
                                   detail=self._bootstrap_error or "no bootstrap")
            label = host.rsplit(".", 1)[-1]
            return base.Result(
                base.NOT_COVERED,
                detail=f"no RDAP service is published for .{label}, so no "
                       "registration date is obtainable by this route")

        self._pace()
        body, error = self._get(f"{service}/domain/{host}")
        if body is None:
            if error == "not found":
                # The service answered and does not hold the name.
                return base.Result(base.EMPTY_VERIFIED,
                                   detail="the registry has no such domain")
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)

        registered = registration_date(body)
        if not registered:
            return base.Result(base.EMPTY_VERIFIED,
                               detail="the record carries no registration event")

        extra = {"registered": registered, "registration_source": "rdap"}
        expires = event_date(body, "expiration")
        if expires:
            extra["expires"] = expires
        return base.Result(base.OK, [base.Observation(
            type="hostname",
            value=host,
            connector=self.id,
            selector=selector.value,
            first_seen=registered,
            source_ref=f"rdap:{service}",
            confidence=0.95,
            extra=extra,
        )])


def event_date(body: dict, action: str) -> str:
    """Return the date of a given RDAP event, such as registration, or an empty string."""
    for event in body.get("events", []) or []:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction", "")).lower() == action:
            return safety.remove_control(str(event.get("eventDate", "")))[:32]
    return ""


def registration_date(body: dict) -> str:
    """Return the registration date from an RDAP answer."""
    return event_date(body, "registration")
