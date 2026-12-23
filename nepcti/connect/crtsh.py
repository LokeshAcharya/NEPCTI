"""Certificate transparency through crt.sh.

The primary source for Nepal. Certificate transparency covers .com.np properly
where registration feeds do not: a crt.sh query for nabilbank.com.np returns
records reaching back to 2009, while .np publishes no zone file, no RDAP and no
port 43 WHOIS (COLLECTION.md section 1).

The canary exists because crt.sh returns an empty list both when nothing matches
and when it is overloaded. During the research for this tool, an attempt to
reconstruct manual query counts had to be abandoned when 136 of 157 queries came
back as unverifiable empties, and the same ambiguity appeared again while the
collection research was being written.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import safety
from . import base
from .registry import register

ENDPOINT = "https://crt.sh/"


@register
class CrtShConnector(base.Connector):
    """Searches certificate transparency logs through crt.sh for certificates naming a brand."""
    id = "crtsh"
    name = "Certificate Transparency (crt.sh)"
    kind = "cert"
    supports = frozenset({"domain", "keyword"})
    produces = frozenset({"certificate", "hostname"})
    # certificates name hosts nobody registered a domain for, which
    # is the only route to a platform-hosted lookalike
    answers = frozenset({"certificate_evidence", "lookalike_discovery"})
    requires = {"network": True}
    risk = "low"
    risk_note = "a public read-only index; nothing is submitted"
    # crt.sh is a shared free service. Slow is the polite setting.
    rate = {"per_minute": 20, "per_day": 5000}
    can_verify_empty = True

    # A brand that certainly holds certificates. If this returns nothing the
    # service is not answering, whatever it says about anything else.
    CANARY = "esewa.com.np"

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 45.0))
        self.canary = self.settings.get("canary", self.CANARY)

    def _fetch(self, term: str):
        """Return (records, error). A None record list means the call failed."""
        query = urllib.parse.urlencode({"q": term, "output": "json"})
        request = urllib.request.Request(
            f"{ENDPOINT}?{query}",
            # A generic client name. The institution being researched is not
            # named to an outside service.
            headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                     "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                if response.status == 429:
                    return None, "rate limited"
                raw = response.read(8 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return None, "rate limited"
            return None, f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return None, str(exc)[:120]

        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            # crt.sh serves an HTML error page under load. That is precisely the
            # case the canary exists to catch, so it is a failure and never an
            # empty result.
            return None, "the response was not JSON, which crt.sh does under load"
        if not isinstance(body, list):
            return None, "unexpected response shape"
        return body, ""

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        started = time.monotonic()
        records, error = self._fetch(self.canary)
        elapsed = int((time.monotonic() - started) * 1000)
        if records is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        if not records:
            return base.Health(
                base.DOWN,
                f"the canary {self.canary} returned nothing, so an empty answer "
                "cannot be told apart from an overloaded service",
                latency_ms=elapsed,
            )
        return base.Health(base.UP, f"canary returned {len(records)} records",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"crtsh does not take {selector.type}")
        self._pace()
        term = selector.value
        if selector.type == "keyword":
            # The wildcards are kept and the reason recorded here is corrected.
            # Tested 30 November 2026: `q=nabil`, `q=%nabil%` and
            # `identity=%nabil%` return the same 149 rows, 46 of them with the
            # word somewhere other than the start, so **crt.sh substring
            # matches on its own** and the earlier note that it "matches whole
            # tokens, so a bare keyword misses typosquats" was wrong. The real
            # gap is the platform wildcard: a site under `*.vercel.app` holds
            # no certificate bearing the brand, which is why `q=connectips`
            # returns two rows. `COLLECTION.md` §14.1.
            term = f"%.{term}%" if "." in term else f"%{term}%"

        records, error = self._fetch(term)
        if records is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)

        if not records:
            # Only a source proven to be answering may claim a verified empty.
            health = self.cached_health()
            if health.trusts_empty:
                return base.Result(base.EMPTY_VERIFIED, queries=2)
            return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail, queries=2)

        found, seen = [], set()
        for record in records[:5000]:
            if not isinstance(record, dict):
                continue
            # name_value holds newline-separated subject alternative names.
            names = str(record.get("name_value", "")).split("\n")
            for name in names:
                raw = name.strip()
                host = raw.lower().rstrip(".")
                # Do not clean and accept. A control character inside a subject
                # alternative name is anomalous, and stripping it would turn
                # "\x07evil.com" into a name that passes every later check.
                # Sanitise at the output, refuse at the input.
                if host != safety.remove_control(host):
                    continue
                if not host or host in seen:
                    continue
                seen.add(host)
                wildcard = host.startswith("*.")
                if wildcard:
                    host = host[2:]
                if not safety.is_valid_hostname(host):
                    continue
                found.append(base.Observation(
                    type="hostname",
                    value=host,
                    connector=self.id,
                    selector=selector.value,
                    # not_before is the earliest observable date for a .np name,
                    # since no registration date is obtainable for that namespace.
                    first_seen=str(record.get("not_before", ""))[:19],
                    source_ref=f"crtsh:{record.get('id', '')}",
                    confidence=0.9,
                    extra={"issuer": str(record.get("issuer_name", ""))[:200],
                           "wildcard": wildcard},
                ))
        if not found:
            return base.Result(base.EMPTY_VERIFIED, detail="no usable names in the records")
        return base.Result(base.OK, found)
