"""Credential exposure for the institution's own mail domains.

Shipped **disabled**, and that is the honest state rather than a limitation
worked around. Have I Been Pwned's domain search needs a paid Core subscription
and verification of domain control, and its terms forbid searching for third
parties. A bank that holds a subscription supplies its own key; without one the
requirement reports `uncovered`, which is true.

The invariant that matters here is structural rather than promised. This
connector **cannot** persist a credential, because it never receives one: the
domain search returns the local parts and breach names for a domain you own,
and what is emitted is a count, a breach name and a date. There is no code path
that writes a secret, which is why the rule is an invariant and not an
assurance (DESIGN.md §4.2, and the ethics note in COLLECTION.md §2.7).

A breach corpus is never substituted for this. Holding other people's
credentials needs a lawful basis this project does not have, and Nepal's
Individual Privacy Act 2018 is cited in the research for exactly that reason.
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

ENDPOINT = "https://haveibeenpwned.com/api/v3"


@register
class HibpDomainConnector(base.Connector):
    """Checks a verified domain for exposed credentials with a paid Have I Been Pwned key."""
    id = "hibp_domain"
    name = "Credential exposure (Have I Been Pwned, domain search)"
    kind = "breach"
    supports = frozenset({"domain"})
    produces = frozenset({"email_domain"})
    # the only source here for staff credentials in a breach
    answers = frozenset({"credential_exposure"})
    requires = {"network": True, "credentials": ["api_key"]}
    risk = "medium"
    risk_note = ("asks a third party about addresses at a domain the "
                 "institution owns; their terms forbid asking about anyone "
                 "else's domain, and no credential is ever received or stored")
    rate = {"per_minute": 10, "per_day": 1000}
    can_verify_empty = True

    # Never emitted, whatever the API returns. Named so minimise drops them
    # even if a future change let one through.
    NEVER_EMITTED = ("credential", "password", "local_parts", "aliases")

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 20.0))

    def _get(self, path: str):
        key = str(self.settings.get("api_key", ""))
        if not key:
            return None, "no api key"
        request = urllib.request.Request(
            f"{ENDPOINT}{path}",
            headers={"hibp-api-key": key,
                     "User-Agent": "nepcti/0.1 (threat intelligence research)",
                     "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return None, "rate limited"
            if exc.code == 401:
                return None, "the api key was refused"
            if exc.code == 403:
                return None, "this domain is not verified on the account"
            if exc.code == 404:
                return {}, ""
            return None, f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return None, str(exc)[:120]
        try:
            return json.loads(raw.decode("utf-8", errors="replace")), ""
        except ValueError:
            return None, "the response was not JSON"

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        if not self.configured():
            return base.Health(
                base.NEEDS_CREDENTIALS,
                "needs a paid Have I Been Pwned Core key and a verified "
                "domain; the requirement reports uncovered without one")
        started = time.monotonic()
        body, error = self._get("/subscription/status")
        elapsed = int((time.monotonic() - started) * 1000)
        if body is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        return base.Health(base.UP,
                           f"subscription {body.get('SubscriptionName', 'active')}",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"hibp_domain does not take {selector.type}")
        if not self.configured():
            return base.Result(
                base.NOT_COVERED,
                detail="no Have I Been Pwned key is configured, so credential "
                       "exposure cannot be checked by this route")

        domain = selector.value.strip().lower().rstrip(".")
        if not safety.is_valid_hostname(domain):
            return base.Result(base.FAILED, detail="not a usable domain")

        self._pace()
        body, error = self._get(f"/breacheddomain/{urllib.parse.quote(domain)}")
        if body is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=error)

        # The response maps a local part to the breaches it appeared in. The
        # local parts are the one thing that must not survive this function,
        # so only their number and the breach names leave it.
        accounts = len(body) if isinstance(body, dict) else 0
        breaches = sorted({
            safety.remove_control(str(name))[:80]
            for names in (body.values() if isinstance(body, dict) else [])
            for name in (names or [])
        })
        if not accounts:
            return base.Result(base.EMPTY_VERIFIED,
                               detail="no address at this domain appears in a "
                                      "known breach")

        return base.Result(base.OK, [base.Observation(
            type="email_domain",
            value=domain,
            connector=self.id,
            selector=selector.value,
            source_ref="hibp:breacheddomain",
            confidence=0.9,
            extra={
                "exposed_accounts": accounts,
                "breaches": ", ".join(breaches[:10]),
                "breach_count": len(breaches),
                # Stated rather than implied. No address and no secret was
                # kept, and there is no code path here that could keep one.
                "minimised_note": "addresses and credentials are not stored",
            },
        )], detail=f"{accounts} addresses at {domain} appear in "
                   f"{len(breaches)} breaches")
