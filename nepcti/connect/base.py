"""The connector contract: one interface for every source.

A connector answers two questions. What did you find for this selector, and is
your silence real. The second one has no equivalent in the tools surveyed in
RESEARCH.md: OpenCTI documents no health check, IntelOwl validates configuration
rather than source liveness, and phishing_catcher trusts its feed.

It is here because of a measured failure. crt.sh returns an empty list both when
no certificate exists and when it is overloaded, and an attempt during the
research to reconstruct manual query counts had to be abandoned when 136 of 157
queries came back as unverifiable empties. An unverified empty is not a zero.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

# Query outcomes. The two kinds of empty are the reason this enumeration exists.
OK = "ok"
EMPTY_VERIFIED = "empty_verified"
EMPTY_UNVERIFIED = "empty_unverified"
RATE_LIMITED = "rate_limited"
FAILED = "failed"
# Not a failure and not an empty: the source cannot answer for this namespace
# at all, as RDAP cannot for .np or .ph. Calling that an empty would report
# "we looked and found no registration", which is a different and false claim.
# It is the absent-is-not-missing rule of DESIGN.md section 5, at the source.
NOT_COVERED = "not_covered"
STATUSES = (OK, EMPTY_VERIFIED, EMPTY_UNVERIFIED, RATE_LIMITED, FAILED,
            NOT_COVERED)

# Health outcomes.
UP = "up"
DOWN = "down"
UNKNOWN = "unknown"
NEEDS_CREDENTIALS = "needs_credentials"

SELECTOR_TYPES = {"domain", "keyword", "package", "person", "netblock", "text",
                  # Named in a question file's `channels` selector.
                  "telegram_channel", "subreddit", "onion"}
# The capability vocabulary lives in `nepcti/capability.py` because both ends
# of the binding need it and the requirement loader must be able to run before
# this registry exists. A connector declares `answers` from that list; a
# requirement declares `needs` from the same list. See D1 there.
from ..capability import NAMES as CAPABILITY_NAMES  # noqa: E402

OBSERVATION_TYPES = {"hostname", "url", "ip", "certificate", "email_domain",
                     "app_package", "leak_mention", "text_post", "dns_record"}


@dataclass(frozen=True)
class Selector:
    """One concrete thing to look for."""
    type: str
    value: str
    asset_id: str = ""
    generator: str = ""

    def __post_init__(self):
        if self.type not in SELECTOR_TYPES:
            raise ValueError(f"unknown selector type: {self.type}")


@dataclass
class Observation:
    """One normalised finding. Provenance is not optional."""
    type: str
    value: str
    connector: str = ""
    selector: str = ""
    first_seen: str = ""
    observed_at: str = ""
    source_ref: str = ""
    confidence: float = 0.5
    minimised: list = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.type not in OBSERVATION_TYPES:
            raise ValueError(f"unknown observation type: {self.type}")
        if not self.observed_at:
            self.observed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Health:
    """Whether this source is answering, and whether its silence can be trusted.

    A connector that cannot prove its emptiness returns UNKNOWN. A run then
    records partial coverage rather than a clean zero, which is the whole point.
    """
    status: str = UNKNOWN
    detail: str = ""
    checked_at: str = ""
    latency_ms: int = 0

    def __post_init__(self):
        if not self.checked_at:
            self.checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    @property
    def state(self) -> str:
        """Alias for `status`.

        A seam from bringing the two halves together: this half named the
        field `status` and the prose arm named it `state`, so a reader moving
        between them tripped and so did a test. Both names work now, and
        neither half had to have its tested code rewritten for the sake of a
        word.
        """
        return self.status

    @property
    def trusts_empty(self) -> bool:
        """Only a source known to be up may report a verified empty."""
        return self.status == UP


@dataclass
class Result:
    """What one query produced."""
    status: str
    observations: list = field(default_factory=list)
    detail: str = ""
    queries: int = 1

    def __post_init__(self):
        if self.status not in STATUSES:
            raise ValueError(f"unknown query status: {self.status}")


class Connector:
    """Base class. Subclasses declare what they take and implement search.

    Deliberately not an abstract base class: a connector that is configured but
    unavailable still has to be listed and reported, so it must be possible to
    construct one that cannot run.
    """

    id = ""
    name = ""
    kind = ""
    supports: frozenset = frozenset()
    produces: frozenset = frozenset()
    # Empty means this connector makes no claim about any question, so `auto`
    # will not bind it. Silence is not a claim.
    answers: frozenset = frozenset()
    requires: dict = {}
    risk = "low"
    risk_note = ""
    rate = {"per_minute": 60, "per_day": 10000}
    # Some sources cannot distinguish a real empty from a broken one even with a
    # control query. Those declare it rather than pretending.
    can_verify_empty = True

    # How long a health check stands for. Checking per query made a slow
    # source pay its canary cost on every empty answer.
    health_ttl = 300.0

    def __init_subclass__(cls, **kwargs):
        """Refuse a capability that is not in the vocabulary, at import time.

        The requirement loader refuses an unknown `needs` for the same reason:
        a typo that is merely ignored claims nothing, binds nothing, and
        leaves a requirement looking uncovered with no explanation anybody can
        act on. Failing here means the mistake is found by running the tool at
        all rather than by reading a matrix.
        """
        super().__init_subclass__(**kwargs)
        unknown = set(cls.answers) - CAPABILITY_NAMES
        if unknown:
            raise ValueError(
                f"{cls.__name__} claims capabilities that do not exist: "
                + ", ".join(sorted(unknown))
                + ". Known: " + ", ".join(sorted(CAPABILITY_NAMES)))

    def __init__(self, settings=None):
        self.settings = dict(settings or {})
        self._last_call = 0.0
        self._health = None
        self._health_at = 0.0

    def cached_health(self, force: bool = False) -> "Health":
        """health(), but at most once every health_ttl seconds."""
        fresh = time.monotonic() - self._health_at < self.health_ttl
        if self._health is not None and fresh and not force:
            return self._health
        self._health = self.health()
        self._health_at = time.monotonic()
        return self._health

    def configured(self) -> bool:
        """True when everything this connector needs is present."""
        for key in self.requires.get("credentials", []):
            if not self.settings.get(key):
                return False
        return True

    def health(self) -> Health:
        """Is this source answering, and can its silence be believed."""
        if not self.configured():
            missing = [k for k in self.requires.get("credentials", [])
                       if not self.settings.get(k)]
            return Health(NEEDS_CREDENTIALS,
                          f"not configured: {', '.join(missing)}")
        return Health(UNKNOWN, "this connector does not implement a health check")

    def search(self, selector: Selector, window=None, budget=None) -> Result:
        """Collect for one selector; every connector must implement this."""
        raise NotImplementedError(f"{self.id} does not implement search")

    def accepts(self, selector_type: str) -> bool:
        """Return True if this connector takes selectors of this type."""
        return selector_type in self.supports

    def _pace(self) -> None:
        """Wait out this connector's own rate limit before calling out.

        Politeness is the connector's job, not the caller's, so a connector used
        directly in a test or a script is just as polite as one driven by the
        planner.
        """
        per_minute = max(1, int(self.rate.get("per_minute", 60)))
        gap = 60.0 / per_minute
        waited = time.monotonic() - self._last_call
        if self._last_call and waited < gap:
            time.sleep(gap - waited)
        self._last_call = time.monotonic()

    def describe(self) -> dict:
        """Describe the connector for the Sources screen: what it takes, produces and answers."""
        return {
            "id": self.id, "name": self.name, "kind": self.kind,
            "supports": sorted(self.supports), "produces": sorted(self.produces),
            "answers": sorted(self.answers),
            "requires": self.requires, "risk": self.risk,
            "risk_note": self.risk_note, "rate": self.rate,
            "can_verify_empty": self.can_verify_empty,
            "configured": self.configured(),
        }
