"""The source contract: an empty answer has to prove itself.

Adapted from `nepcti/connect/base.py` (29 November 2026), which is the best
idea in that tool. Two things are added here because the sources are worse
behaved.

**Shape, not just status.** `api.ransomware.live/v2` returned HTTP 404 with 28
KB of HTML for an unknown period while the project's own documents called the
connector working. A source therefore declares what a valid response looks
like, and a response that parses but has the wrong shape is `FAILED`, never an
empty result.

**A breaker, not just a checkpoint.** A checkpoint lets a run resume. It does
not stop a dead source from consuming the budget of every later run. A source
that fails repeatedly trips open, records why, and is skipped until its
cooldown passes, while every other source keeps going.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import time
from dataclasses import dataclass, field

# The six outcomes. Five are not enough: a namespace a source structurally
# cannot answer for is not the same as a source that looked and found nothing.
OK = "ok"
EMPTY_VERIFIED = "empty_verified"
EMPTY_UNVERIFIED = "empty_unverified"
RATE_LIMITED = "rate_limited"
FAILED = "failed"
NOT_COVERED = "not_covered"

OUTCOMES = (OK, EMPTY_VERIFIED, EMPTY_UNVERIFIED, RATE_LIMITED, FAILED,
            NOT_COVERED)

UP = "up"
DOWN = "down"
UNKNOWN = "unknown"


def now() -> str:
    """Return the current UTC time, to the second."""
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Health:
    """Whether a text source is up, degraded or down, and when that was checked."""
    state: str
    detail: str = ""
    checked_at: str = field(default_factory=now)

    @property
    def status(self) -> str:
        """Alias for `state`. See the note on the engine's `Health.state`."""
        return self.state

    @property
    def usable(self) -> bool:
        # UNKNOWN is usable but its emptiness is not believed. DOWN is not.
        """Return True unless the source is down."""
        return self.state != DOWN


@dataclass
class Item:
    """One collected thing, before any analysis.

    The last three fields are optional because only some sources supply
    them. They are declared rather than attached at the call site: the leak
    site was setting `source_seen_at`, `victim` and `group` on an instance
    that declared none of them, which works on a plain dataclass, documents
    nothing, and breaks the day anyone adds `__slots__`. mypy reported it as
    soon as the module was added to the gate, which it had not been.
    """
    text: str
    published_at: str | None
    ref: str
    urls: tuple = ()
    # When the source says it noticed the thing, which is its own clock and
    # neither our publication nor our ingestion time.
    source_seen_at: str | None = None
    # Named-entity sources report a subject rather than prose.
    victim: str = ""
    group: str = ""
    # Image references, for sources that carry pictures. The picture itself is
    # never stored: it is fetched, decoded and discarded, so what survives is
    # the payload a QR code was hiding.
    images: tuple = ()

    def content_hash(self) -> str:
        """Return a hash of the item text, used to skip duplicates."""
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()


@dataclass
class Result:
    """The outcome of one fetch from a text source: the items and how long it took."""
    outcome: str
    items: tuple = ()
    detail: str = ""
    ms: int = 0
    # The body the source received, so the replay store can hold it. Declared
    # here because the runner was calling `ingest` without it, which left the
    # replay store **empty in practice**: built, tested, and never given
    # anything. A source that cannot supply a body leaves this alone.
    raw: bytes = b""

    def __post_init__(self):
        if self.outcome not in OUTCOMES:
            raise ValueError("unknown outcome: %r" % self.outcome)
        if self.items and self.outcome != OK:
            raise ValueError("items returned with outcome %r" % self.outcome)


class ShapeError(Exception):
    """A response parsed but did not look like what this source returns."""


class Source:
    """What every source must provide.

    `canary` names a target whose answer is known to be non-empty. Without it
    an empty result cannot be distinguished from a broken source, which is the
    crt.sh lesson restated.
    """

    name = "source"
    canary = ""
    requires: dict = {}

    def health(self) -> Health:
        """Report whether the source is reachable; subclasses implement this."""
        raise NotImplementedError

    def fetch(self, target: str, marker: str = "") -> Result:
        """Fetch new items for a target since a marker; subclasses implement this."""
        raise NotImplementedError

    # Shape checking is a method so a test can exercise it without a
    # network. It returns whatever the source considers its records, or
    # raises ShapeError. The base returned None and a subclass returned a
    # list, which mypy flagged as a broken substitution: a caller holding the
    # base contract would have been told to expect nothing.
    def check_shape(self, parsed):
        """Check that a parsed response has the expected shape; the default accepts it."""
        return parsed


class Breaker:
    """Trips a source open after repeated failure, and records why.

    Deliberately persisted. A breaker held in memory forgets at the end of a
    run, which is exactly when a cron-invoked tool needs it to remember.
    """

    # Every write here commits. The arm was first built against a connection
    # in autocommit mode and the engine's connection uses implicit
    # transactions, so without this a breaker trip, a checkpoint and a fetch
    # log all vanished when the connection closed. For a tool meant to run for
    # weeks that is the accumulation lost, and the breaker is the one piece of
    # state whose entire purpose is to survive the failure that set it.

    def __init__(self, conn, threshold: int = 3, cooldown_s: int = 1800):
        self.conn = conn
        self.threshold = threshold
        self.cooldown_s = cooldown_s

    def _row(self, source: str):
        return self.conn.execute(
            "SELECT * FROM prose_breaker WHERE source = ?", (source,)).fetchone()

    def is_open(self, source: str, at: float | None = None) -> bool:
        """Return True while a failing source is paused."""
        row = self._row(source)
        if not row or not row["reopen_at"]:
            return False
        at = time.time() if at is None else at
        return at < float(row["reopen_at"])

    def record_failure(self, source: str, reason: str,
                       at: float | None = None) -> bool:
        """Returns True when this failure tripped the breaker open."""
        at = time.time() if at is None else at
        row = self._row(source)
        failures = (row["failures"] if row else 0) + 1
        opened = failures >= self.threshold
        self.conn.execute(
            "INSERT INTO prose_breaker (source, failures, opened_at, reopen_at,"
            " last_reason) VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(source) DO UPDATE SET failures = ?,"
            " opened_at = ?, reopen_at = ?, last_reason = ?",
            (source, failures, now() if opened else None,
             str(at + self.cooldown_s) if opened else None, reason[:200],
             failures, now() if opened else None,
             str(at + self.cooldown_s) if opened else None, reason[:200]))
        self.conn.commit()
        return opened

    def record_success(self, source: str) -> None:
        """Reset the failure count after a successful fetch."""
        self.conn.execute(
            "INSERT INTO prose_breaker (source, failures, opened_at, reopen_at,"
            " last_reason) VALUES (?, 0, NULL, NULL, NULL)"
            " ON CONFLICT(source) DO UPDATE SET failures = 0,"
            " opened_at = NULL, reopen_at = NULL, last_reason = NULL",
            (source,))
        self.conn.commit()

    def state(self) -> list:
        """Return the circuit breaker state of every source."""
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM prose_breaker ORDER BY source")]
