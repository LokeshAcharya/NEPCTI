"""The research dataset, replayed through the live pipeline as a source.

This is what keeps the evaluation honest after a rebuild. The thesis behind
this tool measured a rule engine at recall 1.000 over 191 analyst labels, and
that figure means nothing if the rebuilt engine never sees the same input. So
the 2026 collection run becomes a connector: the same 578 candidates arrive
through the same contract as a live source, get normalised by the same code,
and reach the same rules.

It is also the only connector that can be replayed exactly, which makes it the
one to reach for when something downstream changes and the question is whether
a result moved because the world moved or because the code did.

Three things it does not pretend about.

It reports the **status the original run recorded**, per query, from
`query_log.csv`. The research hit 175 verified-empty crt.sh queries and one
outright failure, and flattening those into "nothing found" would erase the
distinction this whole design exists to keep.

It carries each candidate's **original first-seen date**, not today's, so the
time-to-detection measurement is not quietly reset to zero by a replay.

And it is **read-only over `../research/`**, which is evidence. Nothing here
writes to it (PLAN.md D7).
"""

from __future__ import annotations

import csv
import time
from pathlib import Path

from .. import safety
from . import base
from .registry import register

# Columns the replay needs. A missing one is reported rather than defaulted,
# because a silently absent column would look like a source that found less.
NEEDED = ("host", "sources", "first_seen", "example_url", "page_title", "ip")

MAX_ROWS = 20_000


@register
class ArchiveConnector(base.Connector):
    """Replays the 2026 research collection run, so the evaluation data can be re-examined offline."""
    id = "archive"
    name = "The 2026 research collection run (replay)"
    kind = "archive"
    supports = frozenset({"domain", "keyword"})
    produces = frozenset({"hostname"})
    # a recorded run. It answers nothing live, and claiming
    # otherwise is how a replay of October's data made the matrix
    # look healthy in November
    answers = frozenset({"archive_replay"})
    # No network: this is a file on disk, which is why it can be replayed.
    requires = {"network": False}
    risk = "low"
    risk_note = ("reads the research output directory, which is evidence and "
                 "is never written to")
    rate = {"per_minute": 10_000, "per_day": 1_000_000}
    can_verify_empty = True

    def __init__(self, settings=None):
        super().__init__(settings)
        self.root = Path(self.settings.get(
            "research_dir", "../research")).expanduser()
        self._rows = None
        self._statuses = None
        self._labels = None
        self._error = ""

    def _path(self, name: str) -> Path:
        return self.root / "automated_arm_out" / name

    def configured(self) -> bool:
        """Return True when the research candidates file is present."""
        return self._path("candidates_enriched.csv").is_file()

    def rows(self):
        """Every candidate the research run produced, read once."""
        if self._rows is not None:
            return self._rows, ""
        path = self._path("candidates_enriched.csv")
        if not path.is_file():
            self._error = f"{path} is not there, so there is nothing to replay"
            return None, self._error
        try:
            with path.open(newline="", encoding="utf-8") as handle:
                reader = csv.DictReader(handle)
                missing = [name for name in NEEDED
                           if name not in (reader.fieldnames or [])]
                if missing:
                    self._error = (f"{path.name} is missing "
                                   f"{', '.join(missing)}, so this is not the "
                                   "dataset this connector replays")
                    return None, self._error
                self._rows = [row for _, row in zip(range(MAX_ROWS), reader)]
        except OSError as error:
            self._error = str(error)[:160]
            return None, self._error
        return self._rows, ""

    def labels(self) -> dict:
        """The analyst's label per host, from the sheet that actually holds it.

        candidates_enriched.csv carries a label column and every one of its
        578 rows is blank; the 191 labels live in labeling_sheet_labeled.csv.
        Reading the first file alone replayed the dataset with no ground truth
        at all, which would have made the replay useless for the one thing it
        exists to do.
        """
        if self._labels is not None:
            return self._labels
        out: dict = {}
        path = self._path("labeling_sheet_labeled.csv")
        if path.is_file():
            try:
                with path.open(newline="", encoding="utf-8") as handle:
                    for _, row in zip(range(MAX_ROWS), csv.DictReader(handle)):
                        host = (row.get("host") or "").strip().lower()
                        label = (row.get("label") or "").strip()
                        if not host:
                            continue
                        # A blank label in this sheet means the analyst looked
                        # and found nothing suspicious. It is a decision, not a
                        # gap, so it is recorded as one.
                        out[host] = {
                            "label": label or "reviewed_not_suspicious",
                            "label_source": (row.get("label_source")
                                             or "").strip()[:40],
                            "label_confidence": (row.get("label_confidence")
                                                 or "").strip()[:20],
                        }
            except OSError:
                out = {}
        self._labels = out
        return out

    def statuses(self) -> dict:
        """What the original run recorded for each source, by outcome.

        Read from the run's own query log, so a replay reports the same 175
        verified empties and the same single failure rather than inventing a
        clean sweep.
        """
        if self._statuses is not None:
            return self._statuses
        tally: dict = {}
        path = self._path("query_log.csv")
        if path.is_file():
            try:
                with path.open(newline="", encoding="utf-8") as handle:
                    for _, row in zip(range(MAX_ROWS), csv.DictReader(handle)):
                        source = (row.get("source") or "")[:20]
                        status = (row.get("status") or "")[:20]
                        tally.setdefault(source, {})
                        tally[source][status] = tally[source].get(status, 0) + 1
            except OSError:
                tally = {}
        self._statuses = tally
        return tally

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        started = time.monotonic()
        rows, error = self.rows()
        elapsed = int((time.monotonic() - started) * 1000)
        if rows is None:
            return base.Health(base.NEEDS_CREDENTIALS, error,
                               latency_ms=elapsed)
        if not rows:
            return base.Health(base.DOWN,
                               "the dataset is present but empty",
                               latency_ms=elapsed)
        labels = self.labels()
        if not labels:
            # Replayable but not evaluable, and the difference matters.
            return base.Health(
                base.DOWN,
                f"{len(rows)} candidates but no labels, so this can be "
                "replayed and not evaluated",
                latency_ms=elapsed)
        return base.Health(
            base.UP,
            f"{len(rows)} candidates from the 2026 run, {len(labels)} labelled",
            latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"archive does not take {selector.type}")
        rows, error = self.rows()
        if rows is None:
            return base.Result(base.NOT_COVERED, detail=error)

        wanted = selector.value.strip().lower().rstrip(".")
        if not wanted:
            return base.Result(base.FAILED, detail="empty selector")

        labels = self.labels()
        found = []
        for row in rows:
            host = (row.get("host") or "").strip().lower()
            if not host or not safety.is_valid_hostname(host):
                continue
            if not _relevant(row, host, wanted, selector.type):
                continue
            found.append(base.Observation(
                type="hostname",
                value=host,
                connector=self.id,
                selector=selector.value,
                # The date the original run saw it, not today's. A replay that
                # stamped everything with now would reset time to detection.
                first_seen=(row.get("first_seen") or "")[:19],
                source_ref=f"archive:{','.join(_sources(row))}"[:120],
                confidence=0.8,
                extra={
                    "original_sources": ",".join(_sources(row)),
                    "replayed_from": "the 2026 research collection run",
                    "label": labels.get(host, {}).get("label", ""),
                    "label_source": labels.get(host, {}).get("label_source", ""),
                    "priority": (row.get("priority") or "").strip(),
                    # The page title was collected and is kept, as the research
                    # kept it. The example URL's query string is dropped by
                    # minimise, as the research should have done and reported.
                    "page_title": (row.get("page_title") or "")[:200],
                    "query_string": _query_of(row.get("example_url") or ""),
                    "host": (row.get("ip") or "").strip(),
                },
            ))
            if len(found) >= 2000:
                break

        if not found:
            # A file on disk cannot be overloaded, so its emptiness is real.
            return base.Result(base.EMPTY_VERIFIED,
                               detail=f"no candidate in {len(rows)} matches "
                                      f"{selector.value}")
        return base.Result(base.OK, found)


def _sources(row) -> list:
    raw = (row.get("sources") or "").replace(";", ",")
    return [part.strip() for part in raw.split(",") if part.strip()][:6]


def _query_of(url: str) -> str:
    """The query string, named so minimise drops it.

    21 of the 578 example URLs the research collected kept their query string,
    which the thesis reports as a failure of its own minimisation. Naming the
    field here means the replay cannot repeat that failure.
    """
    return url.split("?", 1)[1][:300] if "?" in url else ""


def _relevant(row, host: str, wanted: str, selector_type: str) -> bool:
    """Whether this candidate answers this selector."""
    if selector_type == "domain":
        return host == wanted or host.endswith("." + wanted)
    # A keyword matches the brand keywords the original run recorded against
    # the candidate, not a substring of the host. The host is matched too, but
    # on a label boundary, so a short keyword cannot hit inside a longer word.
    keywords = {part.strip().lower()
                for part in (row.get("brand_keywords") or "").replace(
                    ";", ",").split(",") if part.strip()}
    if wanted in keywords:
        return True
    return wanted in {label for label in host.replace("-", ".").split(".")}
