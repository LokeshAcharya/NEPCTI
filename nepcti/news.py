"""What changed since last time, which is what makes this a service.

A static list of 115,345 generated names answers nothing. The sentence a
security officer acts on is "seven names imitating us were registered this
week, and one of them now accepts mail", and that sentence needs a comparison
against the last run rather than a snapshot.

Three kinds of change, in the order they matter:

  escalations   a name whose verdict moved up. Parked yesterday, publishing a
                mail exchanger today, is the most valuable thing here, and it
                only exists because the previous verdict was kept.
  arrivals      names seen for the first time
  de-escalations a name that quietened down, reported so the queue can shrink
                honestly rather than only ever growing

Absence of change is reported too. A window with nothing in it is a result,
and the report says whether the sources were actually asked during it, because
"nothing new" and "nobody looked" are different statements and this project's
whole discipline is refusing to conflate them.
"""

from __future__ import annotations

import datetime as dt
import json

from . import enrich, normalise

RANK = {enrich.HIGH: 3, enrich.MEDIUM: 2, enrich.LOW: 1, "": 0}
DEFAULT_WINDOW_HOURS = 168


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _parsed(stamp: str):
    """A stored timestamp as a comparable instant, or None if unreadable."""
    canonical = normalise.canonical_time(stamp)
    if not canonical:
        return None
    try:
        return dt.datetime.fromisoformat(canonical)
    except ValueError:
        return None


def _inside(stamp: str, since: str) -> bool:
    """Whether a stored timestamp falls at or after the window boundary.

    Compared as instants and not as text. Sources disagree about the shape of
    a timestamp, and a string comparison put a certificate seen inside the
    window on the wrong side of the boundary.
    """
    when, start = _parsed(stamp), _parsed(since)
    if when is None or start is None:
        # An unreadable timestamp is shown rather than hidden. A name nobody
        # can date is exactly what somebody should look at.
        return True
    return when >= start


def _widened(since: str, days: int = 2) -> str:
    """A boundary loose enough that no row is excluded by SQL alone.

    The exact decision is made in Python by _inside. This only keeps the
    index useful.
    """
    start = _parsed(since)
    if start is None:
        return ""
    return (start - dt.timedelta(days=days)).isoformat(timespec="seconds")


def since_for(conn, hours=None, since: str = "") -> str:
    """The point to compare against: an explicit time, or the previous run."""
    if since:
        return since
    if hours:
        return (_now() - dt.timedelta(hours=float(hours))).isoformat(
            timespec="seconds")
    row = conn.execute(
        """SELECT started_at FROM collection_runs
            WHERE finished_at IS NOT NULL
            ORDER BY started_at DESC LIMIT 1 OFFSET 1"""
    ).fetchone()
    if row and row["started_at"]:
        return row["started_at"]
    return (_now() - dt.timedelta(hours=DEFAULT_WINDOW_HOURS)).isoformat(
        timespec="seconds")


def moved(previous: str, current: str) -> int:
    """Which way a verdict moved: 1 up, -1 down, 0 sideways, None if first.

    A name's first verdict is not an escalation. Treating it as one reported
    every newly collected name as having got worse, which buries the one that
    actually did.
    """
    if not previous:
        return None
    before = RANK.get(enrich.PRIORITY.get(previous, ""), 0)
    after = RANK.get(enrich.PRIORITY.get(current, ""), 0)
    if after > before:
        return 1
    if after < before:
        return -1
    return 0


def changes(conn, since: str) -> dict:
    """Verdict movements recorded at or after the given time."""
    rows = conn.execute(
        """SELECT h.*, o.canonical, o.registrable, o.platform,
                  o.requirement_ids, o.enrichment
             FROM verdict_history h
             JOIN collection_observations o ON o.id = h.obs_id
            WHERE h.at >= ? AND o.status != ?
            ORDER BY h.at DESC""",
        (_widened(since), enrich.INFRASTRUCTURE),
    ).fetchall()

    up, down, sideways, first = [], [], [], []
    for row in rows:
        if not _inside(row["at"], since):
            continue
        facts = {}
        try:
            facts = json.loads(row["enrichment"] or "{}")
        except ValueError:
            facts = {}
        item = {
            "host": row["canonical"],
            "from": row["previous_class"] or "",
            "to": row["class"],
            "priority": row["priority"],
            "at": row["at"],
            "requirement_ids": json.loads(row["requirement_ids"] or "[]"),
            "meaning": enrich.MEANING.get(row["class"], ""),
            "exchangers": facts.get("exchangers", []),
            "addresses": facts.get("addresses", []),
        }
        direction = moved(row["previous_class"] or "", row["class"])
        if direction is None:
            first.append(item)
        elif direction > 0:
            up.append(item)
        elif direction < 0:
            down.append(item)
        else:
            sideways.append(item)
    return {"escalations": up, "de_escalations": down, "sideways": sideways,
            "first_verdicts": first}


def arrivals(conn, since: str, limit: int = 200) -> list:
    """Names first seen at or after the given time."""
    rows = conn.execute(
        """SELECT canonical, registrable, platform, first_seen, requirement_ids,
                  enrichment
             FROM collection_observations
            WHERE type = 'hostname' AND status != ?
              AND first_seen >= ?
            ORDER BY first_seen DESC LIMIT ?""",
        (enrich.INFRASTRUCTURE, _widened(since), limit * 4),
    ).fetchall()
    out = []
    for row in rows:
        if not _inside(row["first_seen"], since):
            continue
        if len(out) >= limit:
            break
        try:
            facts = json.loads(row["enrichment"] or "{}")
        except ValueError:
            facts = {}
        triage = facts.get("triage") or {}
        out.append({
            "host": row["canonical"],
            "platform": row["platform"],
            "first_seen": row["first_seen"],
            "requirement_ids": json.loads(row["requirement_ids"] or "[]"),
            "class": triage.get("class", enrich.UNKNOWN),
            "priority": triage.get("priority", enrich.MEDIUM),
            "meaning": triage.get("meaning", "not yet enriched"),
        })
    return out


def looked(conn, since: str) -> dict:
    """Whether anything was actually asked in the window, and what came back.

    Nothing new and nobody looked are different statements. A report that
    cannot tell them apart is the failure this project keeps finding.
    """
    runs = sum(
        1 for row in conn.execute(
            "SELECT started_at FROM collection_runs WHERE started_at >= ?",
            (_widened(since),),
        ).fetchall()
        if _inside(row["started_at"], since))
    rows = conn.execute(
        """SELECT status, started_at FROM query_log WHERE started_at >= ?""",
        (_widened(since),),
    ).fetchall()
    by_status: dict = {}
    for row in rows:
        if not _inside(row["started_at"], since):
            continue
        by_status[row["status"]] = by_status.get(row["status"], 0) + 1
    queries = sum(by_status.values())
    unproven = by_status.get("empty_unverified", 0) + by_status.get("failed", 0)
    return {
        "runs": runs,
        "queries": queries,
        "by_status": by_status,
        "unproven": unproven,
        "looked": queries > 0,
    }


def report(conn, hours=None, since: str = "") -> dict:
    """Everything that changed in the window, with whether anyone looked."""
    point = since_for(conn, hours=hours, since=since)
    moved_items = changes(conn, point)
    new_items = arrivals(conn, point)
    coverage = looked(conn, point)

    seen = set()
    urgent = []
    # An escalation first, because a name that got worse is the stronger
    # signal, then a name whose very first verdict is already serious.
    for item in (moved_items["escalations"] + moved_items["first_verdicts"]
                 + new_items):
        if item["priority"] != enrich.HIGH or item["host"] in seen:
            continue
        seen.add(item["host"])
        urgent.append(item)

    quiet = not (moved_items["escalations"] or moved_items["de_escalations"]
                 or moved_items["sideways"] or moved_items["first_verdicts"]
                 or new_items)
    if quiet and not coverage["looked"]:
        headline = ("nothing changed, and nothing was asked either: no source "
                    "was queried in this window")
    elif quiet:
        count = coverage["queries"]
        headline = (f"nothing changed, across {count} "
                    f"{'query' if count == 1 else 'queries'}")
    elif urgent:
        thing = "thing" if len(urgent) == 1 else "things"
        headline = f"{len(urgent)} {thing} need a decision" \
            if len(urgent) != 1 else "1 thing needs a decision"
    else:
        headline = (f"{len(new_items)} new, "
                    f"{len(moved_items['escalations'])} escalated")

    return {
        "since": point,
        "headline": headline,
        "urgent": urgent,
        "arrivals": new_items,
        "coverage": coverage,
        **moved_items,
    }
