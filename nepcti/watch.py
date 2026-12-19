"""Certificate issuance watch: what has been issued since the last sweep.

The gap this closes is the headline one. `connectipss-sample.dpdns.org` held a valid
certificate for **29 days** before a human found it, and for a host like that
there is no registration event to watch at all: the certificate is the first
moment the outside world can know. A retrospective search answers "does this
exist"; a watch answers "what appeared since I last looked", which is the
question a detection figure is made of.

**Why this polls crt.sh rather than a live feed.** The public CertStream
service upgrades a websocket cleanly and then streams nothing: zero frames in
45 seconds on both of its paths, and its own sample file is thirteen months
stale. That is the silent-zero failure the source contract exists to refuse,
so it cannot be built on. crt.sh answers, and tested on 30 November 2026 it
substring matches anywhere in a name, so the coverage a live feed would add is
latency rather than reach. `COLLECTION.md` §14.

**The marker is the crt.sh id, not a timestamp.** Ids are monotonic, so the
highest id seen for a keyword is a complete description of where the last
sweep finished, and it needs no clock to be correct. The issuance time comes
from `not_before` on each certificate, which is what the lag below is measured
against.

**The sweep is round-robin and budgeted** because one keyword costs about 19
seconds against a shared free service. Keywords are taken least-recently-swept
first, so a budget that cannot cover the whole list starves nothing: it just
takes longer to come round.
"""

from __future__ import annotations

import datetime as dt

from . import normalise
from .connect import base

CONNECTOR = "certwatch"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _parse(stamp: str):
    """A crt.sh timestamp, or None. Never raises on a hostile value."""
    text = (stamp or "").strip().replace("Z", "+00:00")
    if not text:
        return None
    if len(text) >= 11 and text[10] == " ":
        text = text[:10] + "T" + text[11:]
    try:
        when = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=dt.timezone.utc)


def keywords_due(conn, limit: int = 10) -> list:
    """The keywords to sweep now, least recently looked at first."""
    rows = conn.execute(
        """SELECT k.keyword,
                  COALESCE(s.cursor, '') AS cursor,
                  COALESCE(s.last_run_at, '') AS last_run_at
             FROM (SELECT DISTINCT keyword FROM brand_keywords) k
             LEFT JOIN connector_state s
                    ON s.connector = ? AND s.requirement_id = k.keyword
            ORDER BY last_run_at ASC, k.keyword ASC
            LIMIT ?""", (CONNECTOR, limit)).fetchall()
    return [dict(row) for row in rows]


def _cursor(conn, keyword: str) -> str:
    row = conn.execute(
        "SELECT cursor FROM connector_state WHERE connector = ?"
        " AND requirement_id = ?", (CONNECTOR, keyword)).fetchone()
    return (row["cursor"] or "") if row else ""


def _mark(conn, keyword: str, cursor: str, ok: bool) -> None:
    now = _now().isoformat(timespec="seconds")
    conn.execute(
        """INSERT INTO connector_state
               (connector, requirement_id, last_run_at, last_success_at, cursor)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(connector, requirement_id) DO UPDATE SET
               last_run_at = excluded.last_run_at,
               last_success_at = CASE WHEN ? THEN excluded.last_success_at
                                      ELSE connector_state.last_success_at END,
               cursor = CASE WHEN ? THEN excluded.cursor
                             ELSE connector_state.cursor END""",
        (CONNECTOR, keyword, now, now if ok else None, cursor, ok, ok))
    conn.commit()


def _crtsh_id(observation) -> int:
    """The crt.sh id the connector already put on the observation."""
    ref = str(getattr(observation, "source_ref", "") or "")
    if ":" not in ref:
        return 0
    tail = ref.rsplit(":", 1)[1]
    return int(tail) if tail.isdigit() else 0


def sweep(conn, connector, limit: int = 10, run_id: str = "",
          keywords: list | None = None) -> dict:
    """Ask crt.sh what is new for each due keyword, and store what is.

    A keyword with no marker yet is **not** reported as a mountain of new
    certificates: the first sweep records where the history ends and reports
    nothing, because everything before it is history rather than news. The
    second sweep onward is the watch.

    The certificates themselves are the connector's own observations, stored
    unchanged, so provenance says `crtsh` and there is one parser rather than
    two. What this module adds is the marker and the arithmetic.
    """
    results, lags = [], []
    # A named list is swept as given, which is what an operator asking about a
    # specific brand needs. Without one the round-robin decides.
    if keywords:
        due = [{"keyword": k, "cursor": _cursor(conn, k), "last_run_at": ""}
               for k in keywords]
    else:
        due = keywords_due(conn, limit=limit)
    for row in due:
        keyword = row["keyword"]
        selector = base.Selector(type="keyword", value=keyword)
        outcome = connector.search(selector)
        if outcome.status in (base.FAILED, base.RATE_LIMITED):
            _mark(conn, keyword, row["cursor"], ok=False)
            results.append({"keyword": keyword, "status": outcome.status,
                            "detail": outcome.detail, "new": 0,
                            "names_stored": 0})
            continue

        observations = list(outcome.observations or [])
        ids = [_crtsh_id(item) for item in observations]
        ids = [value for value in ids if value]
        highest = str(max(ids)) if ids else row["cursor"]
        first_sweep = not row["cursor"]
        seen_before = int(row["cursor"]) if row["cursor"].isdigit() else 0

        fresh = ([] if first_sweep
                 else [item for item in observations
                       if _crtsh_id(item) > seen_before])

        stored = 0
        for item in fresh:
            try:
                normalise.record(conn, item, run_id=run_id)
            except (normalise.Rejected, ValueError):
                continue
            stored += 1
            issued = _parse(item.first_seen)
            if issued:
                lags.append((_now() - issued).total_seconds() / 3600.0)

        _mark(conn, keyword, highest, ok=True)
        results.append({
            "keyword": keyword,
            "status": outcome.status,
            "seen": len(observations),
            "new": len(fresh),
            "names_stored": stored,
            "cursor": highest,
            "first_sweep": first_sweep,
        })

    conn.commit()
    summary = {
        "connector": CONNECTOR,
        "keywords": len(results),
        "new_names": sum(r.get("new", 0) for r in results),
        "names_stored": sum(r.get("names_stored", 0) for r in results),
        "first_sweeps": len([r for r in results if r.get("first_sweep")]),
        "failed": len([r for r in results
                       if r["status"] in (base.FAILED, base.RATE_LIMITED)]),
        "results": results,
    }
    if lags:
        lags.sort()
        # The whole point of the watch, in one line: how long ago was the
        # newest thing we just learned about actually issued.
        summary["lag_hours"] = {"min": round(lags[0], 1),
                                "median": round(lags[len(lags) // 2], 1),
                                "max": round(lags[-1], 1)}
    return summary


def state(conn) -> list:
    """Where each keyword's watch stands, for a person to read."""
    rows = conn.execute(
        """SELECT requirement_id AS keyword, cursor, last_run_at,
                  last_success_at
             FROM connector_state WHERE connector = ?
            ORDER BY last_run_at DESC""", (CONNECTOR,)).fetchall()
    return [dict(row) for row in rows]
