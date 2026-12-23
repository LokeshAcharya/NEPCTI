"""Indicator ageing.

Phishing hosts are short lived: Oest et al. (2020) measured an average campaign
from first appearance to last victim at 21 hours. The tempting conclusion is to
delete old indicators, but that is the wrong move for a block list. The page
dies; the name does not, and registered lookalikes get re-used. Keeping an entry
costs a line in a zone file, while removing one re-opens a name that was bought
to attack this bank.

So ageing reduces certainty rather than membership, which is the approach the
MISP decay model takes (Iklody et al., 2018, in the thesis literature review):

  active  -> within its time to live, believed current
  stale   -> past its time to live, still enforced, needs re-verification
  retired -> a person decided it is finished, no longer enforced

A stale indicator keeps blocking. Quietly stopping enforcement because nobody
re-checked it would be the dangerous default.
"""

from __future__ import annotations

import datetime as dt

from . import audit

DEFAULT_TTL_DAYS = {
    "phishing": 90,
    "phishing_other_target": 90,
    "suspicious": 45,
    "brand_abuse": 180,
    "watchlist": 365,
    "default": 90,
}

ACTIVE = "active"
STALE = "stale"
RETIRED = "retired"
ENFORCED = (ACTIVE, STALE)


def _now() -> dt.datetime:
    return dt.datetime.now().replace(microsecond=0)


def _parse(value):
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(str(value)[:19])
    except ValueError:
        return None


def ttl_days(label, kind=None, table=None) -> int:
    """Return how many days an indicator of this label and kind stays valid before re-verification."""
    table = table or DEFAULT_TTL_DAYS
    if kind == "watchlist":
        return int(table.get("watchlist", table.get("default", 90)))
    return int(table.get(label or "", table.get("default", 90)))


def expiry_for(row, table=None) -> str:
    """When this indicator falls due for re-verification."""
    start = _parse(row["first_seen"]) or _parse(row["added_at"]) or _now()
    days = ttl_days(row["label"], row["kind"], table)
    return (start + dt.timedelta(days=days)).isoformat()


def set_expiries(conn, table=None) -> int:
    """Fill in a due date for any indicator that has none."""
    rows = conn.execute(
        "SELECT host, kind, label, first_seen, added_at FROM indicators "
        "WHERE expires_at IS NULL OR expires_at = ''"
    ).fetchall()
    for row in rows:
        conn.execute(
            "UPDATE indicators SET expires_at = ? WHERE host = ?",
            (expiry_for(row, table), row["host"]),
        )
    conn.commit()
    return len(rows)


def apply_ageing(conn, actor: str = "scheduler", table=None) -> dict:
    """Move indicators that are past their due date to stale.

    Returns counts. Nothing stops being enforced here: stale indicators are
    still acted on, they are only marked as needing a human to look again.
    """
    filled = set_expiries(conn, table)
    now = _now().isoformat()
    rows = conn.execute(
        "SELECT host, label, kind, expires_at FROM indicators "
        "WHERE status = ? AND expires_at IS NOT NULL AND expires_at < ?",
        (ACTIVE, now),
    ).fetchall()
    for row in rows:
        conn.execute(
            "UPDATE indicators SET status = ? WHERE host = ?", (STALE, row["host"])
        )
        audit.record(
            conn, actor, audit.EXPIRE, host=row["host"],
            reason=f"past its {ttl_days(row['label'], row['kind'], table)} day "
                   "time to live, still enforced, needs re-verification",
        )
    conn.commit()
    return {"expiries_filled": filled, "moved_to_stale": len(rows)}


def reverify(conn, host: str, actor: str, still_live: bool, reason: str = "") -> dict:
    """Record that a person looked at an indicator again."""
    now = _now().isoformat()
    if still_live:
        conn.execute(
            "UPDATE indicators SET status = ?, last_verified = ?, expires_at = NULL "
            "WHERE host = ?",
            (ACTIVE, now, host),
        )
        set_expiries(conn)
        outcome = ACTIVE
    else:
        conn.execute(
            "UPDATE indicators SET status = ?, last_verified = ? WHERE host = ?",
            (RETIRED, now, host),
        )
        outcome = RETIRED
    audit.record(conn, actor, audit.REVERIFY, host=host, reason=reason,
                 detail={"outcome": outcome})
    conn.commit()
    return {"host": host, "status": outcome}


def due_for_recheck(conn, limit: int = 50) -> list:
    """Return stale indicators waiting for re-verification, earliest expiry first."""
    rows = conn.execute(
        "SELECT host, kind, label, confidence, to_ids, status, expires_at, last_verified "
        "FROM indicators WHERE status = ? ORDER BY expires_at LIMIT ?",
        (STALE, int(limit)),
    ).fetchall()
    return [dict(row) for row in rows]


def summary(conn) -> dict:
    """Count indicators by status: active, stale or retired."""
    rows = conn.execute(
        "SELECT status, COUNT(*) AS n FROM indicators GROUP BY status"
    ).fetchall()
    return {row["status"]: row["n"] for row in rows}
