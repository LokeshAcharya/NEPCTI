"""Promotion: a lead becomes an observation, and earns its verdict there.

The rule this module exists to keep is the one the whole design rests on: an
unstructured source **feeds** the structured pipeline, it never bypasses it. A
hostname found in a Telegram post or on a leak-site page is a *lead*. Promoting
it writes an ordinary observation with the source named as its connector, so
from that moment it is enriched, triaged, ranked and decided by exactly the
same code as a name that arrived from certificate transparency. That somebody
claimed something about it buys it nothing.

Two things are deliberately not promoted.

A **claim** is not a lead. What an unreliable party asserted stays in the
claims table, graded on the Admiralty scale, and only a person moves it.

A lead arrives with **low confidence**, because the evidence for it so far is
that a stranger typed it. The confidence a name ends up with comes from its own
DNS, certificate and registration facts, which is what the enrichment and rule
layers are for.
"""

from __future__ import annotations

import datetime as dt

from .. import normalise
from ..connect import base

# A lead is a mention, not a measurement. Low enough that nothing downstream
# treats it as evidence in its own right, non-zero because it is a real
# sighting by a real source.
LEAD_CONFIDENCE = 0.4


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def pending(conn, limit: int = 500) -> list:
    """Leads that have not entered the observation store yet."""
    return [dict(row) for row in conn.execute(
        """SELECT l.*, i.source, i.source_detail, i.ref, i.published_at,
                  i.ingested_at
             FROM prose_leads l
             JOIN prose_items i ON i.id = l.item_id
            WHERE l.promoted_at IS NULL
            ORDER BY l.first_seen
            LIMIT ?""", (limit,))]


def promote(conn, limit: int = 500, run_id: str = "") -> dict:
    """Write every pending lead into the observation store.

    The observation keeps the source's own publication time as `first_seen`
    where the source gave one, because that is the clock the time-to-detection
    metric needs. The ingestion time is recorded by the store itself, so the
    two stay distinguishable and a post written six months ago cannot be
    reported as detected today.
    """
    promoted, refused = [], []
    for lead in pending(conn, limit=limit):
        try:
            observation = base.Observation(
                type=lead["type"],
                value=lead["value"],
                connector=lead["source"],
                selector=lead["source_detail"] or lead["source"],
                first_seen=lead["published_at"] or lead["ingested_at"] or "",
                source_ref=lead["ref"] or "",
                confidence=LEAD_CONFIDENCE,
                extra={
                    "prose_lead_id": lead["id"],
                    "prose_source": lead["source"],
                    "prose_item_id": lead["item_id"],
                },
            )
            stored = normalise.record(conn, observation, run_id=run_id)
        except (normalise.Rejected, ValueError) as error:
            # A lead the engine refuses is recorded as refused rather than
            # retried forever: the text it came from is hostile input and a
            # value that cannot be canonicalised is a finding about the text.
            conn.execute(
                "UPDATE prose_leads SET promoted_at = ? WHERE id = ?",
                ("refused:" + _now(), lead["id"]))
            refused.append({"value": lead["value"], "reason": str(error)[:200]})
            continue
        conn.execute("UPDATE prose_leads SET promoted_at = ? WHERE id = ?",
                     (_now(), lead["id"]))
        promoted.append({"lead": lead["id"], "observation": stored["id"],
                         "value": lead["value"], "new": bool(stored.get("new"))})
    conn.commit()
    return {
        "promoted": len(promoted),
        "new_observations": len([row for row in promoted if row["new"]]),
        "refused": refused,
        "rows": promoted,
    }
