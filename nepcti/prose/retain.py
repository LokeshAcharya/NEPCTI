"""Retention: what is deleted, when, and what is kept forever.

Collection from hostile sources accumulates two very different things, and
they deserve opposite treatment.

**Raw text is deleted.** The replay store holds the bytes a source returned so
that a finding can be reproduced and a parser bug can be diagnosed. It is also
other people's messages, and the reason for holding them expires long before
the indicator does. So raw responses have a window, after which the file is
removed and the row says that the body is gone rather than being removed with
it: what was collected, when, and from where is the audit trail, and deleting
that would hide the collection rather than minimise it.

**Derived indicators are kept.** A phishing page is short lived and the name
is not. Removing an indicator reopens a name somebody bought to attack the
bank, so ageing reduces certainty and never membership, which is the engine's
`decay` module. Nothing here touches it.

**Dropped items are deleted sooner.** An item the relevance gate dropped
mentions no protected asset, so the only reason to keep its row at all is to
count what was seen and refused. That count is kept and the row goes.

The defaults are deliberately short, and an institution's own policy replaces
them. They are stated here rather than implied, which is the whole of D22.
"""

from __future__ import annotations

import datetime as dt
import os

# Raw bytes a source returned. Long enough to diagnose a parser bug across a
# weekend, short enough that the tool is not an archive of other people's
# conversations.
REPLAY_DAYS = 14

# A row for an item the gate dropped. Nothing about it is evidence except
# that it was seen and refused, and that is counted before the row goes.
DROPPED_DAYS = 30

# A row for an item that produced something. The body is already absent; what
# remains is a timestamp, a reference and what was minimised.
PROCESSED_DAYS = 365


def _cutoff(days: int) -> str:
    return (dt.datetime.now(dt.timezone.utc)
            - dt.timedelta(days=days)).isoformat(timespec="seconds")


def plan(conn, replay_days: int = REPLAY_DAYS,
         dropped_days: int = DROPPED_DAYS,
         processed_days: int = PROCESSED_DAYS) -> dict:
    """What a sweep would delete, without deleting anything.

    A retention policy nobody can inspect before it runs is a policy nobody
    will run, so this exists separately and the command defaults to it.
    """
    return {
        "replay_files": conn.execute(
            "SELECT COUNT(*) FROM prose_replay WHERE at < ?",
            (_cutoff(replay_days),)).fetchone()[0],
        "dropped_items": conn.execute(
            "SELECT COUNT(*) FROM prose_items WHERE status = 'dropped'"
            " AND ingested_at < ?", (_cutoff(dropped_days),)).fetchone()[0],
        "processed_items": conn.execute(
            "SELECT COUNT(*) FROM prose_items WHERE status != 'dropped'"
            " AND ingested_at < ?", (_cutoff(processed_days),)).fetchone()[0],
        "windows": {"replay_days": replay_days, "dropped_days": dropped_days,
                    "processed_days": processed_days},
    }


def sweep(conn, replay_days: int = REPLAY_DAYS,
          dropped_days: int = DROPPED_DAYS,
          processed_days: int = PROCESSED_DAYS) -> dict:
    """Delete what is past its window. Returns what went.

    Order matters: the file goes before its row, so a crash between the two
    leaves a row pointing at a missing file, which `replay_get` already
    reports as absent. The reverse would leave a file nothing knows about.
    """
    removed_files, missing = 0, 0
    rows = conn.execute("SELECT id, path FROM prose_replay WHERE at < ?",
                        (_cutoff(replay_days),)).fetchall()
    for row in rows:
        path = row["path"]
        try:
            os.remove(path)
            removed_files += 1
        except FileNotFoundError:
            # Already gone. Counted, because a file that vanished on its own
            # is worth knowing about, and the row still has to go.
            missing += 1
        except OSError:
            # Left for the next sweep rather than losing the row that names
            # it, because a row with no file is recoverable and a file with
            # no row is not.
            continue
        conn.execute("DELETE FROM prose_replay WHERE id = ?", (row["id"],))

    dropped = conn.execute(
        "SELECT COUNT(*) FROM prose_items WHERE status = 'dropped'"
        " AND ingested_at < ?", (_cutoff(dropped_days),)).fetchone()[0]
    conn.execute("DELETE FROM prose_items WHERE status = 'dropped'"
                 " AND ingested_at < ?", (_cutoff(dropped_days),))

    # An item that produced a lead or a claim is only deleted once nothing
    # points at it, because the claim is what a person reads and the lead is
    # what the pipeline judged. The row is the provenance of both.
    stale = conn.execute(
        """SELECT i.id FROM prose_items i
            WHERE i.status != 'dropped' AND i.ingested_at < ?
              AND NOT EXISTS (SELECT 1 FROM claims c WHERE c.item_id = i.id)
              AND NOT EXISTS (SELECT 1 FROM prose_leads l WHERE l.item_id = i.id)
              AND NOT EXISTS (SELECT 1 FROM prose_sightings s
                               WHERE s.item_id = i.id)""",
        (_cutoff(processed_days),)).fetchall()
    for row in stale:
        conn.execute("DELETE FROM prose_items WHERE id = ?", (row["id"],))
    conn.commit()
    return {
        "replay_files_removed": removed_files,
        "replay_files_already_gone": missing,
        "dropped_items_removed": dropped,
        "processed_items_removed": len(stale),
        "windows": {"replay_days": replay_days, "dropped_days": dropped_days,
                    "processed_days": processed_days},
    }
