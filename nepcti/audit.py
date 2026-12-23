"""The audit log: who did what, when, and which rules they overruled.

Append only (SECURITY.md C12). There is deliberately no function here that
updates or deletes a row. If an analyst decides a blocked name was fine all
along, that is a new entry, not an edit of the old one, so the record still
shows that a rule fired and that a person overruled it.
"""

from __future__ import annotations

import datetime as dt
import json

from . import safety

TRUST_ADD = "trust_add"
TRUST_REMOVE = "trust_remove"
CONFIRM = "confirm"
REJECT = "reject"
EXPIRE = "expire"
REVERIFY = "reverify"


def _now() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat()


def record(
    conn,
    actor: str,
    action: str,
    host=None,
    reason: str = "",
    rules_overridden=(),
    detail=None,
) -> int:
    """Write one entry. Untrusted text is bounded and stripped of controls."""
    rules_text = ",".join(sorted(str(r) for r in rules_overridden)) or None
    cursor = conn.execute(
        "INSERT INTO audit (at, actor, action, host, reason, rules_overridden, detail) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            _now(),
            safety.strip_control(safety.truncate_input(actor)) or "unknown",
            action,
            host,
            safety.strip_control(safety.truncate_input(reason)),
            rules_text,
            json.dumps(detail, sort_keys=True) if detail is not None else None,
        ),
    )
    conn.commit()
    return cursor.lastrowid


def listing(conn, host=None, action=None, limit: int = 50) -> list:
    """Return audit entries, newest first, optionally for one host or one action."""
    query = "SELECT * FROM audit WHERE 1 = 1"
    params = []
    if host:
        query += " AND host = ?"
        params.append(host)
    if action:
        query += " AND action = ?"
        params.append(action)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    return [dict(row) for row in conn.execute(query, params).fetchall()]


def exceptions(conn, limit: int = 100) -> list:
    """Entries where a person allowed something a rule had flagged.

    This is the list to read when tuning: every row is a case where the engine
    and a human disagreed, and the human won.
    """
    rows = conn.execute(
        "SELECT * FROM audit WHERE rules_overridden IS NOT NULL "
        "ORDER BY id DESC LIMIT ?",
        (int(limit),),
    ).fetchall()
    return [dict(row) for row in rows]
