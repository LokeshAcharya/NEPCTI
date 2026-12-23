"""The two trust lists, and lookups against them.

Three lists are kept apart on purpose (PLAN.md D4):

- protected brands, in `official_domains`: what to detect imitations of
- known legitimate, here with kind 'legitimate': never block, these are real
- permitted for an asset, here with kind 'permitted': the default-deny list

A bank's network has to reach other banks. Staff log into Nepal Rastra Bank's
reporting portals, the clearing house and core banking vendors, which is why
those same names appear in the lure term list. So another institution's real
domain belongs in the first two lists and not necessarily in the third.
"""

from __future__ import annotations

import datetime as dt

from . import audit, safety

LEGITIMATE = "legitimate"
PERMITTED = "permitted"
GLOBAL = "global"


def _now() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat()


def _candidate_names(host: str) -> list:
    """The host itself, then each parent domain, for subtree matching."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def lookup(conn, host: str, kind: str = LEGITIMATE, scope: str = GLOBAL):
    """Return the trust row covering this host, or None.

    An exact entry matches only that name. An entry marked as a subtree also
    covers everything below it.
    """
    if not safety.is_valid_hostname(host):
        return None
    names = _candidate_names(host)
    rows = conn.execute(
        "SELECT * FROM allowlist WHERE kind = ? AND scope IN (?, ?) "
        "AND domain IN (%s)" % ",".join("?" for _ in names),
        (kind, GLOBAL, scope, *names),
    ).fetchall()
    for row in rows:
        if row["domain"] == host:
            return row
        if row["subtree"]:
            return row
    return None


def is_legitimate(conn, host: str):
    """Return the trust entry if the bank has marked this name legitimate everywhere."""
    return lookup(conn, host, LEGITIMATE, GLOBAL)


def is_permitted(conn, host: str, asset_class: str):
    """Return the trust entry if this name is permitted on the given type of machine."""
    return lookup(conn, host, PERMITTED, asset_class)


def add(
    conn,
    domain: str,
    kind: str = LEGITIMATE,
    scope: str = GLOBAL,
    subtree: bool = False,
    source: str = "manual",
    actor: str = "unknown",
    note: str = "",
    overridden=(),
) -> dict:
    """Add a trusted entry. The domain is validated before storage (C1).

    `overridden` is the list of rules that were firing on this name when it was
    trusted. It is written to the audit log so the disagreement is on record.
    """
    host = safety.require_hostname(domain)
    conn.execute(
        "INSERT INTO allowlist (domain, kind, scope, subtree, source, added_by, added_at, note) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(domain, kind, scope) DO UPDATE SET "
        "subtree = excluded.subtree, source = excluded.source, "
        "added_by = excluded.added_by, added_at = excluded.added_at, note = excluded.note",
        (host, kind, scope, 1 if subtree else 0, source, actor, _now(), safety.truncate_input(note)),
    )
    conn.commit()
    audit.record(
        conn, actor, audit.TRUST_ADD, host=host, reason=note,
        rules_overridden=overridden,
        detail={"kind": kind, "scope": scope, "subtree": bool(subtree), "source": source},
    )
    return {
        "domain": host,
        "kind": kind,
        "scope": scope,
        "subtree": bool(subtree),
        "overridden": sorted(overridden),
    }


def remove(
    conn,
    domain: str,
    kind: str = LEGITIMATE,
    scope: str = GLOBAL,
    actor: str = "unknown",
    note: str = "",
) -> int:
    """Remove a trust entry and record who removed it."""
    cursor = conn.execute(
        "DELETE FROM allowlist WHERE domain = ? AND kind = ? AND scope = ?",
        (domain, kind, scope),
    )
    conn.commit()
    if cursor.rowcount:
        audit.record(
            conn, actor, audit.TRUST_REMOVE, host=domain, reason=note,
            detail={"kind": kind, "scope": scope},
        )
    return cursor.rowcount


def listing(conn, kind=None, scope=None, limit: int = 200) -> list:
    """Return trust entries, optionally of one kind or scope."""
    query = "SELECT * FROM allowlist WHERE 1 = 1"
    params = []
    if kind:
        query += " AND kind = ?"
        params.append(kind)
    if scope:
        query += " AND scope = ?"
        params.append(scope)
    query += " ORDER BY kind, scope, domain LIMIT ?"
    params.append(int(limit))
    return [dict(row) for row in conn.execute(query, params).fetchall()]
