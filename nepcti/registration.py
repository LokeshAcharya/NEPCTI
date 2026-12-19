"""Registration dates, by whichever route serves the namespace.

Two paths, chosen by suffix, because Nepal has no standards-based one. Of 81
official domains, 30 are served by RDAP and 51 are served only by the .np
registry's own web form (COLLECTION.md section 1). Between them every official
domain is covered, and the earlier conclusion that Nepali institutions have no
obtainable registration data was wrong on both counts.

The route is recorded with the answer, because the two are not equally strong.
RDAP is a protocol with a published schema. The registry form is one
organisation's page that can change shape without notice, and for every domain
that predates its migration it returns a shared timestamp that is a floor
rather than a date.

Names whose namespace neither path serves, such as the six .ph lookalikes this
project found, are recorded as not covered. That is a statement about the
sources and not about the names.
"""

from __future__ import annotations

import datetime as dt
import json
import secrets
import time

from . import connect, normalise
from .connect import base

NP_SUFFIXES = (".np",)
BATCH = 100


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def route_for(host: str) -> str:
    """Which connector can date this name. RDAP for gTLDs, the registry for .np."""
    name = (host or "").strip().rstrip(".").lower()
    if not name:
        return ""
    if name.endswith(NP_SUFFIXES):
        return "npregistry"
    return "rdap"


def needs_a_date(conn, limit: int = BATCH) -> list:
    """Names with no date yet and no recent answer saying there will not be one.

    A namespace with no registration service will not grow one tomorrow, so a
    not_covered answer is not asked again. That is the same reuse the planner
    applies, kept here so this pass does not quietly undo it.
    """
    rows = conn.execute(
        """SELECT o.* FROM collection_observations o
            WHERE o.type = 'hostname'
              AND o.status != 'infrastructure'
              AND instr(COALESCE(o.enrichment, ''), '"registered"') = 0
              AND instr(COALESCE(o.enrichment, ''), '"registered_floor"') = 0
              AND NOT EXISTS (
                    SELECT 1 FROM query_log q
                     WHERE q.selector_value = o.canonical
                       AND q.connector IN ('rdap', 'npregistry')
                       AND q.status IN ('not_covered', 'empty_verified'))
            ORDER BY o.last_seen DESC LIMIT ?""",
        (limit,),
    ).fetchall()
    return rows


def look_up(conn, limit: int = BATCH, settings=None, run_id: str = "") -> dict:
    """Ask the right source for a date, for each name that still lacks one."""
    settings = settings or {}
    run_id = run_id or f"reg-{secrets.token_hex(4)}"
    rows = needs_a_date(conn, limit)
    if not rows:
        return {"asked": 0, "dated": 0, "by_status": {}, "by_route": {},
                "detail": "every name already has a date or a reason"}

    sources: dict = {}
    health: dict = {}
    tally: dict = {}
    routes: dict = {}
    dated = 0

    for row in rows:
        route = route_for(row["canonical"])
        if not route:
            continue
        source = sources.get(route)
        if route not in sources:
            source = connect.get(route, settings.get(route, {}))
            sources[route] = source
            if source is not None:
                health[route] = source.cached_health()
        if source is None:
            continue

        selector = base.Selector(type="domain", value=row["canonical"],
                                 generator="registration")
        started = time.monotonic()
        started_at = _now()
        try:
            result = source.search(selector)
        except Exception as error:                      # noqa: BLE001
            result = base.Result(
                base.FAILED, detail=f"{type(error).__name__}: {error}"[:200])

        # A source that cannot prove it is answering may not claim a real zero.
        if result.status == base.EMPTY_VERIFIED and not health.get(
                route, base.Health()).trusts_empty:
            result = base.Result(
                base.EMPTY_UNVERIFIED,
                detail="the source could not prove it was answering")

        elapsed = int((time.monotonic() - started) * 1000)
        tally[result.status] = tally.get(result.status, 0) + 1
        routes[route] = routes.get(route, 0) + 1

        conn.execute(
            """INSERT INTO query_log (run_id, requirement_ids, connector,
                   selector_type, selector_value, generator, status,
                   observations, detail, started_at, duration_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (run_id, row["requirement_ids"] or "", route, selector.type,
             selector.value, selector.generator, result.status,
             len(result.observations), result.detail[:300], started_at, elapsed),
        )

        for observation in result.observations:
            try:
                normalise.record(conn, observation, run_id=run_id)
                dated += 1
            except normalise.Rejected:
                continue
        conn.commit()

    return {"asked": sum(tally.values()), "dated": dated, "by_status": tally,
            "by_route": routes, "run_id": run_id,
            "health": {name: h.status for name, h in health.items()},
            "detail": ""}


def coverage(conn) -> dict:
    """How many names have a date, a floor, or a reason they have neither."""
    rows = conn.execute(
        """SELECT suffix, enrichment FROM collection_observations
            WHERE type = 'hostname' AND status != 'infrastructure'"""
    ).fetchall()
    report = {"total": 0, "dated": 0, "floor": 0, "unknown": 0, "by_route": {}}
    for row in rows:
        report["total"] += 1
        try:
            facts = json.loads(row["enrichment"] or "{}")
        except ValueError:
            facts = {}
        if facts.get("registered"):
            report["dated"] += 1
        elif facts.get("registered_floor"):
            report["floor"] += 1
        else:
            report["unknown"] += 1
        route = route_for(f"x.{row['suffix']}" if row["suffix"] else "")
        if route:
            report["by_route"][route] = report["by_route"].get(route, 0) + 1
    return report
