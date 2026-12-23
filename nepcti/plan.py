"""Materialising a run: what will be asked, of whom, within what budget.

A run does not improvise. It resolves assets, expands selectors, pairs them with
connectors that can take them, drops what was answered recently, orders by
priority, trims to the budget, and records what it trimmed. Then it executes.

Two requirements can ask the same question of the same source. The audit found
exactly that between IR-02 and IR-07, and between IR-03 and IR-08: different
questions, identical queries. The planner issues such a query once and credits
the answer to every requirement that asked for it.
"""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timedelta, timezone

from . import connect, expand, normalise, requirements as req
from .connect import base

# How long a single run may take. The budget is computed from this and the
# connectors' own rates, rather than being a number someone guessed: DNS answers
# 600 a minute and crt.sh 20, so one flat cap would either starve DNS or flood
# crt.sh.
DEFAULT_RUN_MINUTES = 30

# Which work is worth doing first when a budget cannot cover everything. The
# institution's own names come before anything generated, and a generated
# lookalike comes before a speculative combination.
GENERATOR_RANK = {"identity": 0, "keyword": 1, "package": 2, "person": 2,
                  "netblock": 2, "combosquat": 9}
LOOKALIKE_RANK = 5
# How long an answer stands before the same question is worth asking again.
CACHE_HOURS = {"hourly": 1, "daily": 20, "weekly": 140, "monthly": 600,
               "manual": 20}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Query:
    """One connector, one selector, and every requirement that wants it."""

    __slots__ = ("connector", "selector", "requirements", "priority")

    def __init__(self, connector, selector, requirement_id, priority):
        self.connector = connector
        self.selector = selector
        self.requirements = [requirement_id]
        self.priority = priority

    @property
    def key(self):
        """Return what makes two planned queries the same: connector, selector type and value."""
        return (self.connector, self.selector.type, self.selector.value)

    def also_wanted_by(self, requirement_id, priority):
        """Note that another requirement needs this query, keeping the most urgent priority."""
        if requirement_id not in self.requirements:
            self.requirements.append(requirement_id)
        self.priority = min(self.priority, priority)


def _recent(conn, hours: int) -> set:
    """Queries already answered inside the cache window.

    Only a conclusive answer counts. An unverified empty is re-asked, because
    not knowing is not an answer and caching it would make a broken source look
    like a quiet one for as long as the window lasts.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    rows = conn.execute(
        """SELECT connector, selector_type, selector_value FROM query_log
           WHERE started_at >= ? AND status IN (?, ?, ?)""",
        # A namespace RDAP does not serve will not be served tomorrow either,
        # so a not_covered answer is as reusable as a real one.
        (since, base.OK, base.EMPTY_VERIFIED, base.NOT_COVERED),
    ).fetchall()
    return {(r["connector"], r["selector_type"], r["selector_value"]) for r in rows}


def budget_for(connector_ids, minutes: int = DEFAULT_RUN_MINUTES,
               settings=None) -> dict:
    """How many queries each connector can answer inside one run."""
    out = {}
    for connector_id in connector_ids:
        source = connect.get(connector_id, (settings or {}).get(connector_id, {}))
        if source is None:
            continue
        per_minute = max(1, int(source.rate.get("per_minute", 60)))
        per_day = int(source.rate.get("per_day", 10 ** 9))
        out[connector_id] = max(1, min(per_minute * minutes, per_day))
    return out


def _rank(selector) -> int:
    return GENERATOR_RANK.get(selector.generator, LOOKALIKE_RANK)


def _add(queries, connector_id, selectors, row) -> None:
    """One query per selector, shared by every requirement that asks it."""
    for selector in selectors:
        query = Query(connector_id, selector, row["id"], row["priority"])
        existing = queries.get(query.key)
        if existing:
            existing.also_wanted_by(row["id"], row["priority"])
        else:
            queries[query.key] = query


def _interleave(queries: list) -> list:
    """Take turns across connectors, keeping each connector's own order.

    Queries run one after another, so a priority order that put 200 crt.sh
    lookups (about 19 s each) first left every other source waiting an hour.
    Round robin means a deadline cuts every source a little rather than
    starving all but one.
    """
    lanes: dict = {}
    for query in queries:
        lanes.setdefault(query.connector, []).append(query)
    out, index = [], 0
    while lanes:
        for connector in list(lanes):
            lane = lanes[connector]
            if index < len(lane):
                out.append(lane[index])
            else:
                del lanes[connector]
        index += 1
    return out


def build(conn, requirement_rows=None, budget=None, settings=None,
          minutes: int = DEFAULT_RUN_MINUTES) -> dict:
    """Plan a run without executing it.

    budget may be an integer, which caps the whole run, or None, which gives
    each connector the number of queries its own rate allows inside `minutes`.
    """
    settings = settings or {}
    accepts = connect.accepts_map(settings)
    answers = connect.answers_map(settings)
    rows = requirement_rows if requirement_rows is not None else [
        r for r in req.listing(conn) if r["enabled"]
    ]

    queries, skipped = {}, []
    for row in rows:
        body = req.body_of(row)
        scope = body.get("asset_scope", {}).get("types") or None
        # Scoping by id is load-bearing: without it here, a requirement
        # narrowed to nine critical domains would plan queries for all eighty,
        # which is both a wasted budget and a different question from the one
        # that was asked.
        scope_ids = body.get("asset_scope", {}).get("ids") or None
        named = body.get("connectors", "auto")
        # D1 for the planner too: with `connectors: auto`, a source must be
        # able to answer what the requirement needs, not merely accept its
        # selector type. Without this the research replay (archive) took
        # 40,075 of 53,066 queries in a 10-minute run on 8 Dec 2026.
        needs = set(body.get("needs") or [])

        for selector_spec in body.get("selectors", []):
            selectors = expand.expand(conn, selector_spec["generator"],
                                      selector_spec.get("params"), scope,
                                      asset_ids=scope_ids)
            if not selectors:
                skipped.append(
                    f"{row['id']}: {selector_spec['generator']} produced nothing, "
                    "because no asset of the type it needs is declared")
                continue

            # One generator may produce several selector types (a channels
            # selector names Telegram channels and subreddits at once), so
            # each type finds its own connectors.
            by_type: dict = {}
            for selector in selectors:
                by_type.setdefault(selector.type, []).append(selector)
            for selector_type, group in by_type.items():
                if named == "auto":
                    usable = [c for c, takes in accepts.items()
                              if selector_type in takes
                              and (not needs or answers.get(c, set()) & needs)]
                else:
                    usable = [c for c in named
                              if c in accepts and selector_type in accepts[c]]
                if not usable:
                    skipped.append(
                        f"{row['id']}: nothing installed takes a "
                        f"{selector_type} selector")
                    continue
                for connector_id in usable:
                    _add(queries, connector_id, group, row)

    planned = list(queries.values())

    window = max(CACHE_HOURS.get(r["schedule"], 20) for r in rows) if rows else 20
    cached = _recent(conn, window)
    fresh = [q for q in planned if q.key not in cached]
    reused = len(planned) - len(fresh)

    # Stable sort on priority then generator rank only. Insertion order already
    # follows the variant generator, which runs its cheapest and highest-value
    # algorithms first, so sorting on the hostname itself would throw that away
    # and spend a trimmed budget on whatever happens to start with a digit.
    fresh.sort(key=lambda q: (q.priority, _rank(q.selector)))

    if isinstance(budget, int):
        kept, trimmed = fresh[:budget], max(0, len(fresh) - budget)
    else:
        allowance = budget_for({q.connector for q in fresh}, minutes, settings)
        kept, used = [], {}
        for query in fresh:
            spent = used.get(query.connector, 0)
            if spent >= allowance.get(query.connector, 0):
                continue
            used[query.connector] = spent + 1
            kept.append(query)
        trimmed = len(fresh) - len(kept)

    return {
        "queries": _interleave(kept),
        "planned": len(planned),
        "reused": reused,
        "trimmed": trimmed,
        "skipped": skipped,
        "requirements": [r["id"] for r in rows],
    }


def execute(conn, plan, actor: str = "scheduler", settings=None,
            on_observation=None, store_observations: bool = True,
            deadline_seconds: float | None = None) -> dict:
    """Run a plan, logging every query with one of the five outcomes.

    Observations are normalised and stored as they arrive, so a run that is
    interrupted keeps what it had already learned.
    """
    settings = settings or {}
    run_id = f"run-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{secrets.token_hex(3)}"
    conn.execute(
        """INSERT INTO collection_runs (id, started_at, status, requirements, planned,
                             trimmed, actor)
           VALUES (?, ?, 'running', ?, ?, ?, ?)""",
        (run_id, _now(), ",".join(plan["requirements"]), plan["planned"],
         plan["trimmed"], actor),
    )
    conn.commit()

    sink = normalise.sink(conn, run_id) if store_observations else None
    sources, health = {}, {}
    issued = observations = 0
    tally = {status: 0 for status in base.STATUSES}

    clock = time.monotonic()
    left_for_later = 0
    for position, query in enumerate(plan["queries"]):
        # The time the operator asked for is wall-clock time. Until 8 Dec 2026
        # "10 minutes" meant ten minutes per source, run one after another.
        if deadline_seconds and time.monotonic() - clock > deadline_seconds:
            left_for_later = len(plan["queries"]) - position
            break
        source = sources.get(query.connector)
        if source is None:
            source = connect.get(query.connector, settings.get(query.connector, {}))
            sources[query.connector] = source
            if source is not None:
                # One health check per source per run, before anything is
                # believed. A source that is down must not contribute empties.
                health[query.connector] = source.cached_health()
        if source is None:
            continue

        started = time.monotonic()
        started_at = _now()
        try:
            result = source.search(query.selector)
        except Exception as error:                      # noqa: BLE001
            # A connector that raises must not end the run. Its own queries fail
            # and everything else continues.
            result = base.Result(base.FAILED, detail=f"{type(error).__name__}: {error}"[:200])

        # A source that could not prove it is answering may not claim a real
        # zero, whatever it returned.
        if result.status == base.EMPTY_VERIFIED and not health.get(
                query.connector, base.Health()).trusts_empty:
            result = base.Result(base.EMPTY_UNVERIFIED,
                                 detail="the source could not prove it was answering")

        elapsed = int((time.monotonic() - started) * 1000)
        issued += 1
        tally[result.status] += 1
        observations += len(result.observations)

        conn.execute(
            """INSERT INTO query_log (run_id, requirement_ids, connector,
                   selector_type, selector_value, generator, status,
                   observations, detail, started_at, duration_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (run_id, ",".join(query.requirements), query.connector,
             query.selector.type, query.selector.value, query.selector.generator,
             result.status, len(result.observations), result.detail[:300],
             started_at, elapsed),
        )

        for observation in result.observations:
            if sink:
                sink(observation, query)
            if on_observation:
                on_observation(observation, query)

        if issued % 50 == 0:
            conn.commit()

    # A checkpoint advances only past work that succeeded. A run that failed
    # everywhere must not record itself as having covered its requirements.
    conclusive = tally[base.OK] + tally[base.EMPTY_VERIFIED]
    uncovered = tally[base.NOT_COVERED]
    if issued == 0:
        status = "not_covered" if uncovered else "empty"
    elif conclusive == 0:
        status = "failed"
    elif tally[base.FAILED] or tally[base.EMPTY_UNVERIFIED] or tally[base.RATE_LIMITED]:
        status = "partial"
    else:
        status = "ok"

    detail = json.dumps({"by_status": tally,
                         "health": {k: v.status for k, v in health.items()},
                         "left_for_later": left_for_later})
    conn.execute(
        """UPDATE collection_runs SET finished_at = ?, status = ?, issued = ?,
               observations = ?, detail = ? WHERE id = ?""",
        (_now(), status, issued, observations, detail, run_id),
    )

    if status in ("ok", "partial"):
        for requirement_id in plan["requirements"]:
            conn.execute(
                "UPDATE requirements SET last_run_at = ? WHERE id = ?",
                (_now(), requirement_id),
            )
        for connector_id in sources:
            conn.execute(
                """INSERT INTO connector_state (connector, requirement_id,
                       last_run_at, last_success_at)
                   VALUES (?, '*', ?, ?)
                   ON CONFLICT(connector, requirement_id) DO UPDATE SET
                       last_run_at = excluded.last_run_at,
                       last_success_at = excluded.last_success_at""",
                (connector_id, _now(), _now()),
            )
    conn.commit()

    stored = dict(sink.tally) if sink else {}
    if stored:
        stored["dropped_fields"] = sorted(stored.get("dropped_fields", set()))
    return {"run_id": run_id, "status": status, "issued": issued,
            "observations": observations, "stored": stored, "by_status": tally,
            "health": {k: v.status for k, v in health.items()},
            "trimmed": plan["trimmed"], "reused": plan["reused"],
            "skipped": plan["skipped"]}


def due(conn) -> list:
    """Enabled requirements whose schedule says they should run now.

    Due is asked of the period, not of the staleness tolerance. Using the
    tolerance made a daily requirement wait thirty-seven hours and then report
    itself stale in the same breath.
    """
    return [row for row in req.listing(conn)
            if row["enabled"] and req.is_due(row)]
