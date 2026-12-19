"""The step that closes the lifecycle: was any of this worth doing.

Five of the six lifecycle steps produce something. This one asks whether what
was produced helped, and it is the step most tools skip, which is why most
tools cannot say whether their own collection is working.

Every number here is measured from what the tool recorded, and every number
that cannot be measured says so rather than being estimated. Two of the six
metrics in DESIGN.md section 9 are of that kind and are reported as not
measurable yet, with the reason:

  detection lead time   needs the bank's own resolver logs to say when a name
                        was first reached, which only learning mode supplies
  rule efficacy         needs the SIEM to say whether an exported rule ever
                        fired, which means a reply the tool cannot make for
                        itself

The headline is time to detection, and it has a measured baseline to beat.
During the research, connectipss-sample.dpdns.org held a certificate from 19 September
and was found by hand on 18 October: twenty-nine days. Any figure this produces
is reported against that, and against the honest limit that a free subdomain
service publishes no registration event at all, so for names like that one the
certificate is the first observable moment and nothing can precede it.
"""

from __future__ import annotations

import datetime as dt
import json
import statistics

from . import enrich, normalise, requirements as req

# Measured during the research: certificate issued 19 Sep 2026, found by hand
# on 18 Oct 2026.
BASELINE_DAYS = 29
BASELINE_NAME = "connectipss-sample.dpdns.org"

NOT_MEASURABLE = {
    "detection_lead_time": (
        "needs the institution's own resolver logs, so it is available only "
        "where learning mode has been run"),
    "rule_efficacy": (
        "needs the SIEM to report whether an exported rule ever fired, which "
        "is a reply this tool cannot make on its own behalf"),
}


def plural(count: int, singular: str, plural_form: str = "") -> str:
    """"1 name" and "2 names". Written once, because getting it wrong in a
    report is the first thing a reader notices."""
    word = singular if count == 1 else (plural_form or singular + "s")
    return f"{count} {word}"


def _days(earlier: str, later: str):
    """Whole days between two stored timestamps, or None if either is unusable."""
    first = normalise.canonical_time(earlier)
    second = normalise.canonical_time(later)
    if not first or not second:
        return None
    try:
        start = dt.datetime.fromisoformat(first)
        end = dt.datetime.fromisoformat(second)
    except ValueError:
        return None
    delta = (end - start).total_seconds() / 86400
    return delta if delta >= 0 else None


# Sources whose own date is an **event** rather than the moment they looked.
# A certificate's notBefore and a registration date are facts about when a
# thing came into existence; a scan index, a phishing feed, a channel post and
# a search result are facts about when somebody else noticed. Only the first
# kind can tell this tool how long something went unnoticed.
EVENT_DATED_SOURCES = {"crtsh", "certwatch", "rdap", "npregistry", "nrd",
                       "archive", "leaksite"}


def _certificate_dates(conn) -> dict:
    """The earliest certificate held for each name, in one query.

    Asked per name this was a query per row, which is fine at four hundred
    names and not fine at a hundred thousand generated ones.

    Where no registration date is obtainable, a certificate is the earliest
    moment a name can be shown to have existed. For .np and .ph it is the only
    such moment there is.
    """
    rows = conn.execute(
        """SELECT l.from_id AS owner, MIN(o.first_seen) AS earliest
             FROM observation_links l
             JOIN collection_observations o ON o.id = l.to_id
            WHERE o.type = 'certificate'
            GROUP BY l.from_id"""
    ).fetchall()
    return {row["owner"]: row["earliest"] for row in rows if row["earliest"]}


def time_to_detection(conn) -> dict:
    """How long a name existed before this tool surfaced it.

    Measured from the earliest moment the outside world could have known, to
    the moment this tool recorded the name. Those are two different clocks and
    conflating them was D11: a certificate-discovered name carried the
    certificate date as its `first_seen`, so the gap read zero.

    Measured from the earliest moment the name can be shown to have existed,
    which is its registration date where one is obtainable and its first
    certificate otherwise. For a .np name no registration date is published,
    and for a free subdomain service no registration event exists at all, so
    the population is split rather than averaged into one misleading number.
    """
    rows = conn.execute(
        """SELECT id, canonical, suffix, platform, first_seen, ingested_at,
                  source_time, sources, enrichment
             FROM collection_observations
            WHERE type = 'hostname' AND status != ?""",
        (enrich.INFRASTRUCTURE,),
    ).fetchall()

    certificates = _certificate_dates(conn)
    from_registration, from_certificate = [], []
    no_earlier_event = 0
    undated = 0

    for row in rows:
        try:
            facts = json.loads(row["enrichment"] or "{}")
        except ValueError:
            facts = {}
        # When **this tool** surfaced it, which is `ingested_at` and not
        # `first_seen`. For a name found through certificate transparency
        # `first_seen` is the certificate's own date, so measuring the gap
        # between them answered zero days and the headline figure of the whole
        # project measured nothing. Rows from before the three clocks existed
        # fall back to `first_seen`, which is the honest best available and is
        # counted as such.
        surfaced = row["ingested_at"] or row["first_seen"]
        registered = facts.get("registered")

        if registered:
            gap = _days(registered, surfaced)
            if gap is not None:
                from_registration.append((row["canonical"], gap))
                continue

        # The source's own date, but only from a source whose date means
        # "the earliest the world could have known". That is not every
        # source: crt.sh gives a certificate's notBefore and RDAP gives a
        # registration date, which are events, while urlscan gives the moment
        # somebody else happened to scan and a channel gives the moment
        # somebody happened to post. Measuring from the second kind would
        # understate the gap and call it a measurement, so those names stay in
        # the buckets they were in before: unmeasurable, and counted.
        #
        # Measured 30 November 2026: **nothing in this tool creates a
        # `certificate` observation.** The crt.sh connector declares it
        # produces them and emits hostname rows only, so the join above always
        # returned nothing and this whole branch was unreachable: the live
        # database reported 0 measured and 869 undated. `source_time` carries
        # the same date on the hostname row, which is why the three clocks
        # make the join unnecessary rather than something to go and build.
        sources = set(json.loads(row["sources"] or "[]")) if "sources" in \
            row.keys() else set()
        event_dated = bool(sources & EVENT_DATED_SOURCES)
        certificate = certificates.get(row["id"], "") or (
            (row["source_time"] or "") if event_dated else "")
        if certificate:
            gap = _days(certificate, surfaced)
            if gap is not None:
                from_certificate.append((row["canonical"], gap))
                continue

        if row["platform"]:
            # A free subdomain service publishes no registration event, so the
            # certificate is the first observable moment and nothing precedes
            # it. Counted, not averaged in as a zero.
            no_earlier_event += 1
            continue
        undated += 1

    def describe(pairs):
        """Always the same keys. An empty measurement that omits them makes
        every consumer guard for itself, and one of them will forget."""
        values = [gap for _, gap in pairs]
        if not values:
            return {"count": 0, "median_days": None, "worst_days": None,
                    "best_days": None, "worst_name": ""}
        return {
            "count": len(values),
            "median_days": round(statistics.median(values), 1),
            "worst_days": round(max(values), 1),
            "best_days": round(min(values), 1),
            "worst_name": max(pairs, key=lambda pair: pair[1])[0],
        }

    return {
        "baseline_days": BASELINE_DAYS,
        "baseline_name": BASELINE_NAME,
        "from_registration": describe(from_registration),
        "from_certificate": describe(from_certificate),
        "no_earlier_event": no_earlier_event,
        "undated": undated,
        "note": ("a platform-hosted name has no registration event to measure "
                 "from, so its certificate is the earliest possible signal"),
    }


def coverage_matrix(conn, available=None) -> dict:
    """Which sources can answer which requirements, and where the gaps are.

    A Collection Management Framework, rendered from the tool's own state
    rather than maintained by hand in a document, which is how every published
    example of one exists (RESEARCH.md section 7).
    """
    from . import connect

    available = available if available is not None else req.installed_connectors()
    board = req.board(conn, available)
    connectors = sorted(item["id"] for item in connect.describe_all())

    rows = []
    for entry in board:
        answering = sorted(set(entry["connectors"]) & set(connectors))
        rows.append({
            "id": entry["id"],
            "question": entry["question"],
            "enabled": entry["enabled"],
            "status": entry["status"],
            "connectors": answering,
            "gap": not answering,
            "reasons": entry.get("reasons", []),
        })

    used = {name for row in rows for name in row["connectors"]}
    return {
        "requirements": rows,
        "connectors": connectors,
        "unused_connectors": sorted(set(connectors) - used),
        "gaps": [row["id"] for row in rows if row["gap"]],
        "answered": len([row for row in rows if row["status"] == "covered"]),
        "total": len(rows),
    }


def analyst_burden(conn, days: int = 7) -> dict:
    """How much work the tool made, and how much of it was worth making."""
    since = (dt.datetime.now(dt.timezone.utc)
             - dt.timedelta(days=days)).isoformat(timespec="seconds")

    queued = conn.execute(
        """SELECT COUNT(*) AS n FROM verdict_history WHERE at >= ?""",
        (since,),
    ).fetchone()["n"]
    decided = conn.execute(
        """SELECT COUNT(*) AS n FROM audit
            WHERE action IN ('confirm', 'reject') AND at >= ?""",
        (since,),
    ).fetchone()["n"]
    confirmed = conn.execute(
        """SELECT COUNT(*) AS n FROM audit
            WHERE action = 'confirm' AND at >= ?""",
        (since,),
    ).fetchone()["n"]
    waiting = conn.execute(
        """SELECT COUNT(*) AS n FROM collection_observations
            WHERE type = 'hostname' AND status IN ('new', 'open')"""
    ).fetchone()["n"]
    urgent = conn.execute(
        """SELECT COUNT(*) AS n FROM collection_observations
            WHERE type = 'hostname' AND status IN ('new', 'open')
              AND triage_priority = ?""",
        (enrich.HIGH,),
    ).fetchone()["n"]

    return {
        "days": days,
        "verdicts_recorded": queued,
        "decisions_made": decided,
        "confirmed": confirmed,
        "rejected": decided - confirmed,
        "precision": round(confirmed / decided, 3) if decided else None,
        "waiting": waiting,
        "urgent_waiting": urgent,
        "note": ("precision here is the share of decisions that confirmed "
                 "something, not an accuracy: the analyst is the ground truth "
                 "and there is no second rater"),
    }


def false_positive_cost(conn, days: int = 7) -> dict:
    """Which rules an analyst had to overrule, and how often.

    Grouped by rule and not by the reason the analyst typed. Two exceptions
    against the same rule written up in different words are one expensive
    rule, and grouping on free text reported them as two unrelated events,
    which is precisely the thing this metric exists to surface.
    """
    since = (dt.datetime.now(dt.timezone.utc)
             - dt.timedelta(days=days)).isoformat(timespec="seconds")
    rows = conn.execute(
        """SELECT rules_overridden, reason, host FROM audit
            WHERE action = 'exception' AND at >= ?""",
        (since,),
    ).fetchall()

    by_rule: dict = {}
    for row in rows:
        names = [part.strip() for part in (row["rules_overridden"] or "").split(",")
                 if part.strip()] or ["(no rule recorded)"]
        for name in names:
            entry = by_rule.setdefault(name, {"rule": name, "count": 0,
                                              "examples": []})
            entry["count"] += 1
            if row["reason"] and len(entry["examples"]) < 3:
                entry["examples"].append(row["reason"])

    ranked = sorted(by_rule.values(), key=lambda item: -item["count"])
    return {
        "days": days,
        "exceptions": len(rows),
        "by_rule": ranked[:10],
        "most_expensive": ranked[0]["rule"] if ranked else "",
    }


def report(conn, days: int = 7) -> dict:
    """Every metric, with the unmeasurable ones named as such."""
    return {
        "time_to_detection": time_to_detection(conn),
        "coverage": coverage_matrix(conn),
        "burden": analyst_burden(conn, days=days),
        "false_positives": false_positive_cost(conn, days=days),
        "not_measurable": NOT_MEASURABLE,
    }


def summarise(data: dict) -> str:
    """The feedback step as a page, for whoever has to tune the programme."""
    ttd = data["time_to_detection"]
    cover = data["coverage"]
    burden = data["burden"]
    lines = ["FEEDBACK", ""]

    lines.append("TIME TO DETECTION")
    lines.append(f"  Manual baseline: {ttd['baseline_days']} days, measured on "
                 f"{ttd['baseline_name']}")
    for key, label in (("from_registration", "From registration"),
                       ("from_certificate", "From first certificate")):
        part = ttd[key]
        if part["count"]:
            lines.append(f"  {label}, {plural(part['count'], 'name')}: median "
                         f"{part['median_days']} days, worst "
                         f"{part['worst_days']} ({part['worst_name']})")
    if not (ttd["from_registration"]["count"] or ttd["from_certificate"]["count"]):
        lines.append("  No name yet carries both an earlier event and a "
                     "first-seen time, so this is not measurable yet")
    if ttd["no_earlier_event"]:
        lines.append(f"  {plural(ttd['no_earlier_event'], 'name')} sit on a "
                     "platform that publishes no registration event, so "
                     "nothing can precede their certificate")
    if ttd["undated"]:
        lines.append(f"  {plural(ttd['undated'], 'name')} have no obtainable "
                     "registration date, which for .np and .ph is structural")
    lines.append("")

    lines.append("COVERAGE")
    lines.append(f"  {cover['answered']} of {cover['total']} requirements "
                 "answered by a source that ran")
    for gap in cover["gaps"]:
        lines.append(f"  no source can answer {gap}")
    if cover["unused_connectors"]:
        lines.append(f"  connectors nothing asks for: "
                     f"{', '.join(cover['unused_connectors'])}")
    lines.append("")

    lines.append(f"ANALYST BURDEN, LAST {burden['days']} DAYS")
    lines.append(f"  {plural(burden['verdicts_recorded'], 'verdict')} "
                 f"recorded, "
                 f"{plural(burden['decisions_made'], 'decision')} made")
    if burden["precision"] is not None:
        lines.append(f"  {burden['confirmed']} confirmed, "
                     f"{burden['rejected']} rejected")
    lines.append(f"  {burden['waiting']} waiting, "
                 f"{burden['urgent_waiting']} of them urgent")
    lines.append("")

    costs = data["false_positives"]
    if costs["exceptions"]:
        lines.append("WHAT THE ANALYST HAD TO OVERRULE")
        for item in costs["by_rule"]:
            lines.append(f"  {item['rule']:8} "
                         f"{plural(item['count'], 'exception')}")
            for example in item["examples"][:2]:
                lines.append(f"      {example}")
        lines.append(f"  The most expensive rule was "
                     f"{costs['most_expensive']}.")
        lines.append("")

    lines.append("NOT MEASURABLE HERE")
    for name, reason in sorted(data["not_measurable"].items()):
        lines.append(f"  {name}: {reason}")
    return "\n".join(lines) + "\n"
