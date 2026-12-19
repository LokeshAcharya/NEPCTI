"""Analyst decisions: the step where a person, not the engine, decides.

The engine ranks and explains; a human confirms or rejects (PLAN.md D3). This
module is where that human action is written down, together with whatever the
engine thought at the time, so the two can be compared later.

It sits above both the rules and the trust lists, which is why the coordinating
functions live here rather than in either of them.
"""

from __future__ import annotations

import datetime as dt

from . import audit, decay, policy as policy_module, rules, trust

# Only an analyst-confirmed phishing host is ever flagged for automated
# blocking by a downstream device, which is the commitment the thesis makes.
TO_IDS_LABELS = frozenset({"phishing", "phishing_other_target"})


def _now() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat()


def confirm(
    conn,
    host: str,
    label: str,
    actor: str,
    confidence: str = "medium",
    reason: str = "",
    context=None,
    pol=None,
) -> dict:
    """Record a human confirmation and store the indicator."""
    verdict = rules.evaluate(conn, host, context=context, pol=pol)
    canonical = verdict.host
    to_ids = 1 if label in TO_IDS_LABELS else 0
    now = _now()
    conn.execute(
        "INSERT INTO indicators "
        "(host, kind, label, confidence, to_ids, detected_by, status, source, "
        " added_at, last_verified, first_seen) "
        "VALUES (?, 'indicator', ?, ?, ?, 'analyst', ?, 'review', ?, ?, ?) "
        "ON CONFLICT(host) DO UPDATE SET "
        "label = excluded.label, confidence = excluded.confidence, "
        "to_ids = excluded.to_ids, status = excluded.status, "
        "last_verified = excluded.last_verified, expires_at = NULL",
        (canonical, label, confidence, to_ids, decay.ACTIVE, now, now, now),
    )
    conn.commit()
    decay.set_expiries(conn)
    audit.record(
        conn, actor, audit.CONFIRM, host=canonical, reason=reason,
        detail={
            "label": label,
            "confidence": confidence,
            "flagged_for_detection": bool(to_ids),
            "engine_said": verdict.action,
            "engine_rules": verdict.rule_ids(),
        },
    )
    return {
        "host": canonical,
        "label": label,
        "flagged_for_detection": bool(to_ids),
        "engine_said": verdict.action,
    }


def reject(
    conn,
    host: str,
    actor: str,
    reason: str = "",
    add_to_trust: bool = False,
    subtree: bool = False,
    context=None,
    pol=None,
) -> dict:
    """Record that a human judged a flagged name to be harmless.

    The rules that were firing are written to the audit log either way, so a
    rejection never erases the fact that the engine objected.
    """
    verdict = rules.evaluate(conn, host, context=context, pol=pol)
    canonical = verdict.host
    fired = verdict.rule_ids() or [f.rule_id for f in verdict.suppressed]

    conn.execute(
        "UPDATE indicators SET status = ?, to_ids = 0, last_verified = ? WHERE host = ?",
        (decay.RETIRED, _now(), canonical),
    )
    conn.commit()

    trusted = None
    if add_to_trust:
        trusted = trust.add(
            conn, canonical, kind=trust.LEGITIMATE, source="review",
            actor=actor, note=reason, subtree=subtree, overridden=fired,
        )

    audit.record(
        conn, actor, audit.REJECT, host=canonical, reason=reason,
        rules_overridden=fired,
        detail={"engine_said": verdict.action, "added_to_trust": bool(add_to_trust)},
    )
    return {
        "host": canonical,
        "engine_said": verdict.action,
        "rules_overruled": fired,
        "trusted": trusted,
    }


def trust_domain(
    conn,
    domain: str,
    actor: str,
    kind: str = trust.LEGITIMATE,
    scope: str = trust.GLOBAL,
    subtree: bool = False,
    reason: str = "",
    context=None,
    pol=None,
) -> dict:
    """Mark a domain safe, recording any rules it was overruling.

    This is the path the interface uses, so that trusting a name the engine was
    blocking is logged as an exception rather than a silent change.
    """
    verdict = rules.evaluate(conn, domain, context=context, pol=pol)
    fired = verdict.rule_ids() if not verdict.trusted else [
        f.rule_id for f in verdict.suppressed
    ]
    return trust.add(
        conn, domain, kind=kind, scope=scope, subtree=subtree, source="manual",
        actor=actor, note=reason, overridden=fired,
    )


def queue(conn, asset_class=None, limit: int = 50, context=None, pol=None) -> list:
    """Names the engine wants a person to look at, strongest evidence first.

    Candidates that were never labelled, plus indicators that have gone stale,
    scored by the actions the policy would take.
    """
    pol = pol or policy_module.load()
    asset_class = asset_class or policy_module.DEFAULT_ASSET_CLASS
    context = context or rules.Context(conn)

    hosts = [
        row["host"]
        for row in conn.execute(
            "SELECT c.host FROM candidates c "
            "LEFT JOIN labels l ON l.host = c.host "
            "WHERE l.host IS NULL OR l.label IS NULL OR l.label = ''"
        )
    ]
    hosts += [row["host"] for row in decay.due_for_recheck(conn, limit=limit)]

    rank = {"block": 0, "alert": 1, "monitor": 2, "allow": 3}
    items = []
    for host in dict.fromkeys(hosts):
        verdict = rules.evaluate(conn, host, asset_class, context=context, pol=pol)
        if verdict.action in ("block", "alert"):
            items.append({
                "host": host,
                "action": verdict.action,
                "rules": verdict.rule_ids(),
                "reasons": [f.reason for f in verdict.findings],
            })
    items.sort(key=lambda item: (rank[item["action"]], -len(item["rules"]), item["host"]))
    return items[:limit]
