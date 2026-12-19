"""Enrichment and triage: turning a list of names into a short queue.

Collection answers "does this name exist anywhere". Enrichment answers the
question that decides what anyone does about it, and the answers are not
symmetric. A lookalike that resolves to an address shared with twenty other
brands is a parking cluster and can wait. The same name with a mail exchanger
is somebody preparing to receive mail as the bank, which is business email
compromise preparation and cannot wait. In the research's own data, six of the
seven registered lookalikes sat on one address and exactly one published an MX
record, so the two cases differ by a single DNS query.

The pass is separate from collection so it can be re-run without asking any
source for anything again, and so a resolver outage never costs a candidate.

Three states, never two. A record is PRESENT, conclusively ABSENT, or
UNAVAILABLE because the query failed or the namespace publishes nothing. The
distinction is the same one that `empty_verified` draws for collection, one
level down: a timeout is not evidence of absence, and a name must never be
filed as parked because a resolver was slow. Where evidence is incomplete the
class is `unknown` and the name stays in the queue.
"""

from __future__ import annotations

import datetime as dt
import json

from . import dnsq, normalise
from .connect import base

PRESENT = "present"
ABSENT = "absent"
UNAVAILABLE = "unavailable"

HIGH = "high"
MEDIUM = "medium"
LOW = "low"

# Most serious first. The order is the triage policy.
BEC_PREPARATION = "bec_preparation"
MAIL_CAPABLE = "mail_capable"
WEB_PHISHING = "web_phishing"
FRESH_REGISTRATION = "fresh_registration"
LIVE_UNCLASSIFIED = "live_unclassified"
BULK_PARKING = "bulk_parking"
PARKED = "parked"
UNKNOWN = "unknown"

# Not a verdict: a row enrichment created rather than collection, such as a
# nameserver. It groups campaigns and never queues as a candidate.
INFRASTRUCTURE = "infrastructure"

PRIORITY = {
    BEC_PREPARATION: HIGH,
    MAIL_CAPABLE: MEDIUM,
    WEB_PHISHING: HIGH,
    FRESH_REGISTRATION: HIGH,
    LIVE_UNCLASSIFIED: MEDIUM,
    BULK_PARKING: LOW,
    PARKED: LOW,
    UNKNOWN: MEDIUM,
}

MEANING = {
    BEC_PREPARATION: ("publishes a third-party mail exchanger: somebody went "
                      "and configured a mail provider for it"),
    MAIL_CAPABLE: ("publishes a mail exchanger pointing at itself, which is "
                   "what shared hosting sets by default, so it can receive "
                   "mail but nobody need have intended it to"),
    WEB_PHISHING: "resolves and holds a certificate: a site is standing up",
    FRESH_REGISTRATION: "registered within the last 7 days",
    LIVE_UNCLASSIFIED: "resolves, but nothing yet says what it is for",
    BULK_PARKING: "shares an address with other brands' lookalikes",
    PARKED: "registered and inert: no address, no mail",
    UNKNOWN: "not enough conclusive evidence to say",
}

FRESH_DAYS = 7
SHARED_MINIMUM = 2
BATCH = 500


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _state(answer) -> tuple:
    """PRESENT, ABSENT or UNAVAILABLE, with whatever records came back.

    An MX answer arrives as (preference, exchange) pairs, so the exchange is
    taken out: the preference orders a sender's attempts and says nothing about
    intent, while the exchange is a name the rest of the pipeline can resolve,
    link and group on.
    """
    if answer.status == dnsq.OK and answer.records:
        return PRESENT, [_record_value(record) for record in answer.records]
    if answer.conclusive:
        return ABSENT, []
    return UNAVAILABLE, []


def _record_value(record) -> str:
    if isinstance(record, tuple) and len(record) == 2:
        return str(record[1])
    return str(record)


def _sends_mail(answer) -> tuple:
    """Whether the name publishes a sender policy, which is preparation to send.

    Receiving and sending are different intents and are recorded separately. A
    lookalike that publishes SPF has been configured by somebody who intends it
    to pass authentication somewhere.
    """
    state, records = _state(answer)
    if state != PRESENT:
        return state, []
    policies = [value for value in records if "v=spf1" in value.lower()]
    return (PRESENT if policies else ABSENT), policies


def _self_pointing(host: str, exchangers: list) -> bool:
    """Whether every mail exchanger belongs to the name itself.

    Shared hosting sets an MX pointing at the domain, so a lookalike on cPanel
    publishes mail.<itself> without anyone deciding to. A third-party exchanger
    is different: somebody went and configured a provider. Treating the two
    alike put a hosting default into the highest-severity class, and a class
    that over-fires at high is the one that gets a tool switched off.
    """
    if not exchangers:
        return False
    registrable = ".".join(host.split(".")[-2:]) if "." in host else host
    for exchange in exchangers:
        name = (exchange or "").strip().lower().rstrip(".")
        if not (name == host or name == registrable
                or name.endswith("." + registrable)):
            return False
    return True


def collect_dns(resolver, host: str) -> dict:
    """Every DNS fact enrichment needs about one name, in one place."""
    resolves, addresses = _state(resolver.addresses(host))
    mail, exchangers = _state(resolver.mx(host))
    delegation, nameservers = _state(resolver.query(host, "NS"))
    sends, policies = _sends_mail(resolver.txt(host))
    return {
        "resolves": resolves,
        "addresses": addresses,
        "mail": mail,
        "exchangers": exchangers,
        "mail_self_pointing": _self_pointing(host, exchangers),
        "delegation": delegation,
        "nameservers": nameservers,
        "sends": sends,
        "sender_policies": policies,
    }


def certificate_state(conn, obs_id: str) -> str:
    """Whether a certificate was seen for this name, from what was collected.

    No network call. Certificate transparency is a collection source and asking
    it here would make enrichment depend on an outage it was designed to
    survive.
    """
    row = conn.execute(
        """SELECT COUNT(*) AS n FROM observation_links l
             JOIN collection_observations o ON o.id = l.to_id
            WHERE l.from_id = ? AND o.type = 'certificate'""",
        (obs_id,),
    ).fetchone()
    if row and row["n"]:
        return PRESENT
    return UNAVAILABLE


REGISTRATION_CONNECTORS = ("rdap", "npregistry")


def _days_since(stamp: str):
    """Whole days since a date, from either an RDAP or a registry timestamp."""
    head = (stamp or "").strip()[:10]
    try:
        when = dt.date.fromisoformat(head)
    except ValueError:
        return None
    delta = (dt.datetime.now(dt.timezone.utc).date() - when).days
    return delta if delta >= 0 else 0


def _registration_outcome(conn, canonical: str) -> str:
    """What a registration source last said about this name, if anything."""
    row = conn.execute(
        f"""SELECT status, detail FROM query_log
             WHERE selector_value = ?
               AND connector IN ({','.join('?' * len(REGISTRATION_CONNECTORS))})
             ORDER BY started_at DESC LIMIT 1""",
        (canonical, *REGISTRATION_CONNECTORS),
    ).fetchone()
    if row is None:
        return ""
    if row["status"] == "not_covered":
        return row["detail"] or "no registration source covers this namespace"
    if row["status"] == "empty_verified":
        return "the registry holds no record for this name"
    if row["status"] in ("failed", "rate_limited", "empty_unverified"):
        return f"the last lookup did not settle it: {row['detail'] or row['status']}"
    return ""


def age_state(row, conn=None) -> dict:
    """Registration age, or the reason it is not known.

    An absent date is never a bare null. A null later reads as young or as old,
    whichever the reader assumes, and for .np the honest answer is that the
    date is not published by any route this tool will use (COLLECTION.md
    section 3).
    """
    facts = {}
    if row is not None:
        try:
            facts = json.loads(row["enrichment"] or "{}")
        except (TypeError, ValueError):
            facts = {}

    registered = facts.get("registered", "")
    if registered:
        days = _days_since(registered)
        if days is not None:
            return {"age": PRESENT, "age_days": days, "registered": registered,
                    "registration_source": facts.get("registration_source", "")}
        return {"age": UNAVAILABLE,
                "age_reason": f"the date {registered[:32]} could not be read"}

    floor = facts.get("registered_floor", "")
    if floor:
        # Known to be older than the threat model cares about, but the true
        # date is not published. A floor is not an age and is not treated as one.
        return {"age": "floor", "age_floor": floor,
                "age_reason": facts.get("registered_note", ""),
                "registration_source": facts.get("registration_source", "")}

    canonical = (row["canonical"] if row is not None else "") or ""
    if conn is not None and canonical:
        said = _registration_outcome(conn, canonical)
        if said:
            return {"age": UNAVAILABLE, "age_reason": said}

    suffix = (row["suffix"] or "") if row is not None else ""
    if suffix.endswith("np"):
        return {"age": UNAVAILABLE,
                "age_reason": "no registration lookup has run for this .np name "
                              "yet; .np publishes no RDAP and no zone file"}
    return {"age": UNAVAILABLE, "age_reason": "registration age not collected yet"}


def classify(facts: dict, sharing=None, brand_token: bool = False) -> dict:
    """The triage taxonomy. Only conclusive evidence may lower a priority."""
    if isinstance(sharing, int):
        sharing = {"max_owners": sharing, "all_shared": sharing >= SHARED_MINIMUM}
    sharing = sharing or {}
    max_owners = int(sharing.get("max_owners", 0))
    all_shared = bool(sharing.get("all_shared", False))

    resolves = facts.get("resolves", UNAVAILABLE)
    mail = facts.get("mail", UNAVAILABLE)
    certificate = facts.get("certificate", UNAVAILABLE)
    age_days = facts.get("age_days")
    fresh = age_days is not None and age_days <= FRESH_DAYS

    incomplete = UNAVAILABLE in (resolves, mail)

    if mail == PRESENT:
        # A third-party exchanger means somebody configured a provider. One
        # pointing at the name itself is the hosting default.
        verdict = (MAIL_CAPABLE if facts.get("mail_self_pointing")
                   else BEC_PREPARATION)
    elif resolves == PRESENT and certificate == PRESENT:
        verdict = WEB_PHISHING
    elif fresh and brand_token:
        verdict = FRESH_REGISTRATION
    elif resolves == PRESENT and all_shared and max_owners >= SHARED_MINIMUM:
        verdict = BULK_PARKING
    elif resolves == PRESENT:
        verdict = LIVE_UNCLASSIFIED
    elif resolves == ABSENT and mail == ABSENT:
        verdict = PARKED
    else:
        verdict = UNKNOWN

    # A failed query must never buy a name a lower priority than it has earned.
    if incomplete and PRIORITY[verdict] == LOW:
        verdict = UNKNOWN

    # Nor may a date. A name registered days ago that does not resolve yet is
    # being staged, not settled and inert, and "parked" would read as settled.
    if fresh and PRIORITY[verdict] == LOW:
        verdict = FRESH_REGISTRATION if brand_token else LIVE_UNCLASSIFIED

    return {
        "class": verdict,
        "priority": PRIORITY[verdict],
        "meaning": MEANING[verdict],
        "incomplete": incomplete,
        "shared_owners": max_owners,
        "all_addresses_shared": all_shared,
        "fresh": fresh,
    }


def address_sharing(conn, obs_id: str) -> dict:
    """How this name's addresses are shared, per address rather than in total.

    Taking the maximum across addresses was wrong. A name resolving both to a
    crowded parking address and to one of its own is not a parking cluster
    member: somebody gave it dedicated infrastructure, which is the more
    interesting fact. Parking is concluded only when every address it has is
    shared.

    The `node.type = 'ip'` filter is load-bearing and was added on 30 November
    2026 after measurement. `observed_for` is written by two paths: enrichment
    links a name to its address, and the record importer links a name to
    whatever a DNS answer held, nameservers and mail exchangers included,
    because `normalise.LINK_FROM` maps the `host` field to this one kind. On
    the research database 285 of 438 `observed_for` edges pointed at a
    hostname, so without the filter a name sharing its provider's nameserver
    counted as sharing an address and could be called a parking cluster
    member. `prabhubank.com` had eleven such edges and one real address.
    """
    rows = conn.execute(
        """SELECT mine.to_id AS address,
                  COUNT(DISTINCT back.from_id) AS owners
             FROM observation_links mine
             JOIN collection_observations node ON node.id = mine.to_id
             JOIN observation_links back ON back.to_id = mine.to_id
                                        AND back.kind = mine.kind
            WHERE mine.from_id = ? AND mine.kind = 'resolves_to'
              AND node.type = 'ip'
            GROUP BY mine.to_id""",
        (obs_id,),
    ).fetchall()
    if not rows:
        return {"addresses": 0, "shared": 0, "max_owners": 0, "all_shared": False}
    shared = sum(1 for row in rows if row["owners"] >= SHARED_MINIMUM)
    return {
        "addresses": len(rows),
        "shared": shared,
        "max_owners": max(row["owners"] for row in rows),
        "all_shared": shared == len(rows),
    }


def _link_nodes(conn, obs_id: str, obs_type: str, values: list, kind: str,
                run_id: str) -> None:
    """Store an address or nameserver and link the name to it."""
    for value in values:
        try:
            node = normalise.record(
                conn,
                base.Observation(type=obs_type, value=value, connector="enrich"),
                run_id=run_id,
            )
        except normalise.Rejected:
            continue
        # A nameserver or mail exchanger is infrastructure, not something
        # anyone asked about. It is stored so campaigns can group on it, and
        # marked so it never reaches the decision queue as a candidate of its
        # own. Only a name collected against a requirement belongs there.
        if node.get("new"):
            conn.execute(
                """UPDATE collection_observations SET status = ?
                    WHERE id = ? AND status = 'new'""",
                (INFRASTRUCTURE, node["id"]),
            )
        normalise.link(conn, obs_id, node["id"], kind)


def gather(conn, row, resolver, run_id: str = "") -> dict:
    """Phase one: every fact about one name, and the links it implies.

    What is already stored is kept. A registration date arrives from the rdap
    or npregistry connector through collection, and replacing the blob rather
    than adding to it would quietly throw that date away.
    """
    facts = json.loads(row["enrichment"] or "{}")
    facts.update(collect_dns(resolver, row["canonical"]))
    facts["certificate"] = certificate_state(conn, row["id"])
    facts.update(age_state(row, conn))
    facts["checked_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    _link_nodes(conn, row["id"], "ip", facts["addresses"], "resolves_to", run_id)
    _link_nodes(conn, row["id"], "hostname", facts["nameservers"],
                "delegated_to", run_id)
    _link_nodes(conn, row["id"], "hostname", facts["exchangers"],
                "mail_exchanger_of", run_id)

    conn.execute(
        "UPDATE collection_observations SET enrichment = ? WHERE id = ?",
        (json.dumps(facts, sort_keys=True), row["id"]),
    )
    return facts


def verdict_for(conn, obs_id: str, run_id: str = "") -> dict:
    """Phase two: classify one name against the evidence as it now stands.

    A change of verdict is appended to the history. A name that was parked
    yesterday and publishes a mail exchanger today is the most valuable single
    thing this tool can say, and it is only visible if the previous verdict was
    kept.
    """
    row = conn.execute(
        "SELECT * FROM collection_observations WHERE id = ?", (obs_id,)
    ).fetchone()
    if row is None:
        return {}
    facts = json.loads(row["enrichment"] or "{}")
    before = (facts.get("triage") or {}).get("class", "")
    before_priority = (facts.get("triage") or {}).get("priority", "")

    brand_token = bool((row["generator"] or "").startswith(
        ("lookalike", "combosquat", "keyword")))
    facts["triage"] = classify(facts, address_sharing(conn, obs_id), brand_token)
    # The third clock. Triage is the last thing done to a row, so this is
    # where processing ends: the gap from `ingested_at` to here is how long
    # this tool sat on something it had already collected, which is a
    # different question from how long the world knew before we did.
    conn.execute(
        "UPDATE collection_observations SET enrichment = ?, processed_at = ?"
        " WHERE id = ?",
        (json.dumps(facts, sort_keys=True), _now(), obs_id),
    )

    conn.execute(
        """UPDATE collection_observations
              SET triage_class = ?, triage_priority = ? WHERE id = ?""",
        (facts["triage"]["class"], facts["triage"]["priority"], obs_id),
    )

    after = facts["triage"]["class"]
    if after != before:
        conn.execute(
            """INSERT INTO verdict_history
                 (obs_id, class, priority, previous_class, previous_priority,
                  at, run_id)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (obs_id, after, facts["triage"]["priority"], before or None,
             before_priority or None,
             dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
             run_id or None),
        )
    return facts


def enrich_one(conn, row, resolver, run_id: str = "") -> dict:
    """Enrich a single name. Kept for one-off use; a batch uses enrich."""
    gather(conn, row, resolver, run_id=run_id)
    facts = verdict_for(conn, row["id"])
    conn.commit()
    return facts


def enrich(conn, resolver=None, limit: int = BATCH, run_id: str = "",
           only_new: bool = True) -> dict:
    """Enrich hostnames that have not been enriched, newest first.

    Re-runnable by design: pass only_new=False to refresh names already seen,
    which is how a resolver outage is repaired without re-collecting anything.
    """
    resolver = resolver or dnsq.Resolver()
    if not resolver.usable:
        return {"enriched": 0, "detail": "no resolver available", "classes": {}}

    # An enriched row always carries a triage verdict, so its presence is the
    # test. Checking for NULL would miss the '{}' a fresh row is created with.
    clause = "AND instr(COALESCE(enrichment, ''), '\"triage\"') = 0" if only_new else ""
    rows = conn.execute(
        f"""SELECT * FROM collection_observations
             WHERE type = 'hostname' AND status != ? {clause}
             ORDER BY last_seen DESC LIMIT ?""",
        (INFRASTRUCTURE, limit),
    ).fetchall()

    # Two phases, because a verdict depends on evidence the same pass is still
    # collecting. Classifying as each name was resolved gave the first name on
    # a parking cluster a different class from the other five, purely because
    # its neighbours did not exist yet.
    for row in rows:
        gather(conn, row, resolver, run_id=run_id)
    conn.commit()

    classes: dict = {}
    for row in rows:
        facts = verdict_for(conn, row["id"], run_id=run_id)
        verdict = facts.get("triage", {}).get("class", UNKNOWN)
        classes[verdict] = classes.get(verdict, 0) + 1
    conn.commit()
    return {"enriched": len(rows), "classes": classes, "detail": ""}


def reclassify(conn, limit: int = 20000, run_id: str = "") -> dict:
    """Re-run triage over stored facts, asking no source for anything.

    Shared infrastructure is a property of the set, so a name collected today
    can change what yesterday's name means. This is how that is settled without
    a single query.
    """
    rows = conn.execute(
        """SELECT id FROM collection_observations
            WHERE type = 'hostname'
              AND instr(COALESCE(enrichment, ''), '"checked_at"') > 0
            LIMIT ?""",
        (limit,),
    ).fetchall()
    changed = 0
    for row in rows:
        before = conn.execute(
            "SELECT enrichment FROM collection_observations WHERE id = ?",
            (row["id"],),
        ).fetchone()["enrichment"]
        after = verdict_for(conn, row["id"], run_id=run_id)
        if json.dumps(after, sort_keys=True) != (before or ""):
            changed += 1
    conn.commit()
    return {"reviewed": len(rows), "changed": changed}


def campaigns(conn, minimum: int = SHARED_MINIMUM) -> list:
    """Names grouped by the infrastructure they share, with the reason shown.

    Unsupervised but not opaque: a group exists because its members point at
    one address or one nameserver, and that feature is reported with it. This
    is what turns 318 hosts on one address into one finding with 318 members
    (IR-07), rather than 318 findings nobody reads.
    """
    groups = []
    for kind, reason in (("resolves_to", "resolves to the same address"),
                         ("observed_for", "shares this, and the record type"
                                          " that linked them was unknown"),
                         ("delegated_to", "delegated to the same nameserver"),
                         ("mail_exchanger_of", "shares a mail exchanger")):
        rows = conn.execute(
            """SELECT o.canonical AS shared, o.type AS shared_type,
                      COUNT(DISTINCT l.from_id) AS members,
                      GROUP_CONCAT(DISTINCT f.canonical) AS names,
                      COUNT(DISTINCT f.registrable) AS distinct_owners
                 FROM observation_links l
                 JOIN collection_observations o ON o.id = l.to_id
                 JOIN collection_observations f ON f.id = l.from_id
                WHERE l.kind = ?
                GROUP BY l.to_id HAVING members >= ?
                ORDER BY members DESC""",
            (kind, minimum),
        ).fetchall()
        for row in rows:
            names = sorted((row["names"] or "").split(","))
            # An `observed_for` edge to a hostname is a nameserver or a mail
            # exchanger the record importer linked with this kind, not an
            # address, so the reason comes from the node's type instead of
            # from the kind. Measured 30 November 2026: 27 of 40 groups were
            # reported as sharing an address when they shared a nameserver.
            stated = reason
            if kind in ("resolves_to", "observed_for") \
                    and row["shared_type"] != "ip":
                stated = "shares this nameserver or mail exchanger"
            groups.append({
                "shared": row["shared"],
                "shared_type": row["shared_type"],
                "feature": kind,
                "reason": stated,
                "members": row["members"],
                "distinct_owners": row["distinct_owners"],
                "names": names,
            })
    groups.sort(key=lambda group: group["members"], reverse=True)
    return groups


def queue(conn, priority: str = "", limit: int = 100) -> list:
    """What needs a decision, most serious first.

    An unenriched name is not silently dropped: it appears as unknown, because
    a name nobody has looked at is exactly what a queue is for.

    Ordered and filtered in SQL. An earlier version read the two thousand most
    recently seen names and sorted them in Python, so a name that became
    urgent but had not been seen lately fell outside the window and vanished
    from the queue and from the management report with it.
    """
    order = {HIGH: 0, MEDIUM: 1, LOW: 2}
    clause = ""
    params: list = []
    if priority:
        clause = "AND COALESCE(triage_priority, ?) = ?"
        params = [MEDIUM, priority]
    rows = conn.execute(
        f"""SELECT * FROM collection_observations
             WHERE type = 'hostname' AND status IN ('new', 'open') {clause}
             ORDER BY CASE COALESCE(triage_priority, ?)
                        WHEN ? THEN 0 WHEN ? THEN 1 ELSE 2 END,
                      COALESCE(json_extract(enrichment, '$.model.score'), -1) DESC,
                      last_seen DESC
             LIMIT ?""",
        (*params, MEDIUM, HIGH, MEDIUM, limit),
    ).fetchall()

    items = []
    for row in rows:
        facts = json.loads(row["enrichment"] or "{}")
        triage = facts.get("triage") or {
            "class": UNKNOWN, "priority": MEDIUM, "meaning": "not yet enriched",
            "incomplete": True, "shared_owners": 0,
        }
        items.append({
            # Carried so a caller can link to the evidence chain for this
            # name rather than looking it up again by its text.
            "id": row["id"],
            "host": row["canonical"],
            "registrable": row["registrable"],
            "platform": row["platform"],
            "first_seen": row["first_seen"],
            "requirement_ids": json.loads(row["requirement_ids"] or "[]"),
            "class": triage["class"],
            "priority": triage["priority"],
            "meaning": triage["meaning"],
            # The model's score, set by `nepcti rank`; it orders, never decides.
            "model_score": (facts.get("model") or {}).get("score"),
            "incomplete": triage.get("incomplete", False),
            "addresses": facts.get("addresses", []),
            "exchangers": facts.get("exchangers", []),
        })
    # Priority first, then the model's score, highest first; the name only
    # breaks ties, so an unranked queue keeps its old alphabetical order.
    items.sort(key=lambda item: (order.get(item["priority"], 3),
                                 -(item["model_score"] if item["model_score"] is not None else -1),
                                 item["host"]))
    return items[:limit]


def summary(conn) -> dict:
    """Counts by class and priority, for the requirements board."""
    rows = conn.execute(
        """SELECT enrichment FROM collection_observations
            WHERE type = 'hostname' AND status IN ('new', 'open')"""
    ).fetchall()
    classes: dict = {}
    priorities: dict = {HIGH: 0, MEDIUM: 0, LOW: 0}
    enriched = 0
    incomplete = 0
    for row in rows:
        facts = json.loads(row["enrichment"] or "{}")
        triage = facts.get("triage")
        if not triage:
            classes[UNKNOWN] = classes.get(UNKNOWN, 0) + 1
            priorities[MEDIUM] += 1
            continue
        enriched += 1
        classes[triage["class"]] = classes.get(triage["class"], 0) + 1
        priorities[triage["priority"]] = priorities.get(triage["priority"], 0) + 1
        if triage.get("incomplete"):
            incomplete += 1
    return {"total": len(rows), "enriched": enriched, "incomplete": incomplete,
            "classes": classes, "priorities": priorities}
