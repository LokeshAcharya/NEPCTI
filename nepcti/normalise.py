"""From whatever a connector returned to one stored observation.

Nine steps in a fixed order (DESIGN.md section 5). The order is not incidental:
canonicalising before validating would repair hostile input, and minimising
after attribution would leave personal data attached to a record that outlives
the reason it was collected.

  1. parse            in the connector
  2. extract          typed identifiers
  3. canonicalise     one form per real-world thing
  4. validate         refuse, never repair
  5. deduplicate      identity is (type, canonical)
  6. minimise         and record what was dropped
  7. attribute        requirement, run, selector, connector
  8. enrich           separately, so it can be redone without re-collecting
  9. score            the existing rule engine

Steps 1 and 9 live elsewhere. This module is 2 through 7.
"""

from __future__ import annotations

import ipaddress
import json
import secrets
from datetime import datetime, timezone

from . import normalize, safety

# Fields a connector may hand over that are never stored. Recording the names of
# what was dropped makes minimisation auditable instead of invisible, which is
# the direct answer to the project's own finding that 21 of 565 collected URLs
# had kept their query strings.
NEVER_STORED = {
    "query_string": "a victim's details ride in the query string",
    "page_content": "not needed to decide, and it is someone's data",
    "registrant_name": "personal data of a third party",
    "registrant_address": "personal data of a third party",
    "registrant_email": "a contact address no requirement asks for",
    "admin_email": "a contact address no requirement asks for",
    "tech_email": "a contact address no requirement asks for",
    "registrant_phone": "a third party's telephone number, which answers nothing",
    "message_body": "contains people who are not the target",
    "author": "identifies a person who is not the target",
    "credential": "holding one needs a lawful basis this project does not have",
    "password": "holding one needs a lawful basis this project does not have",
    "local_parts": "the addresses at a domain, which no requirement asks for",
    "aliases": "the addresses at a domain, which no requirement asks for",
}

MAX_VALUE = 253


class Rejected(ValueError):
    """The observation was refused. The reason is kept for the query log."""


def canonical_time(stamp: str) -> str:
    """One timestamp shape in the columns, whatever a source supplied.

    Sources do not agree. crt.sh gives "2026-11-25 23:00:00" with a space and
    no timezone, RDAP gives "2004-02-06T05:00:00Z", and the tool's own clock
    gives "+00:00". Those were compared as strings, and a space sorts before a
    T, so a name first seen at 23:00 on the boundary day read as older than a
    boundary at 02:38 the same day. A certificate issued well inside the window
    went missing from what changed, which is the one thing that report exists
    to show.
    """
    text = (stamp or "").strip()
    if not text:
        return ""
    text = text.replace("Z", "+00:00").replace("z", "+00:00")
    if len(text) >= 11 and text[10] == " ":
        text = text[:10] + "T" + text[11:]
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        try:
            when = datetime.fromisoformat(text[:10])
        except ValueError:
            return ""
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).isoformat(timespec="seconds")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonicalise(obs_type: str, value: str) -> dict:
    """Step 3 and 4. Returns the stored shape, or raises Rejected."""
    raw = safety.collapse_whitespace(str(value or ""))[:MAX_VALUE * 2]

    # Refuse rather than clean. A control character inside a value from an
    # outside source is anomalous, and stripping it would turn "\x07evil.com"
    # into a name that passes every later check.
    if raw != safety.remove_control(raw):
        raise Rejected("a control character inside the value")
    raw = raw.strip()
    if not raw:
        raise Rejected("empty")

    if obs_type in ("hostname", "url", "dns_record", "certificate"):
        return _canonical_host(raw)
    if obs_type == "ip":
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as error:
            raise Rejected(
                f"not an address: {safety.describe(raw)}") from error
        return {"canonical": str(address), "skeleton": "", "registrable": "",
                "suffix": "", "platform": "", "flags": []}
    if obs_type == "email_domain":
        host = _canonical_host(raw.rsplit("@", 1)[-1])
        return host
    if obs_type == "app_package":
        package = raw.lower()
        if not all(part and part[0].isalpha() for part in package.split(".")):
            raise Rejected(f"not a package id: {safety.describe(raw)}")
        return {"canonical": package, "skeleton": "", "registrable": "",
                "suffix": "", "platform": "", "flags": []}

    # leak_mention and text_post are entity names and prose. They carry no
    # canonical identifier, which is why section 18 routes them to claims
    # rather than here.
    folded = normalize.fold(raw.lower())[:MAX_VALUE]
    if not folded:
        raise Rejected("nothing usable")
    return {"canonical": folded, "skeleton": "", "registrable": "",
            "suffix": "", "platform": "", "flags": []}


def _service_name(host: str) -> bool:
    """True for a DNS name whose only irregularity is an underscore label.

    Names like _dc-mx.1d37e3dd9777.everestbankltd.com are legal DNS and are real
    mail exchangers, but they are not valid hostnames, so safety rejects them
    and should keep doing so. They are accepted here, flagged, and recorded as
    infrastructure. safety.is_valid_hostname is a control used elsewhere and is
    not relaxed to make this work.
    """
    labels = host.split(".")
    if not any(label.startswith("_") for label in labels):
        return False
    return safety.is_valid_hostname(
        ".".join(label.lstrip("_") or "x" for label in labels))


def _canonical_host(value: str) -> dict:
    analysis = normalize.analyze(value.lower().rstrip("."))
    host = analysis.host_ascii or analysis.host
    service = False
    if not host or not safety.is_valid_hostname(host):
        if host and _service_name(host):
            service = True
        else:
            raise Rejected(f"not a usable hostname: {safety.describe(value)}")
    return {
        "canonical": host,
        "skeleton": analysis.skeleton,
        "registrable": analysis.registrable,
        "suffix": analysis.suffix,
        # A platform host is never reduced to its parent. Three of the four
        # confirmed indicators in the research sit on vercel.app, jimdofree.com
        # and workers.dev, and treating them as their parent would have made
        # them invisible or blocked the platform itself.
        "platform": analysis.platform,
        "flags": sorted(set(analysis.codes()) | ({"UNDERSCORE_LABEL"} if service else set())),
    }


def minimise(extra: dict) -> tuple:
    """Step 6. Returns (kept, dropped_field_names)."""
    kept, dropped = {}, []
    for key, item in (extra or {}).items():
        if key in NEVER_STORED:
            dropped.append(key)
            continue
        if isinstance(item, (str, int, float, bool)) or item is None:
            kept[key] = item if not isinstance(item, str) else item[:300]
        else:
            kept[key] = str(item)[:300]
    return kept, dropped


# Which extra field names an edge, and what that edge means.
#
# `host` used to map to one kind, `observed_for`, whatever the record was, so
# an address, a nameserver and a mail exchanger all arrived on the same edge.
# Measured on the research database: **285 of 438 `observed_for` edges pointed
# at a hostname**, and two consumers read them as addresses. `campaigns`
# reported 27 of 40 groups as "resolves to the same address" when they shared
# a nameserver, and `address_sharing` counted a provider's nameserver as a
# shared address, which fed the `bulk_parking` triage class and so moved names
# up and down the analyst queue.
#
# The kind now comes from the record type, so the edge says what it is.
LINK_FROM = {"host": "observed_for", "mail_exchanger_for": "mail_exchanger_of"}

# A DNS record type to the relationship it establishes. Anything not listed
# keeps the generic kind rather than being guessed at: an edge whose meaning
# is unknown should read as unknown.
RECORD_KINDS = {
    "A": "resolves_to",
    "AAAA": "resolves_to",
    "NS": "delegated_to",
    "MX": "mail_exchanger_of",
    "CNAME": "aliases_to",
}


def kind_for_record(record: str, default: str = "observed_for") -> str:
    """The edge kind a record type establishes."""
    return RECORD_KINDS.get(str(record or "").strip().upper(), default)


def link(conn, from_id: str, to_id: str, kind: str, detail: str = "") -> None:
    """Record that two observations are related.

    Without this an address is a value with no owner, and the question IR-07
    asks, whether one address serves several institutions, cannot be answered
    from the data at all. Storing only values loses the edge, and the edge is
    the finding.
    """
    if not from_id or not to_id or from_id == to_id:
        return
    now = _now()
    conn.execute(
        """INSERT INTO observation_links (from_id, to_id, kind, first_seen,
               last_seen, detail)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(from_id, to_id, kind) DO UPDATE SET last_seen = excluded.last_seen""",
        (from_id, to_id, kind, now, now, detail[:200]),
    )


def _id_for(conn, obs_type: str, value: str):
    try:
        shape = canonicalise(obs_type, value)
    except Rejected:
        return None
    row = conn.execute(
        "SELECT id FROM collection_observations WHERE type = ? AND canonical = ?",
        (obs_type, shape["canonical"]),
    ).fetchone()
    return row["id"] if row else None


def record(conn, observation, query=None, run_id: str = "") -> dict:
    """Steps 2 to 7: store one observation, merging with any earlier sighting."""
    shape = canonicalise(observation.type, observation.value)
    kept, dropped = minimise(observation.extra)

    requirement_ids = list(query.requirements) if query else []
    selector = query.selector.value if query else observation.selector
    generator = query.selector.generator if query else ""
    asset_id = query.selector.asset_id if query else ""

    existing = conn.execute(
        "SELECT * FROM collection_observations WHERE type = ? AND canonical = ?",
        (observation.type, shape["canonical"]),
    ).fetchone()

    now = _now()
    # A source-supplied time is input, and some of it is written by whoever
    # the observation is about. A Telegram post carries whatever date its
    # channel typed, and a certificate's notBefore is chosen by whoever asked
    # for the certificate, so both can sit in the future. Left alone, that
    # makes the time-to-detection metric negative, which is the one number the
    # whole tool is judged on. A future first sighting is never legitimate, so
    # it is refused here, at the single door every observation passes through,
    # and the fall back is this tool's own clock.
    claimed = (canonical_time(observation.first_seen)
               or canonical_time(observation.observed_at))
    # Clamped once, here, and both clocks use the clamped value. Writing the
    # raw claim into `source_time` would have defeated the clamp for the one
    # column the detection metric reads, which is how a source claiming next
    # year could have made detection negative.
    if claimed and claimed > now:
        claimed_stored = now
    else:
        claimed_stored = claimed
    first_seen = claimed_stored or now
    if claimed and claimed > now:
        # Kept on the row, because a source that dates a post in the future is
        # a fact about that source and the next reader should be able to see
        # it rather than wonder why the time looks ordinary.
        kept["clock_refused"] = claimed

    if existing is None:
        obs_id = f"obs-{secrets.token_hex(6)}"
        conn.execute(
            """INSERT INTO collection_observations
                 (id, type, value, canonical, skeleton, registrable, suffix,
                  platform, first_seen, last_seen, source_time, ingested_at,
                  sources, requirement_ids,
                  run_ids, selector, generator, asset_id, confidence, minimised,
                  flags, enrichment, status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new')""",
            (obs_id, observation.type, str(observation.value)[:MAX_VALUE],
             shape["canonical"], shape["skeleton"], shape["registrable"],
             shape["suffix"], shape["platform"], first_seen, now,
             # What the source claims, and when we recorded it. Kept apart
             # because detection is the distance between them: measuring from
             # `first_seen`, which for a certificate-discovered name *is* the
             # certificate date, answers zero days every time.
             claimed_stored or None, now,
             json.dumps([observation.connector]),
             json.dumps(requirement_ids), json.dumps([run_id] if run_id else []),
             selector, generator, asset_id, observation.confidence,
             json.dumps(dropped), json.dumps(shape["flags"]),
             json.dumps(kept)),
        )
        _link_back(conn, obs_id, observation, kept)
        _mark_infrastructure(conn, obs_id, kept)
        mark_own_names(conn, obs_id)
        return {"id": obs_id, "new": True, "dropped": dropped}

    obs_id = existing["id"]
    sources = _merge(existing["sources"], observation.connector)
    requirements = _merge_many(existing["requirement_ids"], requirement_ids)
    runs = _merge(existing["run_ids"], run_id) if run_id else json.loads(
        existing["run_ids"] or "[]")

    # first_seen is never overwritten. A second sighting is later by
    # definition, and the earliest evidence is the one that matters for how long
    # something went unnoticed.
    earliest = min(filter(None, [existing["first_seen"], first_seen]), default=first_seen)

    # Corroboration by an independent source raises confidence. The research
    # found no candidate seen by two sources at all, which is a finding about
    # the sources rather than about the data.
    confidence = existing["confidence"]
    if len(json.loads(sources)) > len(json.loads(existing["sources"] or "[]")):
        confidence = min(0.99, confidence + 0.1)

    merged_extra = json.loads(existing["enrichment"] or "{}")
    merged_extra.update(kept)

    # The earliest thing the outside world could have known, across sightings.
    # `ingested_at` is deliberately absent from this UPDATE: a second sighting
    # does not change when this tool first learned, and overwriting it would
    # make every re-run reset the metric to zero.
    earliest_source = min(
        filter(None, [existing["source_time"] if "source_time"
                      in existing.keys() else None, claimed_stored]),
        default=claimed_stored or None)

    conn.execute(
        """UPDATE collection_observations SET last_seen = ?, sources = ?, requirement_ids = ?,
               run_ids = ?, first_seen = ?, source_time = ?, confidence = ?,
               enrichment = ?, minimised = ?
           WHERE id = ?""",
        (now, sources, requirements, runs if isinstance(runs, str) else json.dumps(runs),
         earliest, earliest_source, confidence, json.dumps(merged_extra),
         json.dumps(sorted(set(json.loads(existing["minimised"] or "[]")) | set(dropped))),
         obs_id),
    )
    # Also on the merge path. A second name resolving to an address already
    # stored is exactly the case shared-infrastructure detection exists for, so
    # linking only on first insert made IR-07 unanswerable.
    _link_back(conn, obs_id, observation, kept)
    return {"id": obs_id, "new": False, "dropped": dropped}


# A record type whose target is somebody's infrastructure rather than a name
# anybody asked about. A nameserver and a mail exchanger exist in the data
# only because another name points at them.
#
# `CNAME` is deliberately absent: where a name points can be attacker
# controlled and is worth a decision, so an alias target stays a candidate.
INFRASTRUCTURE_RECORDS = {"NS", "MX"}


OWN_NAME_SQL = """
    UPDATE collection_observations SET status = 'ours'
     WHERE status = 'new' AND type = 'hostname' {where}
       AND (canonical IN (SELECT domain FROM official_domains)
            OR registrable IN (SELECT domain FROM official_domains)
            OR canonical IN (SELECT domain FROM allowlist)
            OR registrable IN (SELECT domain FROM allowlist WHERE subtree = 1))"""


def mark_own_names(conn, obs_id: str | None = None) -> int:
    """Keep the institutions' own names out of the analyst queue.

    A run that searches scan archives for a brand also finds the brand's real
    site. On 8 Dec 2026, 69 official domains or names under them sat in the
    queue, many marked urgent because their mail is hosted by Microsoft 365.
    A name already decided about keeps its status. With no id, every new row
    is checked, which is how existing databases are repaired.
    """
    try:
        cursor = conn.execute(
            OWN_NAME_SQL.format(where="AND id = ?" if obs_id else ""),
            (obs_id,) if obs_id else ())
    except Exception:                                   # noqa: BLE001
        return 0
    return cursor.rowcount


def _mark_infrastructure(conn, obs_id: str, kept: dict) -> None:
    """Keep somebody's own infrastructure out of the analyst queue.

    Measured on the live database: **257 of 896 queue rows, 29%, were the
    institutions' own nameservers and mail exchangers**, waiting for a
    decision nobody needs to make. `prabhubank.com` had eleven such edges and
    one real address.
    
    `enrich._link_nodes` already marks the nodes it creates, and the record
    importer never did, so the same name was infrastructure or a candidate
    depending on which path happened to see it first.
    """
    record = str(kept.get("record", "")).strip().upper()
    if not kept.get("host") or record not in INFRASTRUCTURE_RECORDS:
        return
    # Only a row that is still untouched. A name somebody has already decided
    # about keeps its status, because a verdict outranks a reclassification.
    conn.execute(
        "UPDATE collection_observations SET status = 'infrastructure'"
        " WHERE id = ? AND status = 'new'", (obs_id,))


def _link_back(conn, obs_id: str, observation, kept: dict) -> None:
    """Join this observation to the name it was found for."""
    record = kept.get("record", "")
    for field, kind in LINK_FROM.items():
        owner = kept.get(field)
        if not owner or owner == observation.value:
            continue
        owner_id = _id_for(conn, "hostname", str(owner))
        if not owner_id:
            continue
        # The record type decides the relationship. Without this a nameserver
        # arrived on the same edge as an address and every reader had to
        # filter on the far node's type to know which it was looking at,
        # which is a rule nobody can see from the schema.
        edge = kind_for_record(record, default=kind) if field == "host" else kind
        link(conn, owner_id, obs_id, edge, detail=str(record))


def shared(conn, kind: str = "resolves_to", minimum: int = 2) -> list:
    """Observations reached from more than one name: shared infrastructure.

    This is what IR-07 asks. In the research, one address served 318 hosts
    across 20 brands, and a finding of that shape belongs to the sector rather
    than to any one institution.
    """
    return conn.execute(
        """SELECT o.canonical AS value, o.type AS type,
                  COUNT(DISTINCT l.from_id) AS owners,
                  GROUP_CONCAT(DISTINCT f.canonical) AS names
           FROM observation_links l
           JOIN collection_observations o ON o.id = l.to_id
           JOIN collection_observations f ON f.id = l.from_id
           WHERE l.kind = ?
           GROUP BY l.to_id HAVING owners >= ?
           ORDER BY owners DESC""",
        (kind, minimum),
    ).fetchall()


def _merge(stored, item) -> str:
    values = json.loads(stored or "[]")
    if item and item not in values:
        values.append(item)
    return json.dumps(values)


def _merge_many(stored, items) -> str:
    values = json.loads(stored or "[]")
    for item in items:
        if item not in values:
            values.append(item)
    return json.dumps(values)


def sink(conn, run_id: str):
    """An on_observation callback for plan.execute, with a tally."""
    tally = {"stored": 0, "merged": 0, "rejected": 0, "dropped_fields": set(),
             "rejections": {}}

    def handle(observation, query):
        """Store one collected observation, counting and naming any rejection."""
        try:
            outcome = record(conn, observation, query, run_id)
        except Rejected as reason:
            # Counted and named. A silent rejection count tells an operator
            # something was lost without saying what, which is the same failure
            # as an unexplained empty.
            tally["rejected"] += 1
            key = f"{observation.type}: {reason}"
            tally["rejections"][key] = tally["rejections"].get(key, 0) + 1
            return
        tally["stored" if outcome["new"] else "merged"] += 1
        tally["dropped_fields"].update(outcome["dropped"])

    handle.tally = tally
    return handle


def summary(conn) -> dict:
    """Count collected observations by type and status."""
    rows = conn.execute(
        """SELECT type, status, COUNT(*) AS n FROM collection_observations
           GROUP BY type, status ORDER BY type"""
    ).fetchall()
    out = {}
    for row in rows:
        out.setdefault(row["type"], {})[row["status"]] = row["n"]
    return out
