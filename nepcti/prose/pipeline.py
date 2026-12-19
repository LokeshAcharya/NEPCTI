"""One item, end to end: gate, suppress, record, grade.

The order is the whole design and it is not negotiable. Relevance first,
because it destroys data and must do so on the smallest possible evidence.
Extraction next. Suppression after extraction, never instead of it.
Resolution and grading last, on what survived.
"""
from __future__ import annotations

import datetime as dt
import hashlib

from . import claims as claims_mod
from .. import normalise


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def process(conn, item_id: str, source_name: str, text: str, gate,
            suppressor=None, resolver=None, onion_filter=None,
            invites=False) -> dict:
    """Run one item's text through the analysis stages."""
    verdict = gate.judge(text)
    # Ahmia's blacklist, applied before anything is stored or shown. This
    # program does not crawl Tor, so the list is not a crawling control here:
    # an onion address that arrives inside somebody else's message is checked
    # and a match is dropped, which is the one place that check can be made.
    # A filter that is not loaded drops nothing and says so, because "no
    # banned addresses" and "no list" must not look the same.
    onions_dropped: list = []
    if onion_filter is not None and verdict["values"].get("onions"):
        outcome = onion_filter.filter(verdict["values"]["onions"])
        verdict["values"]["onions"] = outcome["kept"]
        onions_dropped = outcome["dropped"]
    if not verdict["relevant"]:
        conn.execute("UPDATE prose_items SET status = 'dropped', processed_at = ?"
                     " WHERE id = ?", (_now(), item_id))
        return {"relevant": False, "indicators": [], "claims": [],
                "suppressed": [], "reason": verdict["reasons"],
                "onions_dropped": onions_dropped}

    hosts = list(verdict["values"]["hosts"])

    # The institution's own names are not leads. A post naming
    # `www.nrb.org.np` is a post about the regulator, not a lookalike of it,
    # and a live Reddit run put exactly that in front of an analyst. Counted
    # rather than silently dropped, because "our own brand was discussed" is
    # itself worth knowing and is what the claim records.
    ours = []
    if suppressor is not None and hasattr(suppressor, "is_our_own"):
        ours = [host for host in hosts if suppressor.is_our_own(host)]
        hosts = [host for host in hosts if host not in set(ours)]

    kept, dropped = hosts, []
    if suppressor is not None and suppressor.ready:
        outcome = suppressor.filter_hosts(hosts)
        kept = [row["host"] for row in outcome["kept"]]
        dropped = [(row["host"], row["reason"]) for row in outcome["dropped"]]

    stored = []
    for host in kept:
        canonical = normalise.canonicalise("hostname", host).get("canonical",
                                                                 host)
        ind_id = hashlib.sha256(
            ("hostname|" + canonical).encode("utf-8")).hexdigest()[:32]
        conn.execute(
            "INSERT OR IGNORE INTO prose_leads (id, type, value, canonical,"
            " item_id, first_seen, handed_off) VALUES (?,?,?,?,?,?,NULL)",
            (ind_id, "hostname", host, canonical, item_id, _now()))
        # The sighting, not the indicator, is what makes corroboration
        # countable: the indicator row is unique per value, so this is the
        # only place a second mention leaves a trace.
        conn.execute(
            "INSERT OR IGNORE INTO prose_sightings (indicator_id, item_id, source,"
            " seen_at) VALUES (?,?,?,?)",
            (ind_id, item_id, source_name, _now()))
        stored.append({"id": ind_id, "type": "hostname", "value": host,
                       "canonical": canonical})

    resolution = None
    if resolver is not None and len(verdict["assets"]) == 1:
        only = next(iter(verdict["assets"]))
        for asset, _surface, _names in resolver.index:
            if asset["id"] == only:
                resolution = resolver.resolve(asset["name"])
                break

    # Corroboration is the number of distinct sources that have reported any
    # of this item's indicators. An independent connector saying the same
    # thing is what the Admiralty credibility ladder is for, and it was
    # unreachable until sightings existed.
    corroborated = 0
    for row in stored:
        count = conn.execute(
            "SELECT COUNT(DISTINCT source) FROM prose_sightings"
            " WHERE indicator_id = ?", (row["id"],)).fetchone()[0]
        corroborated = max(corroborated, count)

    # Discord invites, resolved only for text that already mentions a
    # protected asset, and only when asked for. There is nothing to collect
    # on Discord and no way to find a server worth collecting from, so this
    # is one step on a link that arrived from a source already built. The
    # value is the server's creation time, which comes from the id rather
    # than from anything the server claims.
    servers = []
    if invites:
        from . import discord as discord_mod

        servers = discord_mod.enrich_text(text)

    rows = claims_mod.record(conn, item_id, source_name, verdict,
                             resolution=resolution,
                             corroborated=corroborated)
    conn.execute("UPDATE prose_items SET status = 'processed', processed_at = ?"
                 " WHERE id = ?", (_now(), item_id))
    return {"relevant": True, "indicators": stored, "claims": rows,
            "suppressed": dropped, "onions_dropped": onions_dropped,
            "our_own": ours,
            "servers": servers,
            "corroborated": corroborated,
            "priority": verdict["priority"],
            "assets": verdict["assets"], "ambiguous": verdict["ambiguous"]}


def process_name(conn, item_id: str, source_name: str, name: str, resolver,
                 corroborated: int = 0) -> dict:
    """A named entity, not prose. The gate is the wrong tool for this.

    A leak site reports a victim as `Laxmi Laghubitta Bittiya Sanstha Ltd.`,
    which is an organisation's name supplied by a caller, so it goes to the
    resolver rather than through a gate that scans prose for brand tokens.
    The two differ in what they assume about the input, which is why the
    `unmatchable_in_text` flag applies to one and not the other.

    A victim name is never an indicator. What this produces is a claim and a
    candidate for a person, because the cost of being wrong is telling a bank
    it was breached when it was not.
    """
    resolution = resolver.resolve(name)
    strength = resolution["strength"]
    if strength == "none":
        conn.execute("UPDATE prose_items SET status = 'dropped', processed_at = ?"
                     " WHERE id = ?", (_now(), item_id))
        return {"relevant": False, "claims": [], "resolution": resolution}

    # Only the resolved institution gets a claim. The resolver returns up to
    # three candidates for a reader to see, and an earlier version turned all
    # of them into claims, so a name the sector hint had resolved to Laxmi
    # Laghubitta still raised a claim against Laxmi Sunrise Bank. A claim
    # against the wrong institution is worse than no claim: somebody has to
    # read it and say no.
    if strength == "ambiguous":
        chosen = resolution["matches"]
    else:
        chosen = resolution["matches"][:1]

    verdict = {
        "relevant": True,
        "assets": {row["id"]: row["on"] for row in chosen},
        "ambiguous": strength == "ambiguous",
        "context": [],
        # A name carries nothing checkable. Saying so explicitly keeps the
        # grader honest rather than letting an absent key read as a false.
        "values": {"hosts": [], "urls": [], "onions": []},
    }
    rows = claims_mod.record(conn, item_id, source_name, verdict,
                             resolution=resolution,
                             corroborated=corroborated)
    conn.execute("UPDATE prose_items SET status = 'processed', processed_at = ?"
                 " WHERE id = ?", (_now(), item_id))
    return {"relevant": True, "claims": rows, "resolution": resolution,
            "strength": strength}
