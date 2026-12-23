"""SPF, DKIM and DMARC posture of the protected domains.

Every rule up to here looks for a domain an attacker had to register. This phase
looks at a hole that needs no lookalike at all: if a bank's own domain publishes
no DMARC policy, anyone in the world can send email that claims to come from
that exact domain, and a receiving server has nothing to reject it on. No
typosquat, no homoglyph, no registration.

Only public DNS records are read. Nothing is sent to any institution.

Two honest limits are built into the output rather than left for a footnote.

DKIM cannot be enumerated. A DKIM record lives at <selector>._domainkey.<domain>
and the selector is chosen by whoever set it up, so the only thing a third party
can do is try common ones. Finding none is not evidence of none, and the report
says so in those words.

An empty DNS answer is not the same as an absent record. Every lookup carries a
status, and a domain whose lookups did not complete is reported as unknown
rather than counted as missing.
"""

from __future__ import annotations

import datetime as dt

from . import dnsq, safety

# Selectors worth trying, as published by common mail providers and appliances.
# Not a complete list, and cannot be: see the note above.
COMMON_SELECTORS = (
    "default", "google", "selector1", "selector2", "s1", "s2", "k1", "k2",
    "mail", "dkim", "smtp", "zoho", "mandrill", "sendgrid", "mailjet",
    "protonmail", "amazonses", "em", "pm", "key1", "dkim1", "mxvault",
)

SPF_LOOKUP_MECHANISMS = ("include:", "a:", "mx:", "ptr", "exists:", "redirect=")
SPF_LOOKUP_LIMIT = 10

ALL_QUALIFIERS = {
    "-all": ("hardfail", "tells receivers to reject anything not listed"),
    "~all": ("softfail", "tells receivers to accept but mark anything not listed"),
    "?all": ("neutral", "says nothing about anything not listed"),
    "+all": ("pass_all", "tells receivers to accept mail from anywhere"),
    "all": ("neutral", "a bare all mechanism, which means neutral"),
}

DIRECTLY_SPOOFABLE = "yes"
PARTLY_SPOOFABLE = "partly"
NOT_SPOOFABLE = "no"
UNKNOWN = "unknown"

SCHEMA = """
CREATE TABLE IF NOT EXISTS posture (
  domain TEXT PRIMARY KEY,
  brand_id TEXT,
  sector TEXT,
  checked_at TEXT,
  lookups_complete INTEGER NOT NULL DEFAULT 0,
  mx_count INTEGER,
  spf_present INTEGER,
  spf_policy TEXT,
  spf_record TEXT,
  spf_problems TEXT,
  dmarc_present INTEGER,
  dmarc_policy TEXT,
  dmarc_pct TEXT,
  dmarc_rua TEXT,
  dmarc_record TEXT,
  dmarc_problems TEXT,
  dkim_selectors TEXT,
  mta_sts INTEGER,
  spoofable TEXT,
  notes TEXT
);
"""


def init_schema(conn) -> None:
    """Create the posture table if it does not exist."""
    conn.executescript(SCHEMA)
    conn.commit()


def _now() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat()


def parse_spf(records) -> dict:
    """Read the SPF record, if there is exactly one."""
    found = [r for r in records if r.strip().lower().startswith("v=spf1")]
    result = {
        "present": bool(found),
        "record": found[0][:500] if found else "",
        "policy": "",
        "policy_note": "",
        "lookups": 0,
        "problems": [],
    }
    if not found:
        return result
    if len(found) > 1:
        result["problems"].append(
            f"{len(found)} SPF records published, which makes SPF invalid"
        )
    record = found[0].lower()
    tokens = record.split()

    qualifier = None
    for token in tokens:
        if token in ALL_QUALIFIERS:
            qualifier = token
            break
        if token.endswith("all") and token[:-3] in ("-", "~", "?", "+"):
            qualifier = token
            break
    if qualifier:
        policy, note = ALL_QUALIFIERS.get(qualifier, ("neutral", ""))
        result["policy"] = policy
        result["policy_note"] = note
        if policy == "pass_all":
            result["problems"].append(
                "+all accepts mail from anywhere, which is worse than no SPF"
            )
        elif policy == "neutral":
            result["problems"].append(
                "the all mechanism is neutral, so SPF rejects nothing"
            )
    else:
        result["policy"] = "none"
        result["problems"].append("no all mechanism, so SPF decides nothing")

    lookups = sum(
        1 for token in tokens
        for mechanism in SPF_LOOKUP_MECHANISMS
        if token.startswith(mechanism) or token == mechanism.rstrip(":")
    )
    result["lookups"] = lookups
    if lookups > SPF_LOOKUP_LIMIT:
        result["problems"].append(
            f"{lookups} lookup mechanisms are written directly in the record, "
            f"over the limit of {SPF_LOOKUP_LIMIT}, which makes SPF fail"
        )
    if "ptr" in tokens:
        result["problems"].append("the ptr mechanism is deprecated and unreliable")
    return result


def parse_dmarc(records) -> dict:
    """Read the DMARC record at _dmarc.<domain>."""
    found = [r for r in records if r.strip().lower().startswith("v=dmarc1")]
    result = {
        "present": bool(found),
        "record": found[0][:500] if found else "",
        "policy": "",
        "subdomain_policy": "",
        "pct": "",
        "rua": "",
        "alignment": "",
        "problems": [],
    }
    if not found:
        result["problems"].append(
            "no DMARC record, so a receiver has no instruction and mail claiming "
            "this domain cannot be rejected on that basis"
        )
        return result
    if len(found) > 1:
        result["problems"].append(
            f"{len(found)} DMARC records published, which makes DMARC invalid"
        )
    tags = {}
    for chunk in found[0].split(";"):
        key, _, value = chunk.partition("=")
        key = key.strip().lower()
        if key:
            tags[key] = value.strip()

    result["policy"] = (tags.get("p") or "").lower()
    result["subdomain_policy"] = (tags.get("sp") or "").lower()
    result["pct"] = tags.get("pct") or "100"
    result["rua"] = safety.strip_control(tags.get("rua") or "")[:300]
    result["alignment"] = ",".join(
        f"{key}={tags[key]}" for key in ("adkim", "aspf") if key in tags
    )

    if not result["policy"]:
        result["problems"].append("the record has no p tag, so it does nothing")
    elif result["policy"] == "none":
        result["problems"].append(
            "p=none asks receivers to take no action, so the domain can still "
            "be spoofed; it is a monitoring setting, not a protection"
        )
    try:
        pct = int(result["pct"])
    except ValueError:
        pct = 100
        result["problems"].append("pct is not a number")
    if pct < 100 and result["policy"] in ("reject", "quarantine"):
        result["problems"].append(
            f"pct={pct}, so the policy applies to only {pct}% of failing mail"
        )
    if not result["rua"]:
        result["problems"].append(
            "no rua address, so no reports arrive and nobody sees spoofing attempts"
        )
    if result["policy"] == "reject" and result["subdomain_policy"] == "none":
        result["problems"].append(
            "sp=none leaves subdomains unprotected even though the domain is not"
        )
    return result


def spoofability(spf: dict, dmarc: dict, complete: bool) -> str:
    """Can someone send mail that claims to be this exact domain?"""
    if not complete:
        return UNKNOWN
    if not dmarc["present"] or dmarc["policy"] in ("", "none"):
        return DIRECTLY_SPOOFABLE
    try:
        pct = int(dmarc["pct"] or 100)
    except ValueError:
        pct = 100
    if dmarc["policy"] == "quarantine" or pct < 100:
        return PARTLY_SPOOFABLE
    if dmarc["policy"] == "reject":
        return NOT_SPOOFABLE
    return PARTLY_SPOOFABLE


def audit_domain(resolver, domain: str, brand_id="", sector="",
                 selectors=COMMON_SELECTORS, check_dkim=True) -> dict:
    """Look up one domain. Read only, public records, nothing is sent anywhere."""
    domain = safety.require_hostname(domain)
    answers = {}

    answers["txt"] = resolver.txt(domain)
    answers["mx"] = resolver.mx(domain)
    answers["dmarc"] = resolver.txt(f"_dmarc.{domain}")
    answers["mta_sts"] = resolver.txt(f"_mta-sts.{domain}")

    spf = parse_spf(answers["txt"].records if answers["txt"].status == dnsq.OK else [])
    dmarc = parse_dmarc(
        answers["dmarc"].records if answers["dmarc"].status == dnsq.OK else []
    )

    dkim_found = []
    dkim_inconclusive = 0
    if check_dkim:
        for selector in selectors:
            answer = resolver.txt(f"{selector}._domainkey.{domain}")
            if answer.status == dnsq.OK and any(
                "v=dkim1" in record.lower() or "p=" in record.lower()
                for record in answer.records
            ):
                dkim_found.append(selector)
            elif not answer.conclusive:
                dkim_inconclusive += 1

    core = (answers["txt"], answers["mx"], answers["dmarc"])
    complete = all(answer.conclusive for answer in core)

    notes = []
    for key, answer in answers.items():
        if not answer.conclusive:
            notes.append(f"{key} lookup {answer.status}: {answer.detail}")
    if check_dkim and not dkim_found:
        notes.append(
            f"no DKIM record found on {len(selectors)} common selectors, which "
            "is not evidence that DKIM is absent: the selector is chosen by "
            "whoever set it up and cannot be enumerated"
        )
    if dkim_inconclusive:
        notes.append(f"{dkim_inconclusive} DKIM selector lookups did not complete")

    mx_records = answers["mx"].records if answers["mx"].status == dnsq.OK else []
    return {
        "domain": domain,
        "brand_id": brand_id,
        "sector": sector,
        "checked_at": _now(),
        "lookups_complete": 1 if complete else 0,
        "mx_count": len(mx_records),
        "spf_present": 1 if spf["present"] else 0,
        "spf_policy": spf["policy"],
        "spf_record": spf["record"],
        "spf_problems": " | ".join(spf["problems"]),
        "dmarc_present": 1 if dmarc["present"] else 0,
        "dmarc_policy": dmarc["policy"],
        "dmarc_pct": dmarc["pct"],
        "dmarc_rua": dmarc["rua"],
        "dmarc_record": dmarc["record"],
        "dmarc_problems": " | ".join(dmarc["problems"]),
        "dkim_selectors": ",".join(dkim_found),
        "mta_sts": 1 if answers["mta_sts"] else 0,
        "spoofable": spoofability(spf, dmarc, complete),
        "notes": " | ".join(notes)[:1000],
    }


FIELDS = (
    "domain", "brand_id", "sector", "checked_at", "lookups_complete", "mx_count",
    "spf_present", "spf_policy", "spf_record", "spf_problems", "dmarc_present",
    "dmarc_policy", "dmarc_pct", "dmarc_rua", "dmarc_record", "dmarc_problems",
    "dkim_selectors", "mta_sts", "spoofable", "notes",
)


def save(conn, row: dict) -> None:
    """Store the mail posture of one domain, replacing any earlier result."""
    columns = ", ".join(FIELDS)
    placeholders = ", ".join("?" for _ in FIELDS)
    conn.execute(
        f"INSERT OR REPLACE INTO posture ({columns}) VALUES ({placeholders})",
        [row.get(field) for field in FIELDS],
    )
    conn.commit()


def audit_all(conn, resolver, limit=None, brand_id=None, check_dkim=True,
              progress=None) -> dict:
    """Check SPF, DMARC and optionally DKIM for every official domain and store the results."""
    init_schema(conn)
    query = (
        "SELECT o.domain, o.brand_id, b.sector FROM official_domains o "
        "LEFT JOIN brands b ON b.id = o.brand_id"
        + (" WHERE o.brand_id = ?" if brand_id else "")
        + " ORDER BY b.sector, o.domain"
    )
    rows = conn.execute(query, (brand_id,) if brand_id else ()).fetchall()
    if limit:
        rows = rows[: int(limit)]

    counts = {"checked": 0, "incomplete": 0, "spoofable": 0}
    for index, row in enumerate(rows, start=1):
        result = audit_domain(
            resolver, row["domain"], row["brand_id"], row["sector"] or "",
            check_dkim=check_dkim,
        )
        save(conn, result)
        counts["checked"] += 1
        counts["incomplete"] += 0 if result["lookups_complete"] else 1
        counts["spoofable"] += 1 if result["spoofable"] == DIRECTLY_SPOOFABLE else 0
        if progress:
            progress(index, len(rows), result)
    return counts


def by_sector(conn) -> list:
    """Summarise how many domains in each sector have each DMARC policy and can be spoofed."""
    rows = conn.execute(
        "SELECT sector, "
        " COUNT(*) AS domains, "
        " SUM(CASE WHEN dmarc_policy = 'reject' THEN 1 ELSE 0 END) AS dmarc_reject, "
        " SUM(CASE WHEN dmarc_policy = 'quarantine' THEN 1 ELSE 0 END) AS dmarc_quarantine, "
        " SUM(CASE WHEN dmarc_present = 1 AND dmarc_policy IN ('', 'none') THEN 1 ELSE 0 END) AS dmarc_none, "
        " SUM(CASE WHEN dmarc_present = 0 THEN 1 ELSE 0 END) AS dmarc_absent, "
        " SUM(CASE WHEN spf_present = 1 THEN 1 ELSE 0 END) AS spf_present, "
        " SUM(CASE WHEN spf_policy = 'hardfail' THEN 1 ELSE 0 END) AS spf_hardfail, "
        " SUM(CASE WHEN dkim_selectors != '' THEN 1 ELSE 0 END) AS dkim_found, "
        " SUM(CASE WHEN mx_count > 0 THEN 1 ELSE 0 END) AS has_mx, "
        " SUM(CASE WHEN spoofable = 'yes' THEN 1 ELSE 0 END) AS spoofable, "
        " SUM(CASE WHEN lookups_complete = 0 THEN 1 ELSE 0 END) AS incomplete "
        "FROM posture GROUP BY sector ORDER BY sector"
    ).fetchall()
    return [dict(row) for row in rows]


def listing(conn, spoofable=None, sector=None, limit=500) -> list:
    """Return stored posture rows, optionally only spoofable ones or one sector."""
    query = "SELECT * FROM posture WHERE 1 = 1"
    params = []
    if spoofable:
        query += " AND spoofable = ?"
        params.append(spoofable)
    if sector:
        query += " AND sector = ?"
        params.append(sector)
    query += " ORDER BY sector, domain LIMIT ?"
    params.append(int(limit))
    return [dict(row) for row in conn.execute(query, params).fetchall()]
