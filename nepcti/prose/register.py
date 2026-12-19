"""The asset dictionary the prose arm matches against, built from the engine.

The gate and the resolver need a different shape of the asset register from
the one the database holds: tokens split by whether they are safe to match
against prose, a stem per institution, and the set of stems more than one
institution claims. That shape is **derived**, so it is computed here from
`brands`, `brand_keywords` and `official_domains` rather than kept in a second
file. One register, one place to edit it.

Three rules in here were each paid for with a lost or false finding.

**A four-character token is noise in prose and precise inside a hostname
label.** `llbs` and `gibl` are real abbreviations. Dropping them outright lost
`sunrise-mailllbs-sample.jimdofree.com`, one of this project's confirmed phishing
hosts, so they are kept and marked host-only.

**A brand word that is ordinary English cannot be matched in prose at all.** A
gate holding `support` fires on every message that contains the word. The
sample register carries two such institutions.

**The stem is the collision that matters.** Exact token comparison misses it:
a bank publishes `laxmisunrise` and `laxmibank` while a microfinance body
publishes `laxmilaghubitta`, so no whole token matches even though both trade
on "laxmi". Leading name words are joined, skipping generic ones, until the
result is distinctive enough to compare, and a stem claimed by more than one
institution is recorded as ambiguous so nothing downstream attributes a
finding to a sector on the strength of it.
"""

from __future__ import annotations

from collections import defaultdict

MIN_TOKEN = 5

# Brand words that are ordinary English, and so unmatchable in free text.
# Hostname matching never met this problem because a hostname is exact.
UNMATCHABLE = {"support", "infinity", "prime", "global", "united", "central",
               "civil", "mega", "excel", "best", "green", "first", "unique",
               "forward", "national", "shine"}

# Words that name the sector rather than the institution.
GENERIC = {"bank", "banks", "banking", "laghubitta", "bittiya", "sanstha",
           "limited", "ltd", "nepal", "development", "commercial", "finance",
           "microfinance", "capital", "company", "national"}

SCHEMA = "nepcti-prose-assets-1"


def stem_for(name: str) -> str:
    """The distinctive leading part of an institution's name."""
    stem = ""
    for word in [w.strip(".,").lower() for w in (name or "").split()]:
        if word in GENERIC or not word.isalpha():
            if len(stem) >= MIN_TOKEN:
                break
            continue
        stem += word
        if len(stem) >= MIN_TOKEN:
            break
    return stem


def split_tokens(keywords, short_name: str = "") -> tuple:
    """Long tokens for prose, short ones for hostname labels only."""
    long_t, short_t = set(), set()
    raws = [str(k or "").strip().lower() for k in keywords]
    short = (short_name or "").strip().lower().replace(" ", "")
    if short:
        raws.append(short)
    for token in raws:
        if not token or token in GENERIC or not token.replace("-", "").isalnum():
            continue
        if len(token) >= MIN_TOKEN:
            long_t.add(token)
        elif len(token) >= 3:
            short_t.add(token)
    return long_t, short_t


# Sectors that are not institutions. The sample register carries one row,
# `GN01` "Generic microfinance terms", which exists so that lookalikes of
# unlisted microfinance bodies are still caught by keyword. It is a keyword
# bucket and counting it as an institution inflated every figure by one and
# gave the resolver a stem for an organisation that does not exist.
NOT_AN_INSTITUTION = {"generic"}


def build(conn) -> dict:
    """The asset dictionary, read out of the engine's own register."""
    brands = [dict(row) for row in conn.execute(
        "SELECT id, name, short_name, sector FROM brands"
        " WHERE sector NOT IN ('generic') ORDER BY id")]
    keywords: dict = defaultdict(list)
    for row in conn.execute("SELECT keyword, brand_id FROM brand_keywords"):
        keywords[row["brand_id"]].append(row["keyword"])
    domains: dict = defaultdict(list)
    for row in conn.execute(
            "SELECT domain, brand_id FROM official_domains ORDER BY domain"):
        domains[row["brand_id"]].append(row["domain"].lower())

    claims: dict = defaultdict(set)
    assets: list = []
    for brand in brands:
        long_t, short_t = split_tokens(keywords.get(brand["id"], []),
                                       brand.get("short_name") or "")
        stem = stem_for(brand["name"])
        own_domains = domains.get(brand["id"], [])
        assets.append({
            "id": brand["id"],
            "name": brand["name"],
            "sector": brand.get("sector") or "",
            "domains": own_domains,
            "tokens": sorted(long_t),
            "text_tokens": sorted(t for t in long_t if t not in UNMATCHABLE),
            "host_tokens": sorted(short_t),
            "stem": stem,
            "unmatchable_in_text": stem in UNMATCHABLE,
            "has_domain": bool(own_domains),
        })
        if stem:
            claims[stem].add(brand["id"])

    ambiguous = {stem: sorted(ids) for stem, ids in claims.items()
                 if len(ids) > 1}
    sectors = {asset["id"]: asset["sector"] for asset in assets}
    cross = {stem: ids for stem, ids in ambiguous.items()
             if len({sectors.get(i) for i in ids}) > 1}
    for asset in assets:
        asset["ambiguous_stem"] = asset["stem"] in ambiguous

    return {
        "schema": SCHEMA,
        "source": "the engine's asset register",
        "counts": {
            "institutions": len(assets),
            "with_domain": sum(1 for a in assets if a["has_domain"]),
            "distinct_stems": len(claims),
            "ambiguous_stems": len(ambiguous),
            "cross_sector_stems": len(cross),
            "unmatchable_in_text": sum(
                1 for a in assets if a["unmatchable_in_text"]),
            "host_only_tokens": sum(len(a["host_tokens"]) for a in assets),
        },
        "ambiguous": ambiguous,
        "cross_sector": cross,
        "assets": assets,
    }
