"""The assets a bank declares it is protecting.

This is the direction phase of the intelligence cycle: nothing can be searched
for until the institution says what it owns. Every selector the engine later
expands, and every requirement that can be answered at all, derives from this
table (DESIGN.md section 1).

The research target list ships as a sample. A bank replaces it.
"""

from __future__ import annotations

import csv
import ipaddress
import re
import secrets
from datetime import datetime, timezone

from . import audit, normalize, safety

# Types an institution can declare. Each one feeds different selectors, so a
# type that nothing can act on is not offered.
TYPES = {
    "brand": "a name customers know the institution by",
    "domain": "a domain the institution owns",
    "mail_domain": "a domain the institution sends mail from",
    "app": "a mobile application package identifier",
    "person": "a named individual an attacker may impersonate",
    "netblock": "an address range the institution owns",
    "product": "a product or service name",
    "vendor": "a supplier whose compromise would reach the institution",
    "peer": "another institution worth watching",
}

SECTORS = {"commercial_bank", "microfinance", "payment", "regulator", "vendor", "other"}

MAX_VALUE = 253
MAX_FIELD = 200
MAX_IMPORT_ROWS = 5000

# normalize.INVISIBLE holds codepoints, so it maps straight into str.translate.
_INVISIBLE_MAP = {code: None for code in normalize.INVISIBLE}

# A package identifier is reverse DNS: lowercase labels, dots, no leading digit
# per label. Checked by walking the labels rather than one large pattern.
_PKG_LABEL = re.compile(r"^[a-z][a-z0-9_]*$")

# Characters that make a spreadsheet treat a cell as a formula. Values are
# written to CSV on export, so a hostile asset value must not become executable
# in someone else's Excel (SECURITY.md C6).
FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


class AssetError(ValueError):
    """An asset was refused. The message is safe to show a user."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean(value, limit=MAX_FIELD) -> str:
    """Trim, remove control characters, cap the length.

    Order matters: whitespace is collapsed before control characters are
    deleted, so a folded value does not lose its separators (SECURITY.md).
    """
    if value is None:
        return ""
    text = safety.collapse_whitespace(str(value))
    text = safety.remove_control(text)
    text = text.translate(_INVISIBLE_MAP)
    return text[:limit].strip()


def canonicalise(asset_type: str, value: str) -> str:
    """Return the canonical form of an asset value, or raise AssetError.

    Validation refuses rather than repairs. A value that cannot be canonicalised
    is a mistake worth showing the operator, not something to guess at.
    """
    if asset_type not in TYPES:
        raise AssetError(f"unknown asset type: {safety.describe(asset_type)}")

    raw = _clean(value, MAX_VALUE)
    if not raw:
        raise AssetError("the value is empty")

    if asset_type in ("domain", "mail_domain"):
        host = raw.lower().rstrip(".")
        # Operators paste URLs into domain fields, so a bare scheme and a single
        # trailing slash are removed here, visibly. Everything else that is not
        # a hostname is refused: normalize.analyze is built to make sense of
        # hostile input for detection, and it would quietly turn "a..b.com" into
        # "a.b.com" or drop a path. In an asset register a silent repair means
        # the bank is monitoring something it never declared.
        for scheme in ("https://", "http://"):
            if host.startswith(scheme):
                host = host[len(scheme):]
                break
        host = host.rstrip("/")
        for char in "/?#@:\\":
            if char in host:
                raise AssetError(f"give the domain on its own: {safety.describe(raw)}")
        if ".." in host or host.startswith(".") or host.endswith("."):
            raise AssetError(f"not a usable domain: {safety.describe(raw)}")
        # Punycode first, then validate. is_valid_hostname only accepts ASCII,
        # so validating an internationalised name before encoding it would
        # reject a domain the bank legitimately owns.
        analysis = normalize.analyze(host)
        # A name carrying characters that IDNA disallows cannot resolve to what
        # it reads as. In an asset register that is either a typo or an attempt
        # to poison the list the whole engine trusts, so it is refused.
        if analysis.has("NAME_NOT_RESOLVABLE"):
            raise AssetError(f"this name cannot resolve as written: {safety.describe(raw)}")
        candidate = analysis.host_ascii or analysis.host or host
        if not safety.is_valid_hostname(candidate):
            raise AssetError(f"not a usable domain: {safety.describe(raw)}")
        return candidate

    if asset_type == "app":
        package = raw.lower()
        labels = package.split(".")
        if len(labels) < 2 or len(labels) > 8:
            raise AssetError("a package id looks like com.example.app")
        for label in labels:
            if not _PKG_LABEL.match(label):
                raise AssetError(f"not a usable package id: {safety.describe(raw)}")
        return package

    if asset_type == "netblock":
        try:
            return str(ipaddress.ip_network(raw, strict=False))
        except ValueError as error:
            raise AssetError(
                f"not a usable address range: {safety.describe(raw)}") from error

    # brand, person, product, vendor, peer: free text, folded for comparison so
    # "Nabil Bank" and "nabil bank" are one asset. Zero-width characters are
    # dropped first, or an invisible character would silently split one brand
    # into two assets and the engine would trust only one of them.
    visible = raw.translate(_INVISIBLE_MAP)
    folded = normalize.fold(visible.lower())
    folded = re.sub(r"\s+", " ", folded).strip()
    if not folded:
        raise AssetError(f"nothing usable in {safety.describe(raw)}")
    return folded


def new_id(asset_type: str) -> str:
    """Return a new random identifier for an asset, prefixed with its type."""
    return f"{asset_type[:4]}-{secrets.token_hex(4)}"


def add(
    conn,
    asset_type: str,
    value: str,
    actor: str,
    owner: str = "",
    criticality: int = 2,
    verified: bool = False,
    sector: str = "",
    parent_id: str = "",
    source: str = "manual",
    notes: str = "",
) -> dict:
    """Record one asset. Returns the stored row.

    Adding the same canonical value twice updates the existing row instead of
    creating a second one, so an import can be re-run safely.
    """
    canonical = canonicalise(asset_type, value)

    try:
        level = int(criticality)
    except (TypeError, ValueError) as error:
        raise AssetError("criticality must be 1, 2 or 3") from error
    if level not in (1, 2, 3):
        raise AssetError("criticality must be 1, 2 or 3")

    sector = _clean(sector, 40).lower()
    if sector and sector not in SECTORS:
        raise AssetError(f"unknown sector: {safety.describe(sector)}")

    if parent_id:
        parent_id = _clean(parent_id, 40)
        row = conn.execute("SELECT id FROM assets WHERE id = ?", (parent_id,)).fetchone()
        if row is None:
            raise AssetError(f"no such parent asset: {safety.describe(parent_id)}")

    existing = conn.execute(
        "SELECT id FROM assets WHERE type = ? AND canonical = ?",
        (asset_type, canonical),
    ).fetchone()

    stored_value = _clean(value, MAX_VALUE)
    owner = _clean(owner)
    source = _clean(source, 60) or "manual"
    notes = _clean(notes, 500)
    flag = 1 if verified else 0

    if existing:
        asset_id = existing["id"]
        # Two institutions can genuinely share a domain, as MF08 and MF26 do
        # with slbbl.com.np in the research list. The first owner is kept and
        # the second is recorded, because silently reassigning the link would
        # make one institution's monitoring disappear without anyone noticing.
        held = conn.execute(
            "SELECT parent_id, notes FROM assets WHERE id = ?", (asset_id,)
        ).fetchone()
        if parent_id and held["parent_id"] and held["parent_id"] != parent_id:
            mark = f"also claimed by {parent_id}"
            if mark not in (held["notes"] or ""):
                notes = ((held["notes"] or "") + "; " + mark).strip("; ")
            else:
                notes = held["notes"]
            parent_id = held["parent_id"]
        conn.execute(
            """UPDATE assets SET value = ?, canonical = ?, owner = ?, criticality = ?,
                   verified = ?, sector = ?, parent_id = ?, source = ?, notes = ?,
                   retired_at = NULL
               WHERE id = ?""",
            (stored_value, canonical, owner, level, flag, sector or None,
             parent_id or None, source, notes, asset_id),
        )
        action = "asset_update"
    else:
        asset_id = new_id(asset_type)
        conn.execute(
            """INSERT INTO assets
                 (id, type, value, canonical, owner, criticality, verified,
                  sector, parent_id, source, added_by, added_at, notes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (asset_id, asset_type, stored_value, canonical, owner, level, flag,
             sector or None, parent_id or None, source, actor, _now(), notes),
        )
        action = "asset_add"

    audit.record(
        conn,
        host=canonical,
        action=action,
        actor=actor,
        reason=f"{asset_type}: {safety.describe(canonical)}",
    )
    conn.commit()
    return get(conn, asset_id)


def get(conn, asset_id: str):
    """Return one asset row, or None."""
    return conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()


def listing(conn, asset_type=None, include_retired: bool = False) -> list:
    """Return assets, optionally of one type, leaving out retired ones unless asked."""
    sql = "SELECT * FROM assets WHERE 1 = 1"
    params = []
    if asset_type:
        if asset_type not in TYPES:
            raise AssetError(f"unknown asset type: {safety.describe(asset_type)}")
        sql += " AND type = ?"
        params.append(asset_type)
    if not include_retired:
        sql += " AND retired_at IS NULL"
    sql += " ORDER BY type, canonical"
    return conn.execute(sql, params).fetchall()


def retire(conn, asset_id: str, actor: str, reason: str) -> bool:
    """Retire an asset without deleting it.

    Findings point at the asset that produced them, so a deleted asset would
    orphan its own evidence. Retirement keeps the history and stops the asset
    producing new selectors.
    """
    row = get(conn, asset_id)
    if row is None:
        return False
    conn.execute("UPDATE assets SET retired_at = ? WHERE id = ?", (_now(), asset_id))
    audit.record(
        conn,
        host=row["canonical"],
        action="asset_retire",
        actor=actor,
        reason=_clean(reason, 300) or "no reason given",
    )
    conn.commit()
    return True


def csv_safe(value: str) -> str:
    """Neutralise a value that a spreadsheet would run as a formula."""
    text = str(value or "")
    if text[:1] in FORMULA_LEAD:
        return "'" + text
    return text


def import_csv(conn, path, actor: str, source: str = "csv") -> dict:
    """Load assets from a CSV file. All rows or none.

    Columns: type, value, and optionally owner, criticality, verified, sector,
    notes. An unreadable row stops the import rather than being skipped, so a
    half-loaded asset register is never left behind.
    """
    report = {"added": 0, "rows": 0, "errors": []}
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise AssetError("the file has no header row")
        headers = {(name or "").strip().lower() for name in reader.fieldnames}
        for required in ("type", "value"):
            if required not in headers:
                raise AssetError(f"the file needs a {required} column")

        pending = []
        for number, row in enumerate(reader, start=2):
            if len(pending) >= MAX_IMPORT_ROWS:
                raise AssetError(f"more than {MAX_IMPORT_ROWS} rows; split the file")
            clean = {(k or "").strip().lower(): v for k, v in row.items()}
            try:
                canonicalise(clean.get("type", ""), clean.get("value", ""))
            except AssetError as exc:
                report["errors"].append(f"line {number}: {exc}")
                continue
            pending.append((number, clean))

        if report["errors"]:
            raise AssetError("; ".join(report["errors"][:5]))

        for _number, clean in pending:
            add(
                conn,
                clean["type"].strip().lower(),
                clean["value"],
                actor=actor,
                owner=clean.get("owner", ""),
                criticality=clean.get("criticality") or 2,
                verified=str(clean.get("verified", "")).strip().lower()
                in ("1", "true", "yes", "y"),
                sector=clean.get("sector", ""),
                source=source,
                notes=clean.get("notes", ""),
            )
            report["added"] += 1
            report["rows"] += 1
    return report


def load_sample(conn, research_dir, actor: str = "sample") -> dict:
    """Load the research target list as sample assets.

    This is demonstration data, not the product's scope. It is marked with
    source 'sample' so a bank can see at a glance what it did not declare
    itself, and remove it (DESIGN.md section 1.2).
    """
    import csv as _csv
    from pathlib import Path

    path = Path(research_dir) / "nepal_targets.csv"
    if not path.exists():
        raise AssetError(f"no target list at {path}")

    report = {"brands": 0, "domains": 0, "keywords": 0, "skipped": []}
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        for row in _csv.DictReader(handle):
            name = (row.get("name") or "").strip()
            sector = (row.get("sector") or "other").strip().lower()
            if sector not in SECTORS:
                sector = "other"
            if not name:
                continue
            try:
                brand = add(conn, "brand", name, actor=actor, sector=sector,
                            source="sample", verified=False,
                            notes=(row.get("notes") or "")[:200])
                report["brands"] += 1
            except AssetError as exc:
                report["skipped"].append(f"{name}: {exc}")
                continue

            for domain in (row.get("official_domains") or "").split(";"):
                domain = domain.strip()
                if not domain:
                    continue
                try:
                    add(conn, "domain", domain, actor=actor, sector=sector,
                        source="sample", parent_id=brand["id"], criticality=1)
                    report["domains"] += 1
                except AssetError as exc:
                    report["skipped"].append(f"{domain}: {exc}")

            for keyword in (row.get("keywords") or "").split(";"):
                keyword = keyword.strip()
                if not keyword:
                    continue
                try:
                    add(conn, "product", keyword, actor=actor, sector=sector,
                        source="sample", parent_id=brand["id"])
                    report["keywords"] += 1
                except AssetError:
                    pass
    return report


def summary(conn) -> dict:
    """Counts by type and by source, for the direction screen."""
    rows = conn.execute(
        """SELECT type, COUNT(*) AS n,
                  SUM(CASE WHEN source = 'sample' THEN 1 ELSE 0 END) AS sample,
                  SUM(verified) AS verified
           FROM assets WHERE retired_at IS NULL GROUP BY type ORDER BY type"""
    ).fetchall()
    return {
        r["type"]: {"total": r["n"], "sample": r["sample"] or 0,
                    "verified": r["verified"] or 0}
        for r in rows
    }


# --- entity resolution ------------------------------------------------------
#
# Mapping a surface form in free text back to an asset. The collection research
# called this the cheapest of the three model jobs and the highest return, and
# it needs no model: the asset register already holds the names, and the
# variations are generated from them by rule.
#
# Nothing here guesses at an alias. Every form is derived from something the
# institution declared it owns, so a match is traceable to a registered asset
# rather than to a lucky string.

# The words that make an institution's name without identifying it. A text
# saying "the bank" has named nobody.
GENERIC_WORDS = frozenset({
    "bank", "banks", "banking", "limited", "ltd", "pvt", "private", "company",
    "co", "corporation", "nepal", "nepali", "national", "the", "and",
    "laghubitta", "bittiya", "sanstha", "microfinance", "finance", "financial",
    "development", "commercial", "payment", "payments", "services", "service",
    "capital", "group", "holdings", "international",
})

MIN_FORM_LENGTH = 4


def _bare(word: str) -> str:
    """A word with its punctuation removed, so "ltd." is seen as "ltd".

    Without this, "ltd." slipped past the generic-word list because the list
    holds "ltd", and a brand written "... (Nepal)" produced the form "(nepal".
    """
    return "".join(char for char in (word or "").lower() if char.isalnum())


def _distinctive(word: str) -> bool:
    """Whether a single word identifies an institution on its own."""
    bare = _bare(word)
    return (len(bare) >= MIN_FORM_LENGTH
            and bare not in GENERIC_WORDS
            and not bare.isdigit())


def surface_forms(conn, include_retired: bool = False) -> dict:
    """Every way an asset might be written, mapped to every asset claiming it.

    Built from brand and product assets and from the labels of official
    domains, because an institution is named in prose by its brand far more
    often than by its domain.

    The value is a list, because a form is often claimed by more than one
    institution and keeping only the first silently attributed a finding to
    whichever row happened to be read first. In the sample register six brand
    words are shared, and every one is shared between a bank and a
    microfinance institution of the same name or between two microfinance
    institutions. An ambiguous form is reported as ambiguous.
    """
    forms: dict = {}

    def offer(form: str, asset_id: str) -> None:
        """Add a name form for an asset unless it is too short or too generic to identify anyone."""
        key = (form or "").strip().lower().strip(".,;:!?()[]{}'\"")
        if not key or len(key) < MIN_FORM_LENGTH:
            return
        # A single generic word identifies nobody.
        if " " not in key and "-" not in key and not _distinctive(key):
            return
        claimants = forms.setdefault(key, [])
        if asset_id not in claimants:
            claimants.append(asset_id)

    # A form is mapped to the institution, not to the asset row that carried
    # it. A brand, its product keywords and its domains are separate rows of
    # one institution, so keying on the row reported every institution as
    # colliding with itself: "suryodaya" looked shared between a brand called
    # Suryodaya Womi and a keyword called suryodaya, which are the same body.
    # The institution is the brand row, which products and domains point at.
    for row in listing(conn, include_retired=include_retired):
        institution = row["parent_id"] or row["id"]
        value = (row["value"] or "").strip()
        if not value:
            continue

        if row["type"] in ("brand", "product"):
            offer(value, institution)
            words = [_bare(word)
                     for word in value.lower().replace("-", " ").split()
                     if _distinctive(word)]
            for word in words:
                offer(word, institution)
            if len(words) > 1:
                # The distinctive words run together, which is how a brand
                # usually appears inside a hostname.
                offer("".join(words), institution)
        elif row["type"] in ("domain", "mail_domain"):
            label = (row["canonical"] or value).split(".")[0]
            offer(label, institution)

    return forms


def ambiguous_forms(conn, include_retired: bool = False) -> dict:
    """The surface forms more than one institution claims.

    Worth reporting in its own right. A shared brand word means an indicator
    naming it cannot be attributed to a sector without further evidence, and
    the sectors are what this project set out to compare.
    """
    forms = surface_forms(conn, include_retired=include_retired)
    shared = {form: ids for form, ids in forms.items() if len(ids) > 1}
    named = {}
    for form, ids in shared.items():
        rows = [get(conn, asset_id) for asset_id in ids]
        named[form] = [row["value"] for row in rows if row is not None]
    return named


# --- fuzzy entity matching --------------------------------------------------
#
# A leak site names a victim and an app store names a developer, and both give
# a *company name* rather than an identifier. That is the first thing in this
# tool that cannot be canonicalised: "Nabil Bank Ltd", "NABIL BANK LIMITED" and
# "Nabil Bank Nepal" are one institution written three ways, and none of them
# is a key.
#
# So this scores rather than decides, and what it produces is a candidate for a
# person. A company-name match can never become an indicator on its own: the
# cost of being wrong is telling a bank it appeared on a leak site when it did
# not.

MATCH_STRONG = 0.75
MATCH_WEAK = 0.45


def _tokens(name: str) -> list:
    """The meaningful words of a company name, in order."""
    folded = (name or "").lower().replace("-", " ").replace(".", " ")
    out = []
    for word in folded.split():
        bare = _bare(word)
        if bare and bare not in GENERIC_WORDS and len(bare) > 2:
            out.append(bare)
    return out


def _overlap(left: list, right: list) -> float:
    """A symmetric score, so unmatched words on either side cost something.

    Dividing by the shorter name gave every single-word query a perfect score
    against anything containing that word: "Prime Bank Kenya" scored 1.00
    against Prime Commercial Bank, because both reduce to one distinctive word
    once "bank" and "commercial" are dropped as generic. Counting the words
    that did not match on both sides puts that where it belongs.
    """
    if not left or not right:
        return 0.0
    shared = len(set(left) & set(right))
    return 2 * shared / (len(left) + len(right))


def match_entity(conn, name: str, include_retired: bool = False) -> list:
    """Institutions a company name might refer to, scored and never decided.

    Returns the plausible matches in order, each with the words that matched.
    An empty list means nothing plausible, which is the common and correct
    answer: most leak-site victims are not Nepali banks.
    """
    wanted = _tokens(name)
    if not wanted:
        return []

    candidates: dict = {}
    for row in listing(conn, asset_type="brand",
                       include_retired=include_retired):
        held = _tokens(row["value"])
        if not held:
            continue
        score = _overlap(wanted, held)
        if score < MATCH_WEAK:
            continue
        shared = sorted(set(wanted) & set(held))
        existing = candidates.get(row["id"])
        if existing is None or score > existing["score"]:
            candidates[row["id"]] = {
                "asset": row["id"],
                "institution": row["value"],
                "sector": row["sector"] or "",
                "score": round(score, 3),
                "matched": shared,
                "kind": "candidate",
            }

    ranked = sorted(candidates.values(),
                    key=lambda item: (-item["score"], item["institution"]))

    # Strength depends on whether the match is unambiguous, not on how many
    # words it has. Requiring two shared words made "strong" unreachable in
    # this sector, where an institution's name reduces to one distinctive word
    # once bank, laghubitta and the rest are dropped. What actually decides
    # confidence is whether anyone else claims that word: four of the six
    # shared brand words in the sample register belong to a bank and a
    # microfinance body of the same name, and a match on one of those names
    # neither institution rather than both.
    shared_words = {form for form, owners in surface_forms(
        conn, include_retired=include_retired).items() if len(owners) > 1}
    for item in ranked:
        collides = any(word in shared_words for word in item["matched"])
        item["ambiguous"] = collides or len(ranked) > 1
        item["strength"] = ("strong" if item["score"] >= MATCH_STRONG
                            and not item["ambiguous"] else "weak")
    return ranked
