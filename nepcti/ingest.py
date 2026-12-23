"""Loads the research data into the engine database. Reads only."""

from __future__ import annotations

import csv
import datetime as dt
from pathlib import Path

from . import normalize, safety

TRUE_VALUES = {"1", "true", "yes", "y", "t"}

def _accept_host(value, where: str, rejected: list):
    """Canonicalise and validate a hostname before storage (SECURITY.md C1).

    Returns None for anything that is not a canonical hostname, so a malformed
    row in a data file cannot reach an output artifact later. Rejections are
    collected and reported rather than silently dropped.
    """
    analysis = normalize.analyze(value)
    host = analysis.host_ascii or analysis.host
    if analysis.has("CONTROL_CHAR") or not safety.is_valid_hostname(host):
        rejected.append((where, safety.describe(value)))
        return None
    return host


def _now() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat()


def _rows(path: Path):
    if not path.exists():
        raise FileNotFoundError(f"missing research file: {path}")
    with path.open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            yield {(k or "").strip(): (v if v is not None else "") for k, v in row.items()}


def _split(value: str):
    return [part.strip() for part in (value or "").split(";") if part.strip()]


def _int(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _bool(value) -> int:
    return 1 if str(value).strip().lower() in TRUE_VALUES else 0


def ingest_targets(conn, research: Path, rejected: list = None) -> dict:
    """Load the target list: brands, keywords and official domains. Bad rows are added to rejected."""
    rejected = rejected if rejected is not None else []
    path = research / "nepal_targets.csv"
    brands = keywords = 0
    domains = set()
    for row in _rows(path):
        conn.execute(
            "INSERT OR REPLACE INTO brands (id, name, short_name, sector, notes) "
            "VALUES (?, ?, ?, ?, ?)",
            (row["id"], row["name"], row.get("short_name"), row["sector"], row.get("notes")),
        )
        brands += 1
        for domain in _split(row.get("official_domains", "")):
            host = _accept_host(domain, "nepal_targets.official_domains", rejected)
            if not host:
                continue
            analysis = normalize.analyze(host)
            domains.add(host)
            conn.execute(
                "INSERT OR REPLACE INTO official_domains "
                "(domain, brand_id, status, registrable, suffix, skeleton) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    host,
                    row["id"],
                    row.get("domain_status"),
                    analysis.registrable,
                    analysis.suffix,
                    analysis.skeleton,
                ),
            )
        for keyword in _split(row.get("keywords", "")):
            conn.execute(
                "INSERT OR IGNORE INTO brand_keywords (keyword, brand_id) VALUES (?, ?)",
                (keyword.lower(), row["id"]),
            )
            keywords += 1
    conn.commit()
    return {"brands": brands, "official_domains": len(domains), "brand_keywords": keywords}


def ingest_lure_terms(conn, research: Path) -> dict:
    """Load the lure terms such as kyc, login and update."""
    count = 0
    for row in _rows(research / "lure_terms.csv"):
        term = (row.get("term") or "").strip().lower()
        if not term:
            continue
        conn.execute(
            "INSERT OR REPLACE INTO lure_terms (term, victim_type, category, why_included) "
            "VALUES (?, ?, ?, ?)",
            (term, row.get("victim_type"), row.get("category"), row.get("why_included")),
        )
        count += 1
    conn.commit()
    return {"lure_terms": count}


def ingest_misp(conn, research: Path, rejected: list = None) -> dict:
    """Confirmed indicators and the watchlist. Optional: a new installation has
    none, and `expected_counts` in the config reports them if they should exist."""
    rejected = rejected if rejected is not None else []
    path = research / "misp_out" / "misp_manifest.csv"
    if not path.exists():
        return {"indicators": 0, "watchlist": 0, "indicators_to_ids": 0}
    indicators = watchlist = to_ids = 0
    now = _now()
    for row in _rows(path):
        host = _accept_host(row.get("host"), "misp_manifest.host", rejected)
        if not host:
            continue
        marker = f"{row.get('event_class', '')} {row.get('event_info', '')}".lower()
        kind = "watchlist" if "watchlist" in marker else "indicator"
        flag = _bool(row.get("to_ids"))
        conn.execute(
            "INSERT OR REPLACE INTO indicators "
            "(host, kind, label, confidence, to_ids, detected_by, target_id, sector, "
            " victim_type, url, event_uuid, event_info, event_class, first_seen, "
            " status, source, added_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 'misp', ?)",
            (
                host,
                kind,
                row.get("label"),
                row.get("confidence"),
                flag,
                row.get("detected_by"),
                row.get("target_id"),
                row.get("sector"),
                row.get("victim_type"),
                row.get("url"),
                row.get("event_uuid"),
                row.get("event_info"),
                row.get("event_class"),
                row.get("first_seen"),
                now,
            ),
        )
        if kind == "watchlist":
            watchlist += 1
        else:
            indicators += 1
        to_ids += flag
    conn.commit()
    return {"indicators": indicators, "watchlist": watchlist, "indicators_to_ids": to_ids}


CANDIDATE_FIELDS = [
    "host", "registered_domain", "tld", "platform_type", "platform", "brand_keywords",
    "target_ids", "sector", "lure_terms", "victim_type", "n_labels", "host_len",
    "n_hyphens", "n_digits", "entropy", "min_edit_distance_official", "sources",
    "n_sources", "urlscan_malicious", "issuer_free_ca", "first_seen", "example_url",
    "page_title", "ip", "asn", "in_manual_baseline", "label",
]

CANDIDATE_INTS = {"n_labels", "host_len", "n_hyphens", "n_digits", "n_sources",
                  "min_edit_distance_official"}


def ingest_candidates(conn, research: Path, rejected: list = None) -> dict:
    """Load the candidate hosts from the research run, if that file is present."""
    rejected = rejected if rejected is not None else []
    path = research / "automated_arm_out" / "candidates.csv"
    if not path.exists():
        return {"candidates": 0}
    placeholders = ", ".join("?" for _ in CANDIDATE_FIELDS)
    columns = ", ".join(CANDIDATE_FIELDS)
    count = 0
    for row in _rows(path):
        host = _accept_host(row.get("host"), "candidates.host", rejected)
        if not host:
            continue
        values = []
        for field in CANDIDATE_FIELDS:
            raw = row.get(field, "")
            if field in CANDIDATE_INTS:
                values.append(_int(raw))
            elif field == "entropy":
                values.append(_float(raw))
            elif field == "host":
                values.append(host)
            else:
                values.append(raw)
        conn.execute(
            f"INSERT OR REPLACE INTO candidates ({columns}) VALUES ({placeholders})",
            values,
        )
        count += 1
    conn.commit()
    return {"candidates": count}


def ingest_labels(conn, research: Path, rejected: list = None) -> dict:
    """Load the analyst's labels from the research run, if that file is present."""
    rejected = rejected if rejected is not None else []
    path = research / "automated_arm_out" / "labeling_sheet_labeled.csv"
    if not path.exists():
        return {"labels": 0}
    count = 0
    for row in _rows(path):
        host = _accept_host(row.get("host"), "labeling_sheet.host", rejected)
        if not host:
            continue
        conn.execute(
            "INSERT OR REPLACE INTO labels "
            "(host, label, stratum, sample_weight, priority, priority_reasons, sector) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                host,
                row.get("label"),
                row.get("stratum"),
                _float(row.get("sample_weight")),
                _float(row.get("priority")),
                row.get("priority_reasons"),
                row.get("sector"),
            ),
        )
        count += 1
    conn.commit()
    return {"labels": count}


def seed_allowlist(conn) -> dict:
    """Official domains are known legitimate, as whole subtrees.

    Subtree matters: www.nabilbank.com and ebanking.nabilbank.com belong to the
    bank, so trusting only the bare domain would leave its own services exposed
    to a block rule.
    """
    now = _now()
    rows = conn.execute("SELECT domain FROM official_domains").fetchall()
    for row in rows:
        conn.execute(
            "INSERT OR IGNORE INTO allowlist "
            "(domain, kind, scope, subtree, source, added_by, added_at, note) "
            "VALUES (?, 'legitimate', 'global', 1, 'official', 'ingest', ?, "
            "'official domain from the target list')",
            (row["domain"], now),
        )
    conn.commit()
    return {"allowlist": len(rows)}


def ingest_all(conn, research: Path) -> dict:
    """Load every research file that is present and return the counts and any rejected rows."""
    rejected = []
    counts = {}
    counts.update(ingest_targets(conn, research, rejected))
    counts.update(ingest_lure_terms(conn, research))
    counts.update(ingest_misp(conn, research, rejected))
    counts.update(ingest_candidates(conn, research, rejected))
    counts.update(ingest_labels(conn, research, rejected))
    counts.update(seed_allowlist(conn))
    counts["rejected_hostnames"] = len(rejected)
    counts["_rejected"] = rejected
    return counts
