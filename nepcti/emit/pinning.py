"""The allowlist a mobile banking app should pin to.

This is the one output that is not a blocklist. A mobile app knows exactly which
hosts it needs to reach, which is a short list that changes rarely, so it can
refuse everything else outright. That is a stronger control than any blocklist,
because it does not depend on anyone having seen the attack first.

The tool produces the list; the bank's app team implements the pinning. Nothing
here is a certificate pin: pinning a certificate breaks the app when the
certificate is renewed, and the list below is of names, not keys.
"""

from __future__ import annotations

import datetime as dt
import json


def app_allowlist(conn, brand_id=None) -> str:
    """The official domains, grouped by institution, as an app-side allowlist."""
    query = (
        "SELECT o.domain, o.brand_id, b.name, b.sector "
        "FROM official_domains o LEFT JOIN brands b ON b.id = o.brand_id"
        + (" WHERE o.brand_id = ?" if brand_id else "")
        + " ORDER BY o.brand_id, o.domain"
    )
    rows = conn.execute(query, (brand_id,) if brand_id else ()).fetchall()

    institutions = {}
    for row in rows:
        entry = institutions.setdefault(row["brand_id"], {
            "id": row["brand_id"],
            "name": row["name"] or row["brand_id"],
            "sector": row["sector"] or "",
            "domains": [],
        })
        entry["domains"].append(row["domain"])

    payload = {
        "generated_at": dt.datetime.now().replace(microsecond=0).isoformat(),
        "generator": "NepCTI",
        "purpose": (
            "Hosts a banking app is expected to reach. An app that refuses "
            "everything else cannot be sent to a lookalike domain, whether or "
            "not anyone has reported that domain yet."
        ),
        "notes": [
            "These are domain names, not certificate pins. Pinning a "
            "certificate breaks the app at renewal.",
            "Allow each institution's own domains and its subdomains. Do not "
            "add a shared hosting platform: its parent domain is legitimate "
            "and allowing it would admit every site on it.",
            "A domain missing here means the target list has no official "
            "domain for that institution, which is itself worth fixing before "
            "any monitoring is useful.",
        ],
        "institutions": list(institutions.values()),
        "domain_count": len(rows),
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def missing_official_domains(conn) -> str:
    """Institutions with no official domain at all.

    An institution with no published domain cannot be protected by any of this,
    because there is nothing for a lookalike to be compared against. In this
    sector that is not a rare edge case, so it is reported as an output in its
    own right rather than buried.
    """
    rows = conn.execute(
        "SELECT b.id, b.name, b.sector FROM brands b "
        "LEFT JOIN official_domains o ON o.brand_id = b.id "
        "WHERE o.domain IS NULL ORDER BY b.sector, b.id"
    ).fetchall()
    lines = [
        "# Institutions with no official domain in the target list.",
        "# Nothing in this tool can protect a brand with no domain to compare",
        "# against: there is no name for a lookalike to be close to, and no",
        "# domain to publish SPF, DKIM or DMARC on.",
        f"# {len(rows)} of "
        f"{conn.execute('SELECT COUNT(*) AS n FROM brands').fetchone()['n']} entries.",
        "",
    ]
    for row in rows:
        lines.append(f"{row['id']}\t{row['sector'] or ''}\t{row['name'] or ''}")
    return "\n".join(lines) + "\n"
