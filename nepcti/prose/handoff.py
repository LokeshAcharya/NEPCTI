"""Hand-off: indicators leave, claims do not.

Two outputs with different rules, and the difference is the point of the whole
design.

**Indicators** are checkable values. They are written to a file another system
can ingest, where they enter that system's normal pipeline and must earn a
verdict from their own evidence. Being found in a Telegram post buys them
priority and nothing else.

**Claims** are assertions by unreliable parties. They go to an analyst as
reading, in estimative language, and they are **never** written to the
indicator hand-off. No analyst override exists for that, so the rule is
enforced here by not having the code to do it: the indicator writer cannot see
the claims table.
"""
from __future__ import annotations

import csv
import io
import json
import os

from . import claims as claims_mod
from .. import text as textmod

# Characters a spreadsheet treats as the start of a formula. A ransomware
# group name is chosen by the group, it reaches `source_ref`, and this file
# exists to be handed to somebody else, so a value beginning with one of these
# is neutralised before it is written. Tested: `=HYPERLINK("http://evil")`
# reached indicators.csv unescaped.
FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    """Neutralise a field so no consumer evaluates it as a formula.

    The `csv` module already quotes separators and newlines correctly, so this
    is only about the leading character. A single quote is prefixed, which is
    the conventional neutraliser and keeps the original visible rather than
    deleting evidence. `type`, `value` and `canonical` cannot begin with these
    characters because the extractor constrains them; the provenance fields
    can, because they come from somebody else.
    """
    text = "" if value is None else str(value)
    flat = textmod.collapse(textmod.visible(text))
    return "'" + flat if flat[:1] in FORMULA_LEAD else flat


def line_safe(value) -> str:
    """One line, always.

    A field containing a newline forged lines in the analyst queue, which is a
    file a person reads to decide something. Collapsing whitespace is enough
    and keeps the content.
    """
    return textmod.collapse(textmod.visible("" if value is None else str(value)))

INDICATOR_FIELDS = ("type", "value", "canonical", "first_seen", "source",
                    "source_ref", "note")


def write_indicators(conn, out_dir: str) -> dict:
    """Checkable values only, for another system to judge on its own terms."""
    os.makedirs(out_dir, exist_ok=True)
    rows = conn.execute(
        "SELECT n.type, n.value, n.canonical, n.first_seen, i.source, n.item_id"
        " FROM prose_leads n JOIN prose_items i ON i.id = n.item_id"
        " ORDER BY n.first_seen, n.canonical").fetchall()
    path = os.path.join(out_dir, "indicators.csv")
    with io.open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(INDICATOR_FIELDS)
        for row in rows:
            ref = conn.execute("SELECT ref FROM prose_items WHERE id = ?",
                               (row["item_id"],)).fetchone()
            writer.writerow([csv_safe(cell) for cell in (
                row["type"], row["value"], row["canonical"], row["first_seen"],
                row["source"], (ref["ref"] if ref else ""),
                "lead from an unstructured source; judge on its own evidence",
            )])
    return {"path": path, "count": len(rows)}


def write_queue(conn, out_dir: str, limit: int = 200) -> dict:
    """The analyst queue, in estimative language, as a file and not a screen."""
    os.makedirs(out_dir, exist_ok=True)
    rows = claims_mod.queue(conn, limit=limit)
    path = os.path.join(out_dir, "queue.txt")
    with io.open(path, "w", encoding="utf-8") as handle:
        handle.write("Claims awaiting review\n")
        handle.write("=" * 60 + "\n\n")
        handle.write(
            "Every line below is an assertion by a party this tool cannot\n"
            "verify. None of it has blocked anything, none of it has been\n"
            "exported as a rule, and none of it is evidence on its own.\n\n")
        if not rows:
            handle.write("Nothing awaiting review.\n")
        for row in rows:
            handle.write("[%s] %s\n" % (line_safe(row["admiralty"]),
                                        line_safe(row["claim_type"])))
            handle.write("    %s %s is concerned\n"
                         % (line_safe(row["estimative"]),
                            line_safe(row["asset_id"])))
            handle.write("    source     %s  %s\n"
                         % (line_safe(row["source"]),
                            line_safe(row["source_detail"])))
            handle.write("    reference  %s\n"
                         % (line_safe(row["ref"]) or "unknown"))
            handle.write("    published  %s\n"
                         % (line_safe(row["published_at"]) or "unknown"))
            if row["ambiguous"]:
                handle.write("    ambiguous  the brand word is shared, so no "
                             "sector is implied\n")
            handle.write("\n")
    return {"path": path, "count": len(rows)}


def write_manifest(conn, out_dir: str, parts: dict) -> dict:
    """Write manifest.json describing the hand-over files and their counts."""
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "manifest.json")
    counts = {
        "items": conn.execute("SELECT COUNT(*) FROM prose_items").fetchone()[0],
        "indicators": conn.execute(
            "SELECT COUNT(*) FROM prose_leads").fetchone()[0],
        "claims": conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0],
    }
    data = {"counts": counts, "files": parts,
            "note": "indicators.csv is for machines; queue.txt is for a "
                    "person. A claim never appears in indicators.csv. "
                    "Fields beginning with a formula character are prefixed "
                    "with a single quote, so a value from a hostile source "
                    "cannot be evaluated by a spreadsheet."}
    with io.open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
    return {"path": path}


def hand_off(conn, out_dir: str) -> dict:
    """Write the indicators, the review queue and the manifest for the engine to pick up."""
    indicators = write_indicators(conn, out_dir)
    queue = write_queue(conn, out_dir)
    parts = {"indicators": indicators, "queue": queue}
    manifest = write_manifest(conn, out_dir, parts)
    parts["manifest"] = manifest
    return parts
