"""Executing a requirement's `outputs`, so declaring one means something.

A requirement file can say `outputs: [queue, sigma, mail_gateway]`. That field
was parsed, validated against a vocabulary, stored, and then consumed by
nothing: dissemination was a separate command somebody had to remember, so a
requirement's declaration was documentation rather than instruction. This is
the module that makes it instruction.

**What runs on a confirmation, and what cannot.** Two kinds of output are
mixed in that one list and they behave differently.

Per-indicator artifacts can be written there and then: a detection rule for
this host, a sharing record for this host, a customer advisory about this host.
Those are produced immediately and the paths are returned.

List outputs cannot. A resolver zone, a proxy deny list and a mail gateway map
are whole files computed from every active indicator, and rewriting the bank's
zone on each confirmation would be both expensive and surprising. So they are
**marked stale** instead, with the requirement that asked and the moment it
was asked, and `nepcti emit` regenerates them. Pretending a single click
rewrote a production zone file would be the dishonest option.

**Which requirement's outputs apply.** The ones that collected the host. An
observation records the requirement ids that claimed it, so a confirmation
looks the host up and takes the union of what those requirements declared. A
host no requirement claimed produces nothing and says so, rather than falling
back to every output in the vocabulary.
"""

from __future__ import annotations

import datetime as dt
import json

from . import audit, emit, report, requirements

# Written per indicator, as soon as it is confirmed.
IMMEDIATE = {"sigma", "misp", "advisory"}

# Computed from every active indicator, so a confirmation marks them stale and
# `nepcti emit` rebuilds them.
WHOLESALE = {"rpz", "proxy", "mail_gateway", "report"}

# Not a file at all: the host is in the queue by virtue of being collected.
NO_FILE = {"queue"}

# Declarable and not implemented, which is reported on every dispatch rather
# than skipped quietly. `takedown` means telling a registrar or a hosting
# provider, and this project has never reported an indicator to anybody: that
# is recorded as its own first future-work item, so a requirement asking for
# it must hear that it will not happen.
UNIMPLEMENTED = {"takedown": "no takedown channel exists: this project has"
                             " reported no indicator to any registrar or host,"
                             " which is recorded as future work rather than"
                             " done"}


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def requirements_for(conn, host: str) -> list:
    """The requirement ids that claimed this host, from its observation."""
    rows = conn.execute(
        "SELECT requirement_ids FROM collection_observations"
        " WHERE canonical = ? AND type = 'hostname'", (host,)).fetchall()
    out: set = set()
    for row in rows:
        try:
            out.update(json.loads(row["requirement_ids"] or "[]"))
        except ValueError:
            continue
    return sorted(out)


def outputs_for(conn, host: str) -> dict:
    """Which outputs this host's requirements declared, and who asked."""
    asked: dict = {}
    for requirement_id in requirements_for(conn, host):
        row = conn.execute(
            "SELECT * FROM requirements WHERE id = ?", (requirement_id,)
        ).fetchone()
        if row is None:
            continue
        for name in requirements.body_of(row).get("outputs", []):
            asked.setdefault(name, []).append(requirement_id)
    return {name: sorted(ids) for name, ids in sorted(asked.items())}


def dispatch(conn, host: str, out_dir, actor: str = "") -> dict:
    """Write what the host's requirements asked for. Returns what happened."""
    asked = outputs_for(conn, host)
    result = {"host": host, "asked": asked, "written": [], "stale": [],
              "skipped": [], "requirements": requirements_for(conn, host)}
    if not asked:
        result["skipped"].append(
            "no requirement claimed this host, so nothing was declared for it")
        return result

    entries = [e for e in emit.guard(conn, emit.selection(conn))
               if e.host == host]
    if not entries:
        # Guard removed it, or it is not an active indicator. Either way this
        # is the fail-closed path and it is reported rather than worked around.
        result["skipped"].append(
            "the host is not in the emittable selection, so nothing was"
            " written; an official or trusted name is refused by design")
        return result
    entry = entries[0]

    for name in asked:
        if name in NO_FILE:
            continue
        if name in WHOLESALE:
            result["stale"].append(name)
            continue
        if name in UNIMPLEMENTED:
            result["skipped"].append(f"{name}: {UNIMPLEMENTED[name]}")
            continue
        if name == "sigma":
            from .emit import sigma
            written = emit.write(out_dir, "sigma/" + sigma.filename(entry),
                                 sigma.rule(entry))
            result["written"].append(written)
        elif name == "misp":
            from .emit import sharing
            written = emit.write(
                out_dir, f"misp/{sigma_safe(host)}.json",
                json.dumps(sharing.misp_feed([entry]), indent=2,
                           sort_keys=True) + "\n")
            result["written"].append(written)
        elif name == "advisory":
            written = emit.write(out_dir, f"advisory/{sigma_safe(host)}.txt",
                                 report.advisory(host, kind=entry.label or ""))
            result["written"].append(written)
        else:
            # A name in the vocabulary that no branch here handles. Reported,
            # because a declaration that silently does nothing is the defect
            # this module exists to fix.
            result["skipped"].append(
                f"{name}: declarable but this dispatcher does not handle it")

    if result["stale"]:
        _mark_stale(conn, host, result["stale"], asked)
    if actor:
        audit.record(conn, actor, "dispatch", host=host,
                     reason="requirement outputs executed",
                     detail={"written": [w["file"] for w in result["written"]],
                             "stale": result["stale"],
                             "requirements": result["requirements"]})
    return result


def sigma_safe(host: str) -> str:
    """A filename from a hostname, with nothing a path can be built from."""
    keep = [c if (c.isalnum() or c in "-_") else "_" for c in host.lower()]
    return "".join(keep)[:80]


def _mark_stale(conn, host: str, names: list, asked: dict) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS output_staleness ("
        " name TEXT NOT NULL, host TEXT NOT NULL, requirement_ids TEXT,"
        " marked_at TEXT NOT NULL, PRIMARY KEY (name, host))")
    for name in names:
        conn.execute(
            "INSERT INTO output_staleness (name, host, requirement_ids,"
            " marked_at) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(name, host) DO UPDATE SET marked_at = excluded.marked_at",
            (name, host, json.dumps(asked.get(name, [])), _now()))
    conn.commit()


def stale(conn) -> dict:
    """Which whole-file outputs are waiting for `nepcti emit`, and why."""
    present = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table'"
        " AND name = 'output_staleness'").fetchone()
    if not present:
        return {}
    out: dict = {}
    for row in conn.execute(
            "SELECT name, host, marked_at FROM output_staleness"
            " ORDER BY name, host"):
        out.setdefault(row["name"], []).append(
            {"host": row["host"], "marked_at": row["marked_at"]})
    return out


def clear_stale(conn) -> int:
    """Called when the whole-file outputs have been regenerated."""
    present = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table'"
        " AND name = 'output_staleness'").fetchone()
    if not present:
        return 0
    count = conn.execute("SELECT COUNT(*) FROM output_staleness").fetchone()[0]
    conn.execute("DELETE FROM output_staleness")
    conn.commit()
    return count
