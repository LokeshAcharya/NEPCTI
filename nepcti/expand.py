"""Turning assets into the concrete things a connector can be asked about.

A requirement names generators; a generator turns the institution's assets into
selectors. Expansion is deterministic and capped, because 80 domains through the
lookalike generator is 115,345 names and a run that cannot finish is worse than
one that admits what it left out (DESIGN.md section 4.3).
"""

from __future__ import annotations

from . import assets as assets_module
from . import variants
from .connect import base

# Caps per generator per asset. A requirement may lower these through params,
# never raise them: a pack author should not be able to exhaust a bank's quota.
CAPS = {
    "identity": 1,
    "keyword": 8,
    "lookalike": 5000,
    "combosquat": 400,
    "person": 1,
    "package": 24,
    "netblock": 1,
    "channels": 50,
}


def _lure_terms(conn, limit: int = 40) -> list:
    rows = conn.execute("SELECT term FROM lure_terms ORDER BY term LIMIT ?",
                        (limit,)).fetchall()
    return [r["term"] for r in rows]


def _assets_for(conn, consumes, scope_types=None) -> list:
    wanted = set(consumes)
    if scope_types:
        wanted &= set(scope_types)
    out = []
    for asset_type in sorted(wanted):
        out.extend(assets_module.listing(conn, asset_type))
    return out


def expand(conn, generator: str, params=None, scope_types=None,
           max_total: int = 20000, asset_ids=None) -> list:
    """Return the selectors one generator produces from the current assets.

    `asset_ids` narrows it to named assets. That exists for the fixture check:
    80 domains through the lookalike generator is 115,345 names and the
    expansion is capped, so asking "would this requirement reach
    nabilbank.net" by enumerating the whole space answers alphabetically
    rather than truthfully. Narrowed to the one asset it could come from, the
    answer is exact.
    """
    # Imported here because requirements imports assets, which imports this.
    from .requirements import GENERATORS

    rule = GENERATORS.get(generator)
    if rule is None:
        return []
    if rule.get("from_params"):
        from .requirements import CHANNEL_KINDS
        out = []
        for kind, names in (params or {}).items():
            selector_type = CHANNEL_KINDS.get(kind)
            if not selector_type:
                continue
            for name in (names or [])[:CAPS["channels"]]:
                out.append(base.Selector(type=selector_type, value=str(name),
                                         generator=f"channels:{kind}"))
        return out[:max_total]

    params = dict(params or {})
    cap = min(int(params.get("max_per_domain", CAPS[generator])), CAPS[generator])
    rows = _assets_for(conn, rule["consumes"], scope_types)
    if asset_ids is not None:
        wanted = set(asset_ids)
        rows = [row for row in rows if row["id"] in wanted]
    produced, seen = [], set()

    for row in rows:
        if len(produced) >= max_total:
            break
        value = row["canonical"]

        if generator in ("identity", "person", "netblock"):
            candidates = [(value, generator)]
        elif generator == "keyword":
            candidates = [(value, "keyword")]
        elif generator == "package":
            candidates = [(value, "package")]
        elif generator == "lookalike":
            candidates = [(v.host, v.algorithm) for v in
                          variants.generate(value, max_variants=cap)]
        elif generator == "combosquat":
            candidates = []
            owner = value.split(".")[0]
            for term in _lure_terms(conn):
                for shape in (f"{owner}-{term}", f"{owner}{term}",
                              f"{term}-{owner}"):
                    candidates.append((f"{shape}.com", "combosquat"))
                    if len(candidates) >= cap:
                        break
                if len(candidates) >= cap:
                    break
        else:
            candidates = []

        for candidate, algorithm in candidates[:cap]:
            key = (rule["produces"], candidate)
            if key in seen:
                continue
            seen.add(key)
            produced.append(base.Selector(
                type=rule["produces"], value=candidate,
                asset_id=row["id"], generator=algorithm,
            ))
            if len(produced) >= max_total:
                break
    return produced
