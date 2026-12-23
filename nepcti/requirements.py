"""Intelligence requirements: the questions the engine exists to answer.

A requirement is a question with an executable definition. The stakeholders at
an institution write them; the tool runs them. Collection that answers no
requirement does not happen (DESIGN.md sections 2 and 13).

A requirement that cannot be answered is kept and shown as uncovered, because a
visible gap is the point of the direction phase. Silence is the failure mode
this module exists to prevent.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from . import assets, capability, safety
from . import audit as audit_log

# A requirement file is operator-supplied and may arrive over the web, so it is
# untrusted input. Three guards, in order of how much damage they prevent:
#   1. safe_load only, never load: a full loader executes arbitrary Python.
#   2. a size cap, because YAML expands.
#   3. anchors and aliases refused: they have no use in a requirement file and
#      they are how a small file becomes gigabytes of memory.
MAX_FILE_BYTES = 64 * 1024
MAX_KEYS = 200
ANCHOR = re.compile(r"(?m)(?:^|\s)[&*][A-Za-z0-9_-]+")

PRIORITIES = (1, 2, 3)
PROTECTS = {"customers", "staff", "institution", "sector"}
SCHEDULES = {"hourly", "daily", "weekly", "monthly", "manual"}

# Which generator turns which asset type into which kind of selector. A
# requirement naming a generator the institution has no assets for is uncovered,
# and says so rather than running and finding nothing.
GENERATORS = {
    "identity":   {"consumes": {"domain", "mail_domain"}, "produces": "domain"},
    "keyword":    {"consumes": {"brand", "product"},      "produces": "keyword"},
    "lookalike":  {"consumes": {"domain"},                "produces": "domain"},
    "combosquat": {"consumes": {"brand", "product"},      "produces": "domain"},
    "person":     {"consumes": {"person"},                "produces": "person"},
    "package":    {"consumes": {"app"},                   "produces": "package"},
    "netblock":   {"consumes": {"netblock"},              "produces": "netblock"},
    # Named in the file itself rather than generated from assets: the public
    # channels, subreddits and onion services the institution wants read.
    "channels":   {"consumes": set(), "produces": "channel", "from_params": True},
}

# A `channels` selector's keys, and the selector type each one becomes.
CHANNEL_KINDS = {"telegram": "telegram_channel", "reddit": "subreddit",
                 "onion": "onion"}
MAX_CHANNELS = 50
_CHANNEL_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,120}$")


def channel_types(params) -> set:
    """The selector types a `channels` selector produces."""
    return {CHANNEL_KINDS[k] for k, v in (params or {}).items()
            if k in CHANNEL_KINDS and v}


def _clean_channels(params, where):
    clean = {}
    for kind, names in params.items():
        if kind not in CHANNEL_KINDS:
            raise RequirementError(
                f"{where}: channels takes {sorted(CHANNEL_KINDS)}, not {kind!r}")
        if isinstance(names, str):
            names = [names]
        if not isinstance(names, list):
            raise RequirementError(f"{where}: channels.{kind} must be a list")
        kept = []
        for name in names[:MAX_CHANNELS]:
            value = safety.remove_control(str(name or "")).strip()
            if not _CHANNEL_NAME.match(value):
                raise RequirementError(
                    f"{where}: {value[:40]!r} is not a channel name")
            kept.append(value)
        if kept:
            clean[kind] = kept
    if not clean:
        raise RequirementError(f"{where}: channels names nothing to read")
    return clean

ENRICHMENTS = {"dns_a", "dns_mx", "dns_ns", "dns_txt", "cert",
               "registration_age", "cluster", "platform"}

OUTPUTS = {"queue", "sigma", "misp", "rpz", "proxy", "mail_gateway", "report",
           "advisory", "takedown"}

REQUIRED = ("id", "question", "rationale", "owner", "priority", "protects",
            "selectors", "schedule", "acceptance", "outputs")

ID_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,40}$")


class RequirementError(ValueError):
    """A requirement was refused. The message names the file and the problem."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _load_yaml(text: str, where: str):
    try:
        import yaml
    except ImportError as error:
        raise RequirementError(
            "requirement files need PyYAML: pip install pyyaml") from error
    try:
        # safe_load builds only plain data. The full loader would construct
        # arbitrary Python objects named in the file, which is remote code
        # execution by another name.
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RequirementError(
            f"{where}: not readable as YAML: {str(exc)[:200]}") from exc


def parse(text: str, where: str = "<string>") -> dict:
    """Turn requirement text into a validated dictionary, or raise."""
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise RequirementError(f"{where}: larger than {MAX_FILE_BYTES} bytes")
    if ANCHOR.search(text):
        raise RequirementError(
            f"{where}: YAML anchors and aliases are not allowed in a requirement"
        )

    body = _load_yaml(text, where)
    if not isinstance(body, dict):
        raise RequirementError(f"{where}: a requirement must be a mapping")
    if len(body) > MAX_KEYS:
        raise RequirementError(f"{where}: too many keys")

    return validate(body, where)


def _text(body, key, where, limit=1000, required=True) -> str:
    value = body.get(key)
    if value is None:
        if required:
            raise RequirementError(f"{where}: {key} is required")
        return ""
    if not isinstance(value, str):
        raise RequirementError(f"{where}: {key} must be text")
    clean = safety.remove_control(safety.collapse_whitespace(value)).strip()
    if required and not clean:
        raise RequirementError(f"{where}: {key} is empty")
    return clean[:limit]


def validate(body: dict, where: str = "<string>") -> dict:
    """Check a requirement's shape. Returns the normalised form."""
    for key in REQUIRED:
        if key not in body:
            raise RequirementError(f"{where}: {key} is required")

    ident = _text(body, "id", where, 42)
    if not ID_PATTERN.match(ident):
        raise RequirementError(
            f"{where}: id must start with a letter and use letters, digits, - or _"
        )

    priority = body.get("priority")
    if priority not in PRIORITIES:
        raise RequirementError(f"{where}: priority must be 1, 2 or 3")

    fixtures = body.get("fixtures") or []
    if not isinstance(fixtures, list):
        raise RequirementError(f"{where}: fixtures must be a list")
    clean_fixtures = []
    for item in fixtures[:20]:
        if not isinstance(item, dict):
            raise RequirementError(f"{where}: each fixture must be a mapping")
        value = str(item.get("value") or "").strip().lower()
        if not value:
            raise RequirementError(f"{where}: a fixture needs a value")
        if "satisfies" not in item:
            raise RequirementError(
                f"{where}: fixture {value!r} must say whether it satisfies"
                " this requirement")
        clean_fixtures.append({
            "name": _text(item, "name", where, 120, required=False) or value,
            "value": safety.remove_control(value)[:253],
            "type": str(item.get("type") or "domain"),
            "satisfies": bool(item["satisfies"]),
        })

    needs = body.get("needs") or []
    if isinstance(needs, str):
        needs = [needs]
    if not isinstance(needs, list):
        raise RequirementError(f"{where}: needs must be a list of capabilities")
    clean_needs = sorted({str(n).strip() for n in needs if str(n).strip()})
    unknown = [n for n in clean_needs if n not in capability.NAMES]
    if unknown:
        # Refused rather than ignored. An ignored typo means the requirement
        # falls back to matching by selector type, which is the defect this
        # field exists to fix, and it would do so silently.
        raise RequirementError(
            f"{where}: unknown capability in needs: {', '.join(unknown)}."
            f" Known: {', '.join(sorted(capability.NAMES))}")

    protects = body.get("protects") or []
    if isinstance(protects, str):
        protects = [protects]
    if not isinstance(protects, list) or not protects:
        raise RequirementError(f"{where}: protects must list who this defends")
    unknown = {str(p) for p in protects} - PROTECTS
    if unknown:
        raise RequirementError(
            f"{where}: unknown protects value {sorted(unknown)}; "
            f"choose from {sorted(PROTECTS)}"
        )

    schedule = _text(body, "schedule", where, 20).lower()
    if schedule not in SCHEDULES:
        raise RequirementError(
            f"{where}: schedule must be one of {sorted(SCHEDULES)}"
        )

    selectors = body.get("selectors") or []
    if not isinstance(selectors, list) or not selectors:
        raise RequirementError(f"{where}: at least one selector is required")
    clean_selectors = []
    for entry in selectors:
        if isinstance(entry, str):
            entry = {"generator": entry}
        if not isinstance(entry, dict):
            raise RequirementError(f"{where}: each selector must name a generator")
        generator = str(entry.get("generator", "")).strip().lower()
        if generator not in GENERATORS:
            raise RequirementError(
                f"{where}: unknown selector generator {generator!r}; "
                f"choose from {sorted(GENERATORS)}"
            )
        params = entry.get("params") or {}
        if not isinstance(params, dict):
            raise RequirementError(f"{where}: selector params must be a mapping")
        if generator == "channels":
            params = _clean_channels(params, where)
        clean_selectors.append({"generator": generator, "params": params})

    outputs = body.get("outputs") or []
    if isinstance(outputs, str):
        outputs = [outputs]
    if not isinstance(outputs, list) or not outputs:
        raise RequirementError(f"{where}: at least one output is required")
    unknown = {str(o) for o in outputs} - OUTPUTS
    if unknown:
        raise RequirementError(
            f"{where}: unknown output {sorted(unknown)}; choose from {sorted(OUTPUTS)}"
        )

    scope = body.get("asset_scope") or {}
    if not isinstance(scope, dict):
        raise RequirementError(f"{where}: asset_scope must be a mapping")
    scope_types = scope.get("types") or []
    if isinstance(scope_types, str):
        scope_types = [scope_types]
    unknown = {str(t) for t in scope_types} - set(assets.TYPES)
    if unknown:
        raise RequirementError(f"{where}: unknown asset type in scope {sorted(unknown)}")

    # Scoping by id as well as by type. A bank with nine critical domains and
    # seventy others needs to ask a question about the nine, and `types` alone
    # cannot say that: the whole register is one type. Ids are validated for
    # shape here and checked against the register at coverage time, because a
    # pack is written before it is loaded and an id that does not exist yet is
    # an authoring error rather than a parse error.
    scope_ids = scope.get("ids") or []
    if isinstance(scope_ids, str):
        scope_ids = [scope_ids]
    if not isinstance(scope_ids, list):
        raise RequirementError(f"{where}: asset_scope.ids must be a list")
    clean_ids = sorted({safety.remove_control(str(i)).strip()[:64]
                        for i in scope_ids if str(i).strip()})
    for ident in clean_ids:
        if not ID_PATTERN.match(ident):
            raise RequirementError(
                f"{where}: asset_scope.ids holds {ident!r}, which is not an"
                " asset id")

    if "enabled" in body:
        raise RequirementError(
            f"{where}: a file cannot enable itself. Use 'recommended: true' to "
            "advise it, and enable it here with: nepcti requirement --enable"
        )

    enrichment = [str(e).strip().lower()[:40]
                  for e in (body.get("enrichment") or [])]
    unknown = set(enrichment) - ENRICHMENTS
    if unknown:
        raise RequirementError(
            f"{where}: unknown enrichment {sorted(unknown)}; "
            f"choose from {sorted(ENRICHMENTS)}"
        )

    connectors = body.get("connectors", "auto")
    if isinstance(connectors, str):
        if connectors != "auto":
            connectors = [connectors]
    if isinstance(connectors, list):
        connectors = [str(c).strip().lower()[:40] for c in connectors if str(c).strip()]

    return {
        "id": ident,
        "question": _text(body, "question", where, 300),
        "rationale": _text(body, "rationale", where, 1000),
        "owner": _text(body, "owner", where, 120),
        "priority": int(priority),
        "protects": sorted({str(p) for p in protects}),
        "asset_scope": {"types": sorted({str(t) for t in scope_types}),
                        "ids": clean_ids},
        "selectors": clean_selectors,
        "fixtures": clean_fixtures,
        "needs": clean_needs,
        "connectors": connectors,
        "enrichment": enrichment,
        "schedule": schedule,
        "acceptance": _text(body, "acceptance", where, 500),
        "severity": body.get("severity") or [],
        "outputs": sorted({str(o) for o in outputs}),
        # What the pack author advises. Whether it actually runs here is a
        # local decision recorded by set_enabled, never by a file someone
        # downloaded. An installed pack must not start collecting unasked.
        "recommended": bool(body.get("recommended", False)),
    }


def content_hash(requirement: dict) -> str:
    """Return a stable hash of a requirement, used to tell whether an uploaded file changed it."""
    payload = json.dumps(requirement, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# --- storage and reconciliation -------------------------------------------


def _store(conn, requirement: dict, pack: str, source_file: str, actor: str) -> str:
    """Write one requirement. Returns 'created', 'updated' or 'unchanged'."""
    digest = content_hash(requirement)
    body = json.dumps(requirement, sort_keys=True)
    existing = conn.execute(
        """SELECT content_hash, version, retired_at FROM requirements WHERE id = ?""",
        (requirement["id"],),
    ).fetchone()

    if existing is None:
        conn.execute(
            """INSERT INTO requirements
                 (id, question, rationale, owner, priority, protects, schedule,
                  acceptance, body, content_hash, version, enabled, pack,
                  source_file, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?, ?)""",
            (requirement["id"], requirement["question"], requirement["rationale"],
             requirement["owner"], requirement["priority"],
             ",".join(requirement["protects"]), requirement["schedule"],
             requirement["acceptance"], body, digest, pack, source_file,
             _now(), _now()),
        )
        # A new requirement arrives disabled. Nobody should discover that a pack
        # they installed started collecting without being asked.
        version = 1
        outcome = "created"

    elif existing["content_hash"] == digest:
        # Same content. Re-attach it to the pack, which also brings back a
        # requirement that was retired when its file went missing.
        conn.execute(
            """UPDATE requirements SET pack = ?, source_file = ?, retired_at = NULL
               WHERE id = ?""",
            (pack, source_file, requirement["id"]),
        )
        conn.commit()
        return "unchanged"

    else:
        version = int(existing["version"]) + 1
        conn.execute(
            """UPDATE requirements SET question = ?, rationale = ?, owner = ?,
                   priority = ?, protects = ?, schedule = ?, acceptance = ?,
                   body = ?, content_hash = ?, version = ?, pack = ?,
                   source_file = ?, updated_at = ?, retired_at = NULL
               WHERE id = ?""",
            (requirement["question"], requirement["rationale"], requirement["owner"],
             requirement["priority"], ",".join(requirement["protects"]),
             requirement["schedule"], requirement["acceptance"], body, digest,
             version, pack, source_file, _now(), requirement["id"]),
        )
        outcome = "updated"

    # Every version is kept. A finding records the version that produced it, so
    # deleting an old one would orphan the evidence behind a decision.
    conn.execute(
        """INSERT OR REPLACE INTO requirement_versions
             (requirement_id, version, body, content_hash, loaded_at, loaded_by)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (requirement["id"], version, body, digest, _now(), actor),
    )
    audit_log.record(conn, host=requirement["id"], action=f"requirement_{outcome}",
                 actor=actor, reason=requirement["question"][:200])
    return outcome


def load_pack(conn, directory, actor: str, pack: str = "") -> dict:
    """Load a directory of requirement files, reconciling against what is stored.

    Three cases, and the third is the one most tools get wrong: a requirement
    whose file has disappeared is disabled, never deleted. Removing a rule file
    from a repository does not mean the history of what it found should vanish.
    """
    directory = Path(directory)
    if not directory.is_dir():
        raise RequirementError(f"no such pack directory: {directory}")
    pack = pack or directory.name

    files = sorted(list(directory.glob("*.yml")) + list(directory.glob("*.yaml")))
    if not files:
        raise RequirementError(f"{directory}: no .yml files found")

    parsed, errors, seen = [], [], set()
    for path in files:
        try:
            requirement = parse(path.read_text(encoding="utf-8", errors="replace"),
                                where=path.name)
        except RequirementError as exc:
            errors.append(str(exc))
            continue
        except OSError as exc:
            errors.append(f"{path.name}: {exc}")
            continue
        if requirement["id"] in seen:
            errors.append(f"{path.name}: duplicate id {requirement['id']}")
            continue
        seen.add(requirement["id"])
        parsed.append((requirement, path.name))

    report = {"pack": pack, "created": 0, "updated": 0, "unchanged": 0,
              "retired": 0, "errors": errors}

    # One bad file disables one requirement, not the whole pack. That is the
    # argument for a file per requirement rather than one large document.
    for requirement, filename in parsed:
        outcome = _store(conn, requirement, pack, filename, actor)
        report[outcome] += 1

    gone = conn.execute(
        "SELECT id FROM requirements WHERE pack = ? AND retired_at IS NULL",
        (pack,),
    ).fetchall()
    for row in gone:
        if row["id"] in seen:
            continue
        conn.execute(
            "UPDATE requirements SET retired_at = ?, enabled = 0 WHERE id = ?",
            (_now(), row["id"]),
        )
        audit_log.record(conn, host=row["id"], action="requirement_retire", actor=actor,
                     reason="the file was removed from the pack")
        report["retired"] += 1

    conn.commit()
    return report


def set_enabled(conn, requirement_id: str, enabled: bool, actor: str,
                reason: str = "") -> bool:
    """Switch a requirement on or off and record who did it; returns False if it does not exist."""
    row = conn.execute("SELECT id FROM requirements WHERE id = ?",
                       (requirement_id,)).fetchone()
    if row is None:
        return False
    conn.execute("UPDATE requirements SET enabled = ?, updated_at = ? WHERE id = ?",
                 (1 if enabled else 0, _now(), requirement_id))
    audit_log.record(conn, host=requirement_id,
                 action="requirement_enable" if enabled else "requirement_disable",
                 actor=actor, reason=safety.remove_control(reason)[:300])
    conn.commit()
    return True


def get(conn, requirement_id: str):
    """Return one requirement row, or None."""
    return conn.execute("SELECT * FROM requirements WHERE id = ?",
                        (requirement_id,)).fetchone()


def listing(conn, include_retired: bool = False) -> list:
    """Return the requirements in priority order, leaving out retired ones unless asked."""
    sql = "SELECT * FROM requirements"
    if not include_retired:
        sql += " WHERE retired_at IS NULL"
    sql += " ORDER BY priority, id"
    return conn.execute(sql).fetchall()


def body_of(row) -> dict:
    """Return the parsed body of a requirement row, or an empty dict if it cannot be read."""
    try:
        return json.loads(row["body"])
    except (TypeError, ValueError, KeyError):
        return {}


# --- coverage --------------------------------------------------------------

COVERED = "covered"
PARTIAL = "partial"
UNCOVERED = "uncovered"
STALE = "stale"
DISABLED = "disabled"
RETIRED = "retired"


def coverage(conn, row, available_connectors=None, capabilities=None) -> dict:
    """Work out whether a requirement can be answered, and say why not.

    Status is computed, never typed by a person. An uncovered requirement is a
    feature: it is how the framework shows a gap instead of collecting nothing
    and looking healthy while it does so.

    available_connectors is injected so this is testable before the connector
    registry exists. None means the registry is not yet installed, which is
    reported honestly rather than assumed either way.
    """
    body = body_of(row)
    detail = {"status": UNCOVERED, "reasons": [], "needs_assets": [],
              "selectors": [], "connectors": []}

    if row["retired_at"]:
        detail["status"] = RETIRED
        detail["reasons"].append("the file was removed from its pack")
        return detail

    held = {r["type"] for r in assets.listing(conn)}
    satisfied, unsatisfied = [], []

    for selector in body.get("selectors", []):
        generator = selector.get("generator")
        spec = GENERATORS.get(generator)
        if spec is None:
            unsatisfied.append(generator)
            detail["reasons"].append(f"unknown generator {generator}")
            continue
        if spec.get("from_params"):
            kinds = channel_types(selector.get("params"))
            if kinds:
                satisfied.append(generator)
                for kind in sorted(kinds):
                    detail["selectors"].append(
                        {"generator": generator, "from": ["the file"],
                         "produces": kind})
            else:
                unsatisfied.append(generator)
                detail["reasons"].append(f"{generator} names nothing to read")
            continue
        usable = spec["consumes"] & held
        scope_ids = set(body.get("asset_scope", {}).get("ids") or [])
        if scope_ids:
            known = {a["id"] for a in assets.listing(conn)}
            missing = sorted(scope_ids - known)
            if missing:
                # Named and absent. Reported rather than ignored, because a
                # requirement scoped to assets that do not exist collects
                # nothing and looks like a quiet week.
                detail["reasons"].append(
                    "asset_scope.ids names assets that are not declared: "
                    + ", ".join(missing))
                detail.setdefault("needs_assets", []).extend(missing)
        scope = set(body.get("asset_scope", {}).get("types") or [])
        if scope:
            narrowed = spec["consumes"] & scope
            # A scope that excludes a type the generator feeds on is legal and
            # is usually a mistake, so it is reported rather than silently
            # obeyed. The sharp case: `keyword` consumes brand and product,
            # the brand keywords are product assets, and a scope without
            # product leaves the requirement searching full legal names like
            # "nabil bank ltd.", which match no hostname. Three of the ten
            # shipped requirements had exactly that until their own fixtures
            # caught it.
            excluded = sorted((spec["consumes"] & held) - narrowed)
            if excluded:
                detail["reasons"].append(
                    f"{generator} also feeds on " + ", ".join(excluded)
                    + ", which this requirement's asset_scope excludes")
            usable &= scope
        if usable:
            satisfied.append(generator)
            detail["selectors"].append(
                {"generator": generator, "from": sorted(usable),
                 "produces": spec["produces"]}
            )
        else:
            unsatisfied.append(generator)
            wanted = sorted(spec["consumes"] - held)
            detail["needs_assets"].extend(wanted)
            detail["reasons"].append(
                f"{generator} needs an asset of type "
                + " or ".join(wanted or sorted(spec["consumes"]))
            )

    if available_connectors is None:
        detail["reasons"].append(
            "no connector registry is installed yet, so sources cannot be checked"
        )
    else:
        wanted = body.get("connectors", "auto")
        produced = {s["produces"] for s in detail["selectors"]}
        needs = set(body.get("needs") or [])
        if wanted == "auto":
            by_type = [c for c, kinds in (available_connectors or {}).items()
                       if produced & set(kinds)]
            if needs and capabilities is not None:
                # D1's fix. A type match says only "I will take that
                # selector". The requirement says which questions it needs
                # answered, the connector says which it claims to answer, and
                # a connector that matches on type while claiming none of them
                # is **not** counted. The drop is reported rather than
                # silent, because a matrix that quietly reports fewer sources
                # is as hard to trust as one that flatters itself.
                usable = [c for c in by_type
                          if needs & set(capabilities.get(c, ()))]
                dropped = sorted(set(by_type) - set(usable))
                if dropped:
                    detail["reasons"].append(
                        "these take the selector but claim none of "
                        + ", ".join(sorted(needs)) + ": " + ", ".join(dropped))
            else:
                usable = by_type
                if not needs:
                    detail["reasons"].append(
                        "this requirement names no `needs`, so its sources are "
                        "matched by selector type alone, which overstates "
                        "coverage (D1)")
        else:
            usable = [c for c in wanted if c in (available_connectors or {})]
            missing = [c for c in wanted if c not in (available_connectors or {})]
            if missing:
                detail["reasons"].append(
                    f"these connectors are not installed: {', '.join(sorted(missing))}"
                )
            if needs and capabilities is not None:
                # The same overstatement from the other direction. An author
                # who names sources by hand can name ones that answer only
                # part of the question, and nothing used to say so. IR-08 in
                # the sample pack asks whether a domain exists and who holds
                # it, needs registration evidence, and names only `dns`.
                claimed = set()
                for name in usable:
                    claimed |= set(capabilities.get(name, ()))
                unmet = sorted(needs - claimed)
                if unmet:
                    detail["reasons"].append(
                        "the named sources claim none of: " + ", ".join(unmet))
                    detail["unmet_needs"] = unmet
        if needs:
            detail["needs"] = sorted(needs)
        detail["connectors"] = sorted(usable)
        if not usable:
            detail["reasons"].append("no installed connector can answer this")

    if not row["enabled"]:
        detail["status"] = DISABLED
        detail["reasons"].insert(0, "nobody has enabled this requirement yet")
        return detail

    if not satisfied:
        detail["status"] = UNCOVERED
    elif unsatisfied or (available_connectors is not None and not detail["connectors"]):
        detail["status"] = PARTIAL
    elif available_connectors is None:
        detail["status"] = PARTIAL
    elif detail.get("unmet_needs"):
        detail["status"] = PARTIAL
    elif _is_stale(row):
        detail["status"] = STALE
        detail["reasons"].append("it has not run inside its own schedule")
    else:
        detail["status"] = COVERED

    return detail


# Two different questions, and conflating them made "daily" mean "every
# thirty-seven hours, and always reported late when it does run".
#
#   PERIOD_HOURS    has a full period passed, so should it run now
#   MAX_AGE_HOURS   has it gone long enough that coverage is in doubt
#
# The tolerance is deliberately looser than the period, so a requirement that
# runs on time is never also reported stale.
MAX_AGE_HOURS = {"hourly": 3, "daily": 36, "weekly": 192, "monthly": 816,
                 "manual": None}
PERIOD_HOURS = {"hourly": 1, "daily": 24, "weekly": 168, "monthly": 720,
                "manual": None}


def _hours_since(stamp) -> float:
    """Hours since a stored timestamp, or a very large number if unreadable."""
    if not stamp:
        return float("inf")
    try:
        last = datetime.fromisoformat(stamp)
    except (TypeError, ValueError):
        return float("inf")
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - last).total_seconds() / 3600


def is_due(row) -> bool:
    """Whether a full period has passed since this requirement last ran.

    Measured from the end of the last run to now, as DESIGN.md section 14.1
    requires, so a slow run never overlaps itself.
    """
    period = PERIOD_HOURS.get(row["schedule"])
    if period is None:
        return False
    return _hours_since(row["last_run_at"]) >= period


def _is_stale(row) -> bool:
    limit = MAX_AGE_HOURS.get(row["schedule"])
    if limit is None:
        return False
    if not row["last_run_at"]:
        return True
    try:
        last = datetime.fromisoformat(row["last_run_at"])
    except (TypeError, ValueError):
        return True
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - last).total_seconds() > limit * 3600


def _configured_settings():
    """The operator's connector settings, so "installed" means "usable here".

    Without them every connector that needs a setting (a key, a channel list,
    the onion switch) reported as not installed on the board and in the pack
    audit, even when the config had it, while runs, which do pass settings,
    used it. Fixed 8 Dec 2026.
    """
    try:
        from . import config as config_module
        return config_module.load().connectors
    except Exception:                                   # noqa: BLE001
        return {}


def installed_connectors(settings=None):
    """The connector registry, or None if it cannot be imported.

    Returning None rather than an empty mapping keeps the distinction the whole
    design rests on: no registry is not the same as a registry with nothing in
    it, and coverage reports the two differently.
    """
    try:
        from . import connect
    except ImportError:
        return None
    return connect.accepts_map(settings if settings is not None
                               else _configured_settings())


def installed_capabilities(settings=None):
    """{connector_id: capabilities}, or None when no registry is installed."""
    try:
        from . import connect
    except ImportError:
        return None
    return connect.answers_map(settings if settings is not None
                               else _configured_settings())


def board(conn, available_connectors=None, capabilities=None) -> list:
    """Every requirement with its current status, for the direction screen."""
    if capabilities is None and available_connectors is not None:
        capabilities = installed_capabilities()
    out = []
    for row in listing(conn):
        detail = coverage(conn, row, available_connectors, capabilities)
        out.append({
            "id": row["id"], "question": row["question"], "owner": row["owner"],
            "priority": row["priority"], "schedule": row["schedule"],
            "enabled": bool(row["enabled"]), "version": row["version"],
            "status": detail["status"], "reasons": detail["reasons"],
            "selectors": detail["selectors"], "connectors": detail["connectors"],
        })
    out.sort(key=lambda r: (r["priority"], r["id"]))
    return out



# --- fixtures, which test the library as a library -------------------------
#
# The design says each requirement ships with one example that should satisfy
# it and one that should not. Without them the pack is a set of declarations
# nobody has ever run: a requirement whose selectors reach nothing looks
# exactly like a quiet week, and that is the failure this whole framework is
# built to avoid.
#
# What "satisfies" means here is deliberately narrow and checkable: would any
# selector this requirement produces, from the assets this institution has
# declared, reach the fixture's value. It is the requirement's own reach that
# is under test, not the rules engine and not a verdict.

def _reaches(selector_type: str, selector_value: str, value: str) -> bool:
    """Would a selector of this shape reach this value."""
    selector_value = (selector_value or "").strip().lower()
    value = (value or "").strip().lower()
    if not selector_value or not value:
        return False
    if selector_type in ("domain", "package", "netblock", "person"):
        return value == selector_value or value.endswith("." + selector_value)
    if selector_type == "keyword":
        return selector_value in value
    return value == selector_value


def check_fixtures(conn, row, cap: int = 4000) -> dict:
    """Run a requirement's own examples against its own reach."""
    from . import expand as expand_module

    body = body_of(row)
    fixtures = body.get("fixtures") or []
    scope = set(body.get("asset_scope", {}).get("types") or []) or None
    scope_ids = set(body.get("asset_scope", {}).get("ids") or []) or None

    def _plausible_parents(value: str) -> list:
        """The assets a fixture value could have been produced from.

        Matched on the owner label rather than the whole name, because a
        lookalike changes the suffix and a keyword is a fragment. This is what
        makes the check exact: the alternative is enumerating a capped space
        and answering alphabetically.
        """
        value = (value or "").lower()
        out = []
        for asset in assets.listing(conn):
            canonical = (asset["canonical"] or "").lower()
            if not canonical:
                continue
            owner = canonical.split(".")[0]
            if canonical in value or (len(owner) > 3 and owner in value):
                out.append(asset["id"])
        return out

    produced = []
    for selector in body.get("selectors", []):
        generator = selector.get("generator")
        if generator not in GENERATORS:
            continue
        try:
            narrow = sorted({asset_id for fixture in fixtures
                             for asset_id in _plausible_parents(fixture["value"])})
            items = expand_module.expand(
                conn, generator, params=selector.get("params"),
                scope_types=scope, max_total=cap,
                asset_ids=(sorted(set(narrow) & scope_ids) if scope_ids
                           else (narrow or None)))
        except Exception as error:          # noqa: BLE001
            # A generator that cannot run is a finding about the requirement,
            # not a reason to pass it. Reported and the fixture fails.
            return {"id": row["id"], "ran": False, "results": [],
                    "reason": f"{generator} could not expand: {error}"}
        produced.extend(items)

    if not produced:
        # Nothing to test against. This is not a fixture failure: the
        # requirement's generators need assets this institution has not
        # declared, which the coverage layer already reports as a gap. IR-04
        # in the sample pack is exactly this, and it ships disabled for the
        # same reason.
        return {"id": row["id"], "ran": False, "selectors": 0, "results": [],
                "failures": [],
                "reason": "no selector could be produced, because the assets"
                          " this requirement feeds on are not declared"}

    results = []
    for fixture in fixtures:
        hit = next((item for item in produced
                    if _reaches(item.type, item.value, fixture["value"])), None)
        reached = hit is not None
        results.append({
            "name": fixture["name"],
            "value": fixture["value"],
            "expected": fixture["satisfies"],
            "reached": reached,
            "by": f"{hit.type}={hit.value}" if hit else "",
            "ok": reached == fixture["satisfies"],
        })
    return {"id": row["id"], "ran": True, "selectors": len(produced),
            "results": results,
            "failures": [r for r in results if not r["ok"]],
            "reason": "" if fixtures else "this requirement ships no fixtures"}

# --- auditing a pack -------------------------------------------------------

# Enrichment that cannot be produced for every namespace. Registration dates are
# the sharp case: .np publishes no RDAP and no port 43 WHOIS, and .ph has no
# RDAP either, so a requirement resting on domain age is partly blind in exactly
# the namespaces this tool exists for (COLLECTION.md section 1).
NAMESPACE_LIMITED = {
    "registration_age": (
        "no registration date is obtainable for .ph at all, and for .np only "
        "through the registry's own web lookup; use first_seen from certificate "
        "transparency as well"
    ),
}

_WINDOW = re.compile(r"(\d+)\s*(hour|day|week|month)s?", re.I)
_PERIOD_HOURS = {"hourly": 1, "daily": 24, "weekly": 168, "monthly": 720,
                 "manual": None}
_UNIT_HOURS = {"hour": 1, "day": 24, "week": 168, "month": 720}


def _acceptance_hours(text: str):
    """The window an acceptance criterion names, in hours, if it names one."""
    match = _WINDOW.search(text or "")
    if not match:
        return None
    return int(match.group(1)) * _UNIT_HOURS[match.group(2).lower()]


def audit(bodies, connector_accepts=None, asset_types=None) -> list:
    """Find problems a pack author cannot see by reading one file.

    Written because reading my own ten files by eye missed a selector that no
    connector could consume, which would have meant part of a requirement
    quietly never running. A check that can be re-run beats an inspection done
    once.

    bodies: validated requirement dictionaries. connector_accepts: the registry
    map. asset_types: the types actually declared, if a database is at hand.
    """
    findings = []

    def note(ident, severity, message):
        """Record one problem found in a requirement file."""
        findings.append({"id": ident, "severity": severity, "message": message})

    by_shape = {}
    for body in bodies:
        ident = body["id"]
        produced = set()
        for selector in body["selectors"]:
            spec = GENERATORS.get(selector["generator"])
            if spec and spec.get("from_params"):
                produced |= channel_types(selector.get("params"))
            elif spec:
                produced.add(spec["produces"])

        named = body["connectors"]
        if named != "auto" and connector_accepts is not None:
            reachable = set()
            for connector in named:
                if connector not in connector_accepts:
                    registered = None
                    try:
                        from . import connect
                        registered = connect.get(connector)
                    except Exception:                   # noqa: BLE001
                        registered = None
                    if registered is not None:
                        # Installed but not configured here (a key not set,
                        # the onion switch off). A deployment choice, so its
                        # selectors are not "never run" by the pack's design.
                        note(ident, "info",
                             f"names connector {connector!r}, which is installed "
                             "but not configured here")
                        reachable |= set(registered.supports)
                    else:
                        note(ident, "info",
                             f"names connector {connector!r}, which is not installed")
                    continue
                reachable |= set(connector_accepts[connector])
            dead = produced - reachable
            if dead and reachable:
                note(ident, "error",
                     f"selectors produce {sorted(dead)} but the named connectors "
                     f"only take {sorted(reachable)}, so those selectors never run")

        if asset_types is not None:
            for selector in body["selectors"]:
                spec = GENERATORS.get(selector["generator"])
                if spec and not spec.get("from_params") and not (
                        spec["consumes"] & set(asset_types)):
                    note(ident, "info",
                         f"the {selector['generator']} generator has no assets to "
                         f"work from; it needs {' or '.join(sorted(spec['consumes']))}")

        period = _PERIOD_HOURS.get(body["schedule"])
        window = _acceptance_hours(body["acceptance"])
        if period and window and window > period * 2:
            note(ident, "warn",
                 f"runs {body['schedule']} but accepts work up to "
                 f"{window} hours old, which is looser than the schedule needs")
        if period and window and window < period:
            note(ident, "error",
                 f"accepts only {window} hours but runs every {period} hours, "
                 "so it can never meet its own acceptance criterion")
        if period and not window and body["schedule"] != "manual":
            note(ident, "warn",
                 "the acceptance criterion names no time window, so nothing can "
                 "decide whether it has been met")

        for item in body["enrichment"]:
            limit = NAMESPACE_LIMITED.get(item)
            if not limit:
                continue
            # The gap is only real if nothing else supplies the signal. A
            # requirement that also collects certificates has first_seen, which
            # is later than registration and therefore conservative.
            if item == "registration_age" and "cert" in body["enrichment"]:
                continue
            note(ident, "warn", f"{item}: {limit}")

        shape = (tuple(sorted(s["generator"] for s in body["selectors"])),
                 tuple(sorted(named)) if named != "auto" else ("auto",))
        by_shape.setdefault(shape, []).append(ident)

    for shape, idents in by_shape.items():
        if len(idents) > 1:
            note(", ".join(sorted(idents)), "info",
                 f"these collect identically ({'+'.join(shape[0])} via "
                 f"{'+'.join(shape[1])}); the questions differ but the queries "
                 "do not, so the planner should run them once")

    order = {"error": 0, "warn": 1, "info": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["id"]))
    return findings


def audit_pack(directory, connector_accepts=None, asset_types=None) -> dict:
    """Parse every file in a pack and audit the set."""
    directory = Path(directory)
    bodies, errors = [], []
    for path in sorted(list(directory.glob("*.yml")) + list(directory.glob("*.yaml"))):
        try:
            bodies.append(parse(path.read_text(encoding="utf-8", errors="replace"),
                                where=path.name))
        except (RequirementError, OSError) as exc:
            errors.append(str(exc))
    return {"parsed": len(bodies), "errors": errors,
            "findings": audit(bodies, connector_accepts, asset_types)}
