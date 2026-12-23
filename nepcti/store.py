"""SQLite storage for brands, indicators, verdicts and the audit trail."""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS collection_observations (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  canonical TEXT NOT NULL,
  skeleton TEXT,
  registrable TEXT,
  suffix TEXT,
  platform TEXT,
  -- Three clocks, because one conflates two different facts and the metric
  -- this tool is judged on depends on telling them apart (D11).
  --
  --   source_time  when the outside world could first have known: a
  --                certificate's notBefore, a registration date, a post's
  --                publication time. Written by whoever the observation is
  --                about, so it is refused when it sits in the future.
  --   ingested_at  when **this tool** recorded it. Never updated, because a
  --                second sighting does not change when we first learned.
  --   processed_at when enrichment and triage finished with it.
  --
  -- `first_seen` is kept and keeps its old meaning, the earliest sighting,
  -- because the decay model, the what-changed report and the emit layer all
  -- read it. What changed is that detection is no longer measured from it:
  -- for a name found through certificate transparency `first_seen` **is** the
  -- certificate date, so measuring the gap between them answered zero.
  first_seen TEXT,
  last_seen TEXT,
  source_time TEXT,
  ingested_at TEXT,
  processed_at TEXT,
  sources TEXT NOT NULL,
  requirement_ids TEXT,
  run_ids TEXT,
  selector TEXT,
  generator TEXT,
  asset_id TEXT,
  confidence REAL NOT NULL DEFAULT 0.5,
  minimised TEXT,
  flags TEXT,
  enrichment TEXT,
  -- The triage verdict is kept here as well as inside enrichment, because a
  -- query has to filter and order by it. Reading a window of recent rows and
  -- filtering the JSON in Python dropped a high-priority name that happened
  -- to be older than the window, which is the one thing a queue must not do.
  triage_class TEXT,
  triage_priority TEXT,
  status TEXT NOT NULL DEFAULT 'new',
  UNIQUE (type, canonical)
);
CREATE INDEX IF NOT EXISTS idx_obs_canonical ON collection_observations(canonical);
CREATE INDEX IF NOT EXISTS idx_obs_registrable ON collection_observations(registrable);
CREATE INDEX IF NOT EXISTS idx_obs_skeleton ON collection_observations(skeleton);
CREATE INDEX IF NOT EXISTS idx_obs_status ON collection_observations(status);
CREATE INDEX IF NOT EXISTS idx_obs_type ON collection_observations(type);

CREATE TABLE IF NOT EXISTS verdict_history (
  -- Keyed on its own identity, not on (obs_id, at). Timestamps are stored to
  -- the second, and enrich followed by reclassify lands two real changes
  -- inside one second, which a composite key silently discarded.
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  obs_id TEXT NOT NULL,
  class TEXT NOT NULL,
  priority TEXT NOT NULL,
  previous_class TEXT,
  previous_priority TEXT,
  at TEXT NOT NULL,
  run_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_verdict_at ON verdict_history(at);
CREATE INDEX IF NOT EXISTS idx_verdict_obs ON verdict_history(obs_id);

CREATE TABLE IF NOT EXISTS observation_links (
  from_id TEXT NOT NULL,
  to_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  first_seen TEXT,
  last_seen TEXT,
  detail TEXT,
  PRIMARY KEY (from_id, to_id, kind)
);
CREATE INDEX IF NOT EXISTS idx_links_to ON observation_links(to_id, kind);
CREATE INDEX IF NOT EXISTS idx_links_from ON observation_links(from_id, kind);

CREATE TABLE IF NOT EXISTS collection_runs (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL DEFAULT 'running',
  requirements TEXT,
  planned INTEGER NOT NULL DEFAULT 0,
  issued INTEGER NOT NULL DEFAULT 0,
  trimmed INTEGER NOT NULL DEFAULT 0,
  observations INTEGER NOT NULL DEFAULT 0,
  actor TEXT,
  detail TEXT
);

CREATE TABLE IF NOT EXISTS query_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  requirement_ids TEXT NOT NULL,
  connector TEXT NOT NULL,
  selector_type TEXT NOT NULL,
  selector_value TEXT NOT NULL,
  generator TEXT,
  status TEXT NOT NULL,
  observations INTEGER NOT NULL DEFAULT 0,
  detail TEXT,
  started_at TEXT,
  duration_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_query_log_run ON query_log(run_id);
CREATE INDEX IF NOT EXISTS idx_query_log_sel ON query_log(connector, selector_value);
CREATE INDEX IF NOT EXISTS idx_query_log_status ON query_log(status);

CREATE TABLE IF NOT EXISTS connector_state (
  connector TEXT NOT NULL,
  requirement_id TEXT NOT NULL,
  last_run_at TEXT,
  last_success_at TEXT,
  cursor TEXT,
  PRIMARY KEY (connector, requirement_id)
);

CREATE TABLE IF NOT EXISTS requirements (
  id TEXT PRIMARY KEY,
  question TEXT NOT NULL,
  rationale TEXT,
  owner TEXT NOT NULL,
  priority INTEGER NOT NULL,
  protects TEXT NOT NULL,
  schedule TEXT NOT NULL,
  acceptance TEXT,
  body TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 0,
  pack TEXT,
  source_file TEXT,
  created_at TEXT,
  updated_at TEXT,
  retired_at TEXT,
  last_run_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_requirements_pack ON requirements(pack);

CREATE TABLE IF NOT EXISTS requirement_versions (
  requirement_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  body TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  loaded_at TEXT,
  loaded_by TEXT,
  PRIMARY KEY (requirement_id, version)
);

CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  canonical TEXT NOT NULL,
  owner TEXT,
  criticality INTEGER NOT NULL DEFAULT 2,
  verified INTEGER NOT NULL DEFAULT 0,
  sector TEXT,
  parent_id TEXT,
  source TEXT,
  added_by TEXT,
  added_at TEXT,
  retired_at TEXT,
  notes TEXT,
  UNIQUE (type, canonical)
);
CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(type);
CREATE INDEX IF NOT EXISTS idx_assets_canonical ON assets(canonical);
CREATE INDEX IF NOT EXISTS idx_assets_parent ON assets(parent_id);

CREATE TABLE IF NOT EXISTS brands (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  short_name TEXT,
  sector TEXT NOT NULL,
  notes TEXT
);

CREATE TABLE IF NOT EXISTS official_domains (
  domain TEXT PRIMARY KEY,
  brand_id TEXT NOT NULL,
  status TEXT,
  registrable TEXT,
  suffix TEXT,
  skeleton TEXT
);
CREATE INDEX IF NOT EXISTS idx_official_skeleton ON official_domains(skeleton);

CREATE TABLE IF NOT EXISTS brand_keywords (
  keyword TEXT NOT NULL,
  brand_id TEXT NOT NULL,
  PRIMARY KEY (keyword, brand_id)
);

CREATE TABLE IF NOT EXISTS lure_terms (
  term TEXT PRIMARY KEY,
  victim_type TEXT,
  category TEXT,
  why_included TEXT
);

CREATE TABLE IF NOT EXISTS allowlist (
  domain TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'legitimate',
  scope TEXT NOT NULL DEFAULT 'global',
  subtree INTEGER NOT NULL DEFAULT 0,
  source TEXT,
  added_by TEXT,
  added_at TEXT,
  note TEXT,
  PRIMARY KEY (domain, kind, scope)
);
CREATE INDEX IF NOT EXISTS idx_allowlist_domain ON allowlist(domain);

CREATE TABLE IF NOT EXISTS indicators (
  host TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  label TEXT,
  confidence TEXT,
  to_ids INTEGER NOT NULL DEFAULT 0,
  detected_by TEXT,
  target_id TEXT,
  sector TEXT,
  victim_type TEXT,
  url TEXT,
  event_uuid TEXT,
  event_info TEXT,
  event_class TEXT,
  first_seen TEXT,
  last_verified TEXT,
  expires_at TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  source TEXT,
  added_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_indicators_kind ON indicators(kind);

CREATE TABLE IF NOT EXISTS candidates (
  host TEXT PRIMARY KEY,
  registered_domain TEXT,
  tld TEXT,
  platform_type TEXT,
  platform TEXT,
  brand_keywords TEXT,
  target_ids TEXT,
  sector TEXT,
  lure_terms TEXT,
  victim_type TEXT,
  n_labels INTEGER,
  host_len INTEGER,
  n_hyphens INTEGER,
  n_digits INTEGER,
  entropy REAL,
  min_edit_distance_official INTEGER,
  sources TEXT,
  n_sources INTEGER,
  urlscan_malicious TEXT,
  issuer_free_ca TEXT,
  first_seen TEXT,
  example_url TEXT,
  page_title TEXT,
  ip TEXT,
  asn TEXT,
  in_manual_baseline TEXT,
  label TEXT
);

CREATE TABLE IF NOT EXISTS labels (
  host TEXT PRIMARY KEY,
  label TEXT,
  stratum TEXT,
  sample_weight REAL,
  priority REAL,
  priority_reasons TEXT,
  sector TEXT
);

CREATE TABLE IF NOT EXISTS variants (
  host TEXT NOT NULL,
  brand_id TEXT,
  base_domain TEXT,
  algorithm TEXT,
  exists_dns INTEGER,
  checked_at TEXT,
  PRIMARY KEY (host, base_domain, algorithm)
);
CREATE INDEX IF NOT EXISTS idx_variants_host ON variants(host);

CREATE TABLE IF NOT EXISTS observations (
  host TEXT NOT NULL,
  seen_at TEXT NOT NULL,
  resolved_ip TEXT,
  asn TEXT,
  cert_seen INTEGER,
  source TEXT,
  PRIMARY KEY (host, seen_at)
);

CREATE TABLE IF NOT EXISTS verdicts (
  host TEXT NOT NULL,
  decided_at TEXT NOT NULL,
  action TEXT NOT NULL,
  rule_id TEXT,
  confidence TEXT,
  reason TEXT,
  model_score REAL,
  policy TEXT,
  PRIMARY KEY (host, decided_at)
);

-- Append-only in spirit (SECURITY.md C12). Nothing in the code updates or
-- deletes a row here, so the fact that a rule fired cannot be erased by
-- someone later deciding the name was fine.
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  host TEXT,
  reason TEXT,
  rules_overridden TEXT,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_host ON audit(host);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit(action);

CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  counts TEXT
);
"""

COUNTED_TABLES = [
    "assets",
    "requirements",
    "collection_runs",
    "collection_observations",
    "query_log",
    "brands",
    "official_domains",
    "brand_keywords",
    "lure_terms",
    "allowlist",
    "indicators",
    "candidates",
    "labels",
    "variants",
    "verdicts",
    "audit",
]


def connect(path) -> sqlite3.Connection:
    """Open the SQLite database with the settings NepCTI relies on, creating its folder if needed."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    existed = path.exists()
    # A collection run holds the database for minutes at a time, and an
    # operator will reasonably run the console or another command while it
    # does. Without these two settings the second one dies with "database is
    # locked", which is how this was found: a posture audit crashed partway
    # through while a run was going.
    #
    #   timeout      wait for a writer rather than failing immediately
    #   journal=WAL  readers do not block the writer and the writer does not
    #                block readers, so the console stays usable during a run
    #   busy_timeout the same wait, for statements inside a transaction
    conn = sqlite3.connect(str(path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    try:
        conn.execute("PRAGMA journal_mode = WAL")
    except sqlite3.DatabaseError:
        # A database on a filesystem that cannot do WAL keeps its old mode;
        # the timeout above still applies.
        pass
    if not existed:
        # Readable by the owner only. Indicator data names real institutions
        # and should not be world readable (SECURITY.md C8, C11).
        try:
            path.chmod(0o600)
        except OSError:
            pass
    elif (_needs_migration(conn) or _needs_rekinding(conn)
          or _needs_remarking(conn)):
        # An existing database is brought up to the current shape here, not
        # only in `init_db`. Most entry points open with `connect`: the
        # console, `confirm`, `emit`, the reports. Adding a column to the
        # schema and migrating in `init_db` alone meant an existing database
        # kept the old shape until somebody happened to run a command that
        # creates one, and every read naming the new column failed until they
        # did. This is the same failure the prose store paid for with
        # `CREATE TABLE IF NOT EXISTS`, which creates an absent table and does
        # nothing whatever to one that exists.
        #
        # The check is a `PRAGMA table_info` and nothing else when there is
        # nothing to do, so an ordinary open costs one cheap read.
        _migrate(conn)
        _rekind_edges(conn)
        _remark_infrastructure(conn)
        conn.commit()
    return conn


def _rekind_edges(conn) -> int:
    """Give every generic edge the kind its record type establishes.

    `observed_for` used to mean three different things, because the record
    importer mapped the `host` field to one kind whatever the record was. On
    the research database **285 of 438 such edges pointed at a hostname**, and
    two consumers read them as addresses: `campaigns` called 27 of 40 groups
    "resolves to the same address" when they shared a nameserver, and
    `address_sharing` counted a provider's nameserver as a shared address,
    which fed a triage class and so moved names in the analyst queue.

    Every edge can be corrected exactly, because the record type is stored on
    the target: 190 NS, 102 A and 95 MX on the database this was measured on.
    An edge whose target carries no record type is **left alone**, because an
    edge of unknown meaning should keep a kind that says so.
    """
    import json as _json

    # Guards its own preconditions rather than trusting the caller. The triage
    # backfill taught this once already: a migration step that assumes a table
    # or a column exists takes the whole database open down when it does not,
    # and an open that fails is worse than a correction that is skipped.
    if not _columns(conn, "observation_links"):
        return 0
    if "enrichment" not in _columns(conn, "collection_observations"):
        return 0

    rows = conn.execute(
        """SELECT l.from_id, l.to_id, o.enrichment AS facts
             FROM observation_links l
             JOIN collection_observations o ON o.id = l.to_id
            WHERE l.kind = 'observed_for'""").fetchall()
    changed = 0
    for row in rows:
        try:
            record = (_json.loads(row["facts"] or "{}") or {}).get("record", "")
        except ValueError:
            record = ""
        kind = {"A": "resolves_to", "AAAA": "resolves_to", "NS": "delegated_to",
                "MX": "mail_exchanger_of",
                "CNAME": "aliases_to"}.get(str(record).strip().upper())
        if not kind:
            continue
        # The unique key is (from_id, to_id, kind), so a correction can collide
        # with an edge that already has the right kind. Ignoring that is right:
        # the correct edge already exists and the generic one goes.
        conn.execute(
            "UPDATE OR IGNORE observation_links SET kind = ?"
            " WHERE from_id = ? AND to_id = ? AND kind = 'observed_for'",
            (kind, row["from_id"], row["to_id"]))
        conn.execute(
            "DELETE FROM observation_links WHERE from_id = ? AND to_id = ?"
            " AND kind = 'observed_for'", (row["from_id"], row["to_id"]))
        changed += 1
    if changed:
        conn.commit()
    return changed


def _remark_infrastructure(conn) -> int:
    """Take the institutions' own infrastructure out of the analyst queue.

    A nameserver or mail exchanger exists in the data only because another
    name points at it, so it is that name's infrastructure and not a candidate
    anybody asked about. `enrich._link_nodes` has always marked the nodes it
    creates; the record importer never did, so the same name was infrastructure
    or a candidate depending on which path saw it first.

    Measured on the live database: **257 of 896 queue rows, 29%, were the
    institutions' own nameservers and mail exchangers.** A row somebody has
    already decided about is left alone, because a verdict outranks a
    reclassification.
    """
    if "enrichment" not in _columns(conn, "collection_observations"):
        return 0
    cursor = conn.execute(
        """UPDATE collection_observations SET status = 'infrastructure'
            WHERE status = 'new' AND type = 'hostname'
              AND enrichment LIKE '%"host"%'
              AND (enrichment LIKE '%"record": "NS"%'
                   OR enrichment LIKE '%"record": "MX"%')""")
    changed = cursor.rowcount or 0
    if changed:
        conn.commit()
    return changed


def _needs_remarking(conn) -> bool:
    if "enrichment" not in _columns(conn, "collection_observations"):
        return False
    row = conn.execute(
        """SELECT 1 FROM collection_observations
            WHERE status = 'new' AND type = 'hostname'
              AND enrichment LIKE '%"host"%'
              AND (enrichment LIKE '%"record": "NS"%'
                   OR enrichment LIKE '%"record": "MX"%')
            LIMIT 1""").fetchone()
    return row is not None


def _needs_rekinding(conn) -> bool:
    """Whether any generic edge can be given the kind its record establishes.

    Gated separately from the column migration, which was a mistake worth
    recording: the edge correction sat behind the clock columns, so a database
    that had already gained the columns never had its edges corrected. The two
    are different defects and they need different gates.
    """
    if not _columns(conn, "observation_links"):
        return False
    # The record type lives in the target's enrichment, so without that column
    # there is nothing to correct from. Guarded, because a migration that
    # assumes a column takes the whole database open down when it is absent.
    if "enrichment" not in _columns(conn, "collection_observations"):
        return False
    row = conn.execute(
        """SELECT 1 FROM observation_links l
             JOIN collection_observations o ON o.id = l.to_id
            WHERE l.kind = 'observed_for'
              AND (o.enrichment LIKE '%"record"%')
            LIMIT 1""").fetchone()
    return row is not None


def _needs_migration(conn) -> bool:
    """Whether this database is missing a column the current schema declares.

    Deliberately narrow: additive migration only, which is all this has ever
    needed. A rename or a drop needs a rebuild, and the migration says so
    rather than pretending.
    """
    observations = _columns(conn, "collection_observations")
    if not observations:
        return False
    wanted = {"source_time", "ingested_at", "processed_at", "triage_class",
              "triage_priority"}
    return bool(wanted - observations)


def connect_readonly(path) -> sqlite3.Connection:
    """Open the database so that writing is impossible, not merely unintended.

    A measurement must not change what it measures. `verify.sh` ends by saying
    "nothing touched your own database" and that was true only by accident:
    the evaluation scripts open the real database through `connect`, and the
    moment `connect` gained an additive migration those scripts began writing
    to it. One run of the verification added three columns to a live database
    and printed the reassurance anyway.

    `mode=ro` makes it structural. A database on an older shape then fails a
    read that names a new column, with the column in the error, which is the
    honest outcome: it says to migrate rather than migrating somebody's data
    as a side effect of being measured.
    """
    path = Path(path)
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.execute("PRAGMA query_only = ON")
    return conn


def _columns(conn, table) -> set:
    try:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    except sqlite3.Error:
        return set()
    return {row["name"] for row in rows}


def _backfill_triage(conn) -> int:
    """Copy the stored verdict into the new columns. Reads nothing new."""
    import json as _json

    rows = conn.execute(
        """SELECT id, enrichment FROM collection_observations
            WHERE enrichment IS NOT NULL AND enrichment != ''
              AND triage_priority IS NULL"""
    ).fetchall()
    moved = 0
    for row in rows:
        try:
            triage = (_json.loads(row["enrichment"]) or {}).get("triage") or {}
        except ValueError:
            continue
        if not triage.get("priority"):
            continue
        conn.execute(
            """UPDATE collection_observations
                  SET triage_class = ?, triage_priority = ? WHERE id = ?""",
            (triage.get("class"), triage["priority"], row["id"]),
        )
        moved += 1
    if moved:
        # Committed here, so the helper is safe to call on its own and not
        # only from inside a migration that commits afterwards.
        conn.commit()
    return moved


def _migrate(conn) -> None:
    """Bring an older database up to the current shape.

    The allowlist gained kind, scope and subtree when the single trusted list
    became three lists with different jobs (PLAN.md D4). Observations gained
    triage columns when the verdict had to be sorted on.
    """
    observations = _columns(conn, "collection_observations")
    if observations and "ingested_at" not in observations:
        for column in ("source_time", "ingested_at", "processed_at"):
            if column not in observations:
                conn.execute("ALTER TABLE collection_observations"
                             f" ADD COLUMN {column} TEXT")
        # Backfilled from what the old shape held. `last_seen` is this tool's
        # own clock and is the best available proxy for when a row was
        # recorded; `first_seen` carried whatever the source claimed. Neither
        # is exact for history, and inventing precision would be worse than
        # admitting the backfill: a run after this migration records both
        # properly, and `processed_at` stays null until enrichment touches the
        # row again.
        conn.execute(
            "UPDATE collection_observations"
            "   SET ingested_at = COALESCE(ingested_at, last_seen),"
            "       source_time = COALESCE(source_time, first_seen)")
        conn.commit()
        observations = _columns(conn, "collection_observations")

    if observations and "triage_priority" not in observations:
        for column in ("triage_class", "triage_priority"):
            conn.execute(
                f"ALTER TABLE collection_observations ADD COLUMN {column} TEXT")
        # Backfilled from the verdict already stored in enrichment, so an
        # existing database does not lose its priority filtering until
        # everything happens to be enriched again. Guarded, because a
        # migration that assumes a column exists takes the whole database open
        # down when it does not, and an open that fails is worse than a
        # backfill that is skipped.
        if "enrichment" in _columns(conn, "collection_observations"):
            _backfill_triage(conn)
        conn.commit()

    # Created here rather than in SCHEMA, because SCHEMA runs before this and
    # on an existing database the table is left alone, so an index naming a
    # column the migration had not yet added failed the whole open.
    if _columns(conn, "collection_observations"):
        conn.execute(
            """CREATE INDEX IF NOT EXISTS idx_obs_priority
                 ON collection_observations(triage_priority, type, status)""")
        conn.commit()

    # The unused overrides table was replaced by the audit log. Only dropped
    # when empty, so no record is ever destroyed by a migration.
    if _columns(conn, "overrides"):
        row = conn.execute("SELECT COUNT(*) AS n FROM overrides").fetchone()
        if row["n"] == 0:
            conn.execute("DROP TABLE overrides")
            conn.commit()

    existing = _columns(conn, "allowlist")
    if existing and "kind" not in existing:
        conn.executescript(
            "ALTER TABLE allowlist RENAME TO allowlist_old;\n"
            + SCHEMA
            + """
            INSERT OR IGNORE INTO allowlist
              (domain, kind, scope, subtree, source, added_by, added_at, note)
            SELECT domain, 'legitimate', 'global', 1, source, added_by, added_at, note
            FROM allowlist_old;
            DROP TABLE allowlist_old;
            """
        )
        conn.commit()


def init_db(path) -> sqlite3.Connection:
    """Open the database and create or migrate every table."""
    conn = connect(path)
    conn.executescript(SCHEMA)
    _migrate(conn)
    conn.commit()
    return conn


def table_counts(conn) -> dict:
    """Return the number of rows in each counted table, for the overview page."""
    counts = {}
    for table in COUNTED_TABLES:
        # Table names are interpolated, so they may only ever come from the
        # fixed list above, never from input (SECURITY.md C3).
        if table not in COUNTED_TABLES:
            raise ValueError(f"table name not in the allowed list: {table!r}")
        row = conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()
        counts[table] = row["n"]
    counts["brand_keywords"] = conn.execute(
        "SELECT COUNT(DISTINCT keyword) AS n FROM brand_keywords"
    ).fetchone()["n"]
    counts["indicators"] = conn.execute(
        "SELECT COUNT(*) AS n FROM indicators WHERE kind = 'indicator'"
    ).fetchone()["n"]
    counts["watchlist"] = conn.execute(
        "SELECT COUNT(*) AS n FROM indicators WHERE kind = 'watchlist'"
    ).fetchone()["n"]
    counts["indicators_to_ids"] = conn.execute(
        "SELECT COUNT(*) AS n FROM indicators WHERE to_ids = 1"
    ).fetchone()["n"]
    return counts


def set_meta(conn, key, value) -> None:
    """Store a key and value in the meta table, replacing any old value."""
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )


def get_meta(conn, key, default=None):
    """Return a value from the meta table, or default if it is not set."""
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default
