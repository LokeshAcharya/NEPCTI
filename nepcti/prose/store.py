"""The store: claims are not indicators, and both carry three clocks.

Two rules shape this schema and neither is negotiable.

**A claim is not an observation.** An unstructured source produces an
assertion by an unreliable party: "I have access to bank X". An indicator is a
value that can be checked against the world. They live in separate tables so
that no query can accidentally treat an assertion as evidence, and so that a
claim can never be exported.

**Three clocks, not one.** `published_at` is when the source says the thing was
posted, `ingested_at` is when this tool fetched it, `processed_at` is when it
left the pipeline. Time to detection is the gap between the first two, and it
cannot be computed from a schema that keeps only one.
"""
from __future__ import annotations

import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS prose_items (
  id            TEXT PRIMARY KEY,
  source        TEXT NOT NULL,
  source_detail TEXT NOT NULL,
  published_at  TEXT,
  -- A fourth clock, and it only exists because a source volunteered it.
  -- ransomware.live reports `attackdate`, the estimated attack or publication
  -- date, and `discovered`, when **it** first saw the listing. That is neither
  -- our publication time nor our ingestion time, and the gap between the two
  -- measures the source's own latency, which is worth knowing before relying
  -- on it. Null for sources that say nothing about when they noticed.
  source_seen_at TEXT,
  ingested_at   TEXT NOT NULL,
  processed_at  TEXT,
  content_hash  TEXT NOT NULL,
  url_hash      TEXT,
  ref           TEXT,
  status        TEXT NOT NULL DEFAULT 'new',
  minimised     TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prose_items_content ON prose_items(content_hash);
CREATE INDEX IF NOT EXISTS idx_prose_items_url ON prose_items(url_hash);
CREATE INDEX IF NOT EXISTS idx_prose_items_status ON prose_items(status);

CREATE TABLE IF NOT EXISTS prose_leads (
  id         TEXT PRIMARY KEY,
  type       TEXT NOT NULL,
  value      TEXT NOT NULL,
  canonical  TEXT NOT NULL,
  item_id    TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  handed_off TEXT,
  -- When this lead was written into the engine's observation store. Null
  -- means it has not entered the structured pipeline yet, which is the
  -- queue `promote` works from.
  promoted_at TEXT,
  FOREIGN KEY (item_id) REFERENCES prose_items(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ind_identity ON prose_leads(type, canonical);

-- One row per item that mentioned an indicator. The indicators table holds
-- one row per distinct value, so without this the second item mentioning a
-- host is invisible: `INSERT OR IGNORE` keeps the first item_id and discards
-- the rest. That made an indicator seen in fifty posts indistinguishable from
-- one seen once, and left the corroboration ladder in claims.grade
-- unreachable because nothing could count independent sources.
CREATE TABLE IF NOT EXISTS prose_sightings (
  indicator_id TEXT NOT NULL,
  item_id      TEXT NOT NULL,
  source       TEXT NOT NULL,
  seen_at      TEXT NOT NULL,
  PRIMARY KEY (indicator_id, item_id),
  FOREIGN KEY (indicator_id) REFERENCES prose_leads(id),
  FOREIGN KEY (item_id) REFERENCES prose_items(id)
);
CREATE INDEX IF NOT EXISTS idx_prose_sightings_ind ON prose_sightings(indicator_id);

CREATE TABLE IF NOT EXISTS claims (
  id           TEXT PRIMARY KEY,
  item_id      TEXT NOT NULL,
  asset_id     TEXT,
  asset_score  REAL,
  claim_type   TEXT NOT NULL,
  reliability  TEXT NOT NULL,
  credibility  INTEGER NOT NULL,
  ambiguous    INTEGER NOT NULL DEFAULT 0,
  created_at   TEXT NOT NULL,
  reviewed_at  TEXT,
  verdict      TEXT,
  FOREIGN KEY (item_id) REFERENCES prose_items(id)
);
CREATE INDEX IF NOT EXISTS idx_claims_asset ON claims(asset_id);
CREATE INDEX IF NOT EXISTS idx_claims_review ON claims(reviewed_at);

CREATE TABLE IF NOT EXISTS prose_fetches (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  source      TEXT NOT NULL,
  target      TEXT NOT NULL,
  outcome     TEXT NOT NULL,
  detail      TEXT,
  items_seen  INTEGER NOT NULL DEFAULT 0,
  items_new   INTEGER NOT NULL DEFAULT 0,
  ms          INTEGER,
  at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prose_fetches_source ON prose_fetches(source, at);

CREATE TABLE IF NOT EXISTS prose_checkpoints (
  source  TEXT NOT NULL,
  target  TEXT NOT NULL,
  marker  TEXT NOT NULL,
  at      TEXT NOT NULL,
  PRIMARY KEY (source, target)
);

CREATE TABLE IF NOT EXISTS prose_breaker (
  source      TEXT PRIMARY KEY,
  failures    INTEGER NOT NULL DEFAULT 0,
  opened_at   TEXT,
  reopen_at   TEXT,
  last_reason TEXT
);

CREATE TABLE IF NOT EXISTS prose_intake (
  item_id      TEXT PRIMARY KEY,
  sha256       TEXT NOT NULL,
  path         TEXT NOT NULL,
  platform     TEXT NOT NULL,
  kind         TEXT NOT NULL,
  bytes        INTEGER NOT NULL,
  -- What the analyst says the post was dated. Null when they did not say, and
  -- never inferred: a saved page proves an analyst saw something, which is a
  -- different fact from when it was published.
  published_at TEXT,
  note         TEXT,
  ingested_at  TEXT NOT NULL,
  processed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prose_intake_platform
  ON prose_intake(platform, ingested_at);
-- The page body is deliberately absent from this table. Storing it would put
-- somebody's name, photograph or phone number in a database with no column for
-- it and no retention rule covering it.
CREATE TABLE IF NOT EXISTS prose_replay (
  id       TEXT PRIMARY KEY,
  source   TEXT NOT NULL,
  target   TEXT NOT NULL,
  at       TEXT NOT NULL,
  sha256   TEXT NOT NULL,
  path     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prose_replay_source ON prose_replay(source, at);
"""

TABLES = ("prose_items", "prose_leads", "prose_sightings", "claims",
          "prose_fetches", "prose_checkpoints", "prose_breaker",
          "prose_replay", "prose_intake")


# Raised whenever a column is added to a table above. The number is the only
# thing a database carries about its own shape, so it has to move.
SCHEMA_VERSION = 4


def init_schema(conn: sqlite3.Connection) -> None:
    """Add the prose arm's tables to the engine's database.

    Named `init_schema` like every other phase in this package, and it takes a
    connection rather than a path because the engine owns connections: one
    database, one journal mode, one busy timeout. The prose tables are
    prefixed so that `prose_leads` can never be mistaken for the engine's
    `indicators`, which is the table an analyst has already confirmed.
    """
    conn.executescript(SCHEMA)
    migrate(conn)


def _columns(conn: sqlite3.Connection, table: str) -> set:
    return {row[1] for row in conn.execute("PRAGMA table_info(%s)" % table)}


def expected_columns() -> dict:
    """The columns the schema above declares, read from the schema itself.

    Parsed rather than listed a second time, because a list that has to be
    kept in step with the schema is a list that will not be.
    """
    out: dict = {}
    for block in SCHEMA.split("CREATE TABLE IF NOT EXISTS ")[1:]:
        table = block.split("(", 1)[0].strip()
        # The FIRST `);` closes this table. `rsplit` took the last one in the
        # whole remaining text, so the body ran on through the CREATE INDEX
        # statements and `);` itself was parsed as a column name.
        body = block.split("(", 1)[1].split(");", 1)[0]
        columns = []
        for line in body.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("--"):
                continue
            head = stripped.split()[0].upper()
            if head in ("PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT"):
                continue
            # Named `column`, not `name`: the first version of this loop
            # used `name`, which is the table's own name three lines up, so
            # every table was filed under its last column. Same type, so no
            # type checker was going to notice.
            column = stripped.split()[0].strip(",")
            # Only an identifier is ever interpolated into SQL below, since
            # SQLite takes no parameter for a column name. Checked here so
            # the ALTER cannot be handed anything else.
            if column.replace("_", "").isalnum():
                columns.append(column)
        out[table] = columns
    return out


def migrate(conn: sqlite3.Connection) -> dict:
    """Add columns an older database is missing.

    `CREATE TABLE IF NOT EXISTS` creates a table that is absent and does
    nothing at all to one that exists, so a column added to the schema never
    reached a database made before it. Measured: a database from an earlier
    commit gained the new `sightings` table and **not** the new
    `source_seen_at` column, and every leak-site insert then failed with
    `table items has no column named source_seen_at`. For a tool meant to run
    for weeks and accumulate, that loses the accumulation.

    Only additive changes are handled, which is all that has been needed.
    Renaming or dropping a column needs a rebuild, and this says so rather
    than pretending otherwise.
    """
    added: dict = {}
    for table, columns in expected_columns().items():
        existing = _columns(conn, table)
        if not existing:
            continue
        for column in columns:
            if column in existing:
                continue
            # Added without a default and nullable, which is the only shape
            # SQLite can add to a populated table safely.
            conn.execute("ALTER TABLE %s ADD COLUMN %s TEXT"
                         % (table, column))
            added.setdefault(table, []).append(column)
    conn.execute("CREATE TABLE IF NOT EXISTS meta"
                 " (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("INSERT INTO meta (key, value) VALUES ('prose_schema_version', ?)"
                 " ON CONFLICT(key) DO UPDATE SET value = ?",
                 (str(SCHEMA_VERSION), str(SCHEMA_VERSION)))
    return added


def schema_version(conn: sqlite3.Connection) -> int:
    """Return the version of the text-intake tables."""
    row = conn.execute(
        "SELECT value FROM meta WHERE key = 'prose_schema_version'").fetchone()
    return int(row[0]) if row else 0


def journal_mode(conn: sqlite3.Connection) -> str:
    """Return the SQLite journal mode in use."""
    return conn.execute("PRAGMA journal_mode").fetchone()[0]


def counts(conn: sqlite3.Connection) -> dict:
    """Return the number of rows in each text-intake table."""
    out = {}
    for table in TABLES:
        # The name is interpolated because SQLite takes no parameter for an
        # identifier. It is safe because it comes from this module's own
        # constant, and the assertion says so to the reader and to any tool
        # that flags the interpolation.
        if table not in TABLES:                      # pragma: no cover
            raise ValueError("unknown table: %r" % table)
        out[table] = conn.execute(
            "SELECT COUNT(*) FROM " + table).fetchone()[0]   # noqa: S608
    return out


# --- the replay store -------------------------------------------------------
#
# Every raw response is kept for the window of a run. Two reasons, both paid
# for elsewhere in this project: a finding has to be reproducible without
# refetching a source that may have changed or vanished, and a parser change
# has to be testable against real input rather than against a fixture somebody
# wrote from memory.

def replay_put(conn, source_name: str, target: str, raw: bytes,
               out_dir: str) -> dict:
    """Store a raw response on disk and record it. Returns the record."""
    import hashlib
    import os
    digest = hashlib.sha256(raw).hexdigest()
    folder = os.path.join(out_dir, source_name)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, digest + ".raw")
    if not os.path.exists(path):
        # Written once. The same bytes fetched twice is one file.
        tmp = path + ".part"
        with open(tmp, "wb") as handle:
            handle.write(raw)
        os.replace(tmp, path)
    row = {"id": digest[:32], "source": source_name, "target": target,
           "at": _now(), "sha256": digest, "path": path}
    conn.execute(
        "INSERT OR IGNORE INTO prose_replay (id, source, target, at, sha256, path)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (row["id"], row["source"], row["target"], row["at"], row["sha256"],
         row["path"]))
    conn.commit()
    return row


def replay_get(conn, digest_prefix: str) -> bytes | None:
    """Return a stored raw response by its digest, or None."""
    row = conn.execute("SELECT path FROM prose_replay WHERE id = ?",
                       (digest_prefix[:32],)).fetchone()
    if not row:
        return None
    try:
        with open(row["path"], "rb") as handle:
            return handle.read()
    except OSError:
        return None


def record_fetch(conn, source_name: str, target: str, outcome: str,
                 detail: str = "", items_seen: int = 0, items_new: int = 0,
                 ms: int = 0) -> None:
    """Record the outcome of one fetch."""
    conn.execute(
        "INSERT INTO prose_fetches (source, target, outcome, detail, items_seen,"
        " items_new, ms, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (source_name, target, outcome, detail[:300], items_seen, items_new,
         ms, _now()))
    conn.commit()
def checkpoint_get(conn, source_name: str, target: str) -> str:
    """Return where the last fetch for a source and target stopped."""
    row = conn.execute(
        "SELECT marker FROM prose_checkpoints WHERE source = ? AND target = ?",
        (source_name, target)).fetchone()
    return row["marker"] if row else ""


def checkpoint_set(conn, source_name: str, target: str, marker: str) -> None:
    """Record where the last fetch for a source and target stopped."""
    conn.execute(
        "INSERT INTO prose_checkpoints (source, target, marker, at)"
        " VALUES (?, ?, ?, ?) ON CONFLICT(source, target) DO UPDATE SET"
        " marker = ?, at = ?",
        (source_name, target, marker, _now(), marker, _now()))
    conn.commit()
def _now() -> str:
    import datetime as dt
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
