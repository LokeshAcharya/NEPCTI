"""Three clocks on an observation, which is D11.

One timestamp conflated two different facts: when the outside world could
first have known, and when this tool recorded it. The metric the whole project
is judged on is the distance between them, and for a name found through
certificate transparency `first_seen` **is** the certificate's own date, so
measuring from it answered zero.
"""
import datetime as dt
import sqlite3

import pytest

from nepcti import feedback, normalise, store
from nepcti.connect import base


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


def _ago(**kwargs):
    return (dt.datetime.now(dt.timezone.utc)
            - dt.timedelta(**kwargs)).isoformat(timespec="seconds")


def _row(conn, obs_id):
    return conn.execute(
        "SELECT first_seen, last_seen, source_time, ingested_at, processed_at"
        " FROM collection_observations WHERE id = ?", (obs_id,)).fetchone()


def test_the_source_clock_and_ours_are_stored_apart(db):
    issued = _ago(days=40)
    stored = normalise.record(db, base.Observation(
        type="hostname", value="apart.example.com", connector="crtsh",
        first_seen=issued))
    row = _row(db, stored["id"])
    assert row["source_time"] == issued
    assert row["ingested_at"] > issued, "our clock must be later than the claim"
    assert row["processed_at"] is None, "nothing has processed it yet"


def test_a_second_sighting_never_moves_our_clock(db):
    """Overwriting it would reset the metric to zero on every re-run."""
    first = normalise.record(db, base.Observation(
        type="hostname", value="again.example.com", connector="crtsh",
        first_seen=_ago(days=10)))
    before = _row(db, first["id"])["ingested_at"]
    normalise.record(db, base.Observation(
        type="hostname", value="again.example.com", connector="urlscan",
        first_seen=_ago(days=30)))
    after = _row(db, first["id"])
    assert after["ingested_at"] == before
    # The source clock takes the earliest claim, because that is the earliest
    # the world could have known.
    assert after["source_time"] < before


def test_detection_is_measured_from_our_clock_not_the_source_s(db):
    normalise.record(db, base.Observation(
        type="hostname", value="slow.example.com", connector="crtsh",
        first_seen=_ago(days=40)))
    normalise.record(db, base.Observation(
        type="hostname", value="fast.example.com", connector="certwatch",
        first_seen=_ago(hours=3)))
    db.commit()

    out = feedback.time_to_detection(db)
    measured = out["from_certificate"]
    assert measured["count"] == 2, out
    assert measured["worst_days"] >= 39, measured
    assert measured["best_days"] <= 1, measured
    assert out["undated"] == 0


def test_a_future_claim_cannot_make_detection_negative(db):
    """A source writes its own date, so it can claim tomorrow."""
    stored = normalise.record(db, base.Observation(
        type="hostname", value="liar.example.com", connector="telegram",
        first_seen="2031-01-01T00:00:00+00:00"))
    row = _row(db, stored["id"])
    assert row["source_time"] <= row["ingested_at"]
    db.commit()
    out = feedback.time_to_detection(db)
    worst = out["from_certificate"]["worst_days"]
    assert worst is None or worst >= 0, out


def test_processing_is_stamped_when_triage_finishes(db):
    from nepcti import enrich

    stored = normalise.record(db, base.Observation(
        type="hostname", value="triaged.example.com", connector="crtsh",
        first_seen=_ago(days=5)))
    db.commit()
    assert _row(db, stored["id"])["processed_at"] is None
    enrich.verdict_for(db, stored["id"])
    db.commit()
    row = _row(db, stored["id"])
    assert row["processed_at"] is not None
    assert row["processed_at"] >= row["ingested_at"]


def test_an_older_database_gains_the_clocks_on_an_ordinary_open(tmp_path):
    """Most entry points open with `connect`, not `init_db`. Migrating only in
    `init_db` left an existing database on the old shape until somebody
    happened to create one, and every read naming a new column failed."""
    path = tmp_path / "old.db"
    raw = sqlite3.connect(path)
    raw.executescript(
        "CREATE TABLE collection_observations ("
        " id TEXT PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL,"
        " canonical TEXT NOT NULL, first_seen TEXT, last_seen TEXT,"
        " sources TEXT NOT NULL, status TEXT);")
    raw.execute(
        "INSERT INTO collection_observations (id, type, value, canonical,"
        " first_seen, last_seen, sources, status) VALUES"
        " ('obs-old','hostname','old.example.com','old.example.com',"
        " '2026-01-01T00:00:00+00:00','2026-02-01T00:00:00+00:00','[\"crtsh\"]','new')")
    raw.commit()
    raw.close()

    conn = store.connect(path)
    columns = {r[1] for r in conn.execute(
        "PRAGMA table_info(collection_observations)")}
    assert {"source_time", "ingested_at", "processed_at"} <= columns

    row = conn.execute(
        "SELECT source_time, ingested_at FROM collection_observations"
        " WHERE id = 'obs-old'").fetchone()
    # Backfilled from what the old shape held, and no precision is invented:
    # `last_seen` was this tool's own clock and `first_seen` was the claim.
    assert row["source_time"] == "2026-01-01T00:00:00+00:00"
    assert row["ingested_at"] == "2026-02-01T00:00:00+00:00"
    conn.close()
