"""One edge kind per relationship, which is N9 and the root cause behind two
consumers that read a nameserver as an address.

`observed_for` used to mean three things, because the record importer mapped
the `host` field to one kind whatever the record was. Measured on the research
database: 285 of 438 such edges pointed at a hostname, 190 of them
nameservers and 95 mail exchangers.
"""
import sqlite3

import pytest

from nepcti import enrich, normalise, store
from nepcti.connect import base


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


def _record(conn, value, owner, record, obs_type="hostname"):
    return normalise.record(conn, base.Observation(
        type=obs_type, value=value, connector="dns",
        extra={"host": owner, "record": record}))


def _kinds(conn):
    return {row["kind"]: row["c"] for row in conn.execute(
        "SELECT kind, COUNT(*) AS c FROM observation_links GROUP BY kind")}


def test_each_record_type_makes_its_own_edge(db):
    normalise.record(db, base.Observation(
        type="hostname", value="owner.example.com", connector="dns"))
    _record(db, "203.0.113.4", "owner.example.com", "A", obs_type="ip")
    _record(db, "ns1.provider.example", "owner.example.com", "NS")
    _record(db, "mx1.provider.example", "owner.example.com", "MX")
    db.commit()

    kinds = _kinds(db)
    assert kinds.get("resolves_to") == 1, kinds
    assert kinds.get("delegated_to") == 1, kinds
    assert kinds.get("mail_exchanger_of") == 1, kinds
    assert "observed_for" not in kinds, kinds


def test_an_unknown_record_type_keeps_a_kind_that_says_so(db):
    """An edge whose meaning is unknown should read as unknown, not be
    guessed at."""
    normalise.record(db, base.Observation(
        type="hostname", value="owner2.example.com", connector="dns"))
    _record(db, "something.example", "owner2.example.com", "SRV")
    db.commit()
    assert _kinds(db).get("observed_for") == 1, _kinds(db)


def test_a_shared_nameserver_is_not_a_shared_address(db):
    """It fed `bulk_parking`, which is a priority decision."""
    for host in ("a.example.com", "b.example.com"):
        normalise.record(db, base.Observation(
            type="hostname", value=host, connector="dns"))
    for host in ("a.example.com", "b.example.com"):
        _record(db, "ns9.provider.example", host, "NS")
    db.commit()

    first = db.execute("SELECT id FROM collection_observations"
                       " WHERE canonical = 'a.example.com'").fetchone()["id"]
    assert enrich.address_sharing(db, first) == {
        "addresses": 0, "shared": 0, "max_owners": 0, "all_shared": False}

    for host in ("a.example.com", "b.example.com"):
        _record(db, "203.0.113.9", host, "A", obs_type="ip")
    db.commit()
    facts = enrich.address_sharing(db, first)
    assert facts["addresses"] == 1 and facts["max_owners"] == 2


def test_a_campaign_names_the_relationship_that_grouped_it(db):
    for host in ("c.example.com", "d.example.com"):
        normalise.record(db, base.Observation(
            type="hostname", value=host, connector="dns"))
        _record(db, "ns8.provider.example", host, "NS")
        _record(db, "203.0.113.8", host, "A", obs_type="ip")
    db.commit()

    reasons = {group["shared"]: group["reason"]
               for group in enrich.campaigns(db, minimum=2)}
    assert reasons["203.0.113.8"] == "resolves to the same address"
    assert reasons["ns8.provider.example"] == "delegated to the same nameserver"


def test_an_older_database_has_its_edges_corrected_on_an_ordinary_open(tmp_path):
    """Every edge can be corrected exactly, because the record type is stored
    on the target. One that carries none is left alone."""
    path = tmp_path / "old.db"
    conn = store.init_db(path)
    owner = normalise.record(conn, base.Observation(
        type="hostname", value="legacy.example.com", connector="dns"))
    nameserver = normalise.record(conn, base.Observation(
        type="hostname", value="ns7.provider.example", connector="dns",
        extra={"record": "NS"}))
    address = normalise.record(conn, base.Observation(
        type="ip", value="203.0.113.7", connector="dns",
        extra={"record": "A"}))
    mystery = normalise.record(conn, base.Observation(
        type="hostname", value="mystery.example", connector="dns"))
    # The old overloaded kind, written by hand as an old database holds it.
    for target in (nameserver, address, mystery):
        conn.execute(
            "INSERT OR REPLACE INTO observation_links (from_id, to_id, kind,"
            " first_seen, last_seen) VALUES (?, ?, 'observed_for', '', '')",
            (owner["id"], target["id"]))
    conn.commit()
    conn.close()

    conn = store.connect(path)
    kinds = {}
    for row in conn.execute(
            """SELECT l.kind AS kind, o.canonical AS target
                 FROM observation_links l
                 JOIN collection_observations o ON o.id = l.to_id
                WHERE l.from_id = ?""", (owner["id"],)):
        kinds[row["target"]] = row["kind"]
    conn.close()

    assert kinds["ns7.provider.example"] == "delegated_to", kinds
    assert kinds["203.0.113.7"] == "resolves_to", kinds
    assert kinds["mystery.example"] == "observed_for", kinds


def test_a_measurement_cannot_write_to_what_it_measures(tmp_path):
    """`verify.sh` says nothing touched your own database, and that was true
    only by accident: the evaluation scripts open the real database, and the
    moment `connect` gained a migration they began writing to it."""
    path = tmp_path / "ro.db"
    conn = store.init_db(path)
    conn.close()

    reader = store.connect_readonly(path)
    with pytest.raises(sqlite3.OperationalError):
        reader.execute("CREATE TABLE nope (x TEXT)")
    reader.close()


# --- somebody's own infrastructure is not a candidate ----------------------

def test_a_nameserver_seen_for_a_name_does_not_enter_the_queue(db):
    """Measured on the live database: 257 of 896 queue rows, 29%, were the
    institutions' own nameservers and mail exchangers, waiting for a decision
    nobody needs to make."""
    normalise.record(db, base.Observation(
        type="hostname", value="queued.example.com", connector="crtsh"))
    _record(db, "ns5.provider.example", "queued.example.com", "NS")
    _record(db, "mx5.provider.example", "queued.example.com", "MX")
    db.commit()

    statuses = {row["canonical"]: row["status"] for row in db.execute(
        "SELECT canonical, status FROM collection_observations")}
    assert statuses["queued.example.com"] == "new"
    assert statuses["ns5.provider.example"] == "infrastructure", statuses
    assert statuses["mx5.provider.example"] == "infrastructure", statuses

    queued = {item["host"] for item in enrich.queue(db, limit=100)}
    assert "queued.example.com" in queued
    assert "ns5.provider.example" not in queued
    assert "mx5.provider.example" not in queued


def test_an_alias_target_stays_a_candidate(db):
    """Where a name points can be attacker controlled, so it is worth a
    decision. Only nameservers and exchangers are infrastructure."""
    normalise.record(db, base.Observation(
        type="hostname", value="aliased.example.com", connector="crtsh"))
    _record(db, "target.attacker.example", "aliased.example.com", "CNAME")
    db.commit()
    row = db.execute("SELECT status FROM collection_observations"
                     " WHERE canonical = 'target.attacker.example'").fetchone()
    assert row["status"] == "new", row["status"]


def test_a_decided_name_keeps_its_status(db):
    """A verdict outranks a reclassification."""
    stored = normalise.record(db, base.Observation(
        type="hostname", value="decided.example.com", connector="crtsh"))
    db.execute("UPDATE collection_observations SET status = 'confirmed'"
               " WHERE id = ?", (stored["id"],))
    db.commit()
    normalise.record(db, base.Observation(
        type="hostname", value="decided.example.com", connector="dns",
        extra={"host": "owner.example.com", "record": "NS"}))
    db.commit()
    row = db.execute("SELECT status FROM collection_observations"
                     " WHERE id = ?", (stored["id"],)).fetchone()
    assert row["status"] == "confirmed", row["status"]


def test_an_older_database_has_its_queue_corrected_on_an_ordinary_open(tmp_path):
    path = tmp_path / "queue.db"
    conn = store.init_db(path)
    conn.execute(
        "INSERT INTO collection_observations (id, type, value, canonical,"
        " sources, status, enrichment) VALUES"
        " ('obs-ns','hostname','ns6.provider.example','ns6.provider.example',"
        " '[\"dns\"]','new','{\"host\": \"owner.example.com\","
        " \"record\": \"NS\"}')")
    conn.execute(
        "INSERT INTO collection_observations (id, type, value, canonical,"
        " sources, status, enrichment) VALUES"
        " ('obs-host','hostname','lookalike.example.com','lookalike.example.com',"
        " '[\"crtsh\"]','new','{}')")
    conn.commit()
    conn.close()

    conn = store.connect(path)
    statuses = {row["id"]: row["status"] for row in conn.execute(
        "SELECT id, status FROM collection_observations")}
    conn.close()
    assert statuses["obs-ns"] == "infrastructure", statuses
    assert statuses["obs-host"] == "new", statuses
