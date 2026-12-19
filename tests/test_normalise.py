"""Normalisation: one stored observation from whatever a connector returned."""

import json
import pytest

from nepcti import normalise, store
from nepcti.connect import base


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


def obs(**kw):
    kw.setdefault("type", "hostname")
    kw.setdefault("value", "a.com")
    kw.setdefault("connector", "probe")
    return base.Observation(**kw)


# --- canonical form -------------------------------------------------------


def test_a_hostname_is_lowercased_and_the_trailing_dot_removed():
    assert normalise.canonicalise("hostname", "WWW.Nabilbank.COM.")["canonical"] \
        == "www.nabilbank.com"


def test_a_platform_host_is_not_reduced_to_its_parent():
    shape = normalise.canonicalise("hostname", "laxmisunrise-nid-sample.vercel.app")
    assert shape["canonical"] == "laxmisunrise-nid-sample.vercel.app"
    assert shape["platform"], "a platform suffix must be recognised as one"


def test_an_address_is_stored_as_an_address():
    assert normalise.canonicalise("ip", "103.71.243.4")["canonical"] == "103.71.243.4"
    assert normalise.canonicalise("ip", "2001:0db8:0000::1")["canonical"] == "2001:db8::1"


def test_a_value_carrying_a_control_character_is_refused_not_cleaned():
    with pytest.raises(normalise.Rejected):
        normalise.canonicalise("hostname", "\u0007evil.com")


def test_rubbish_is_refused():
    for bad in ("", "   ", "not a host", "-leading.com"):
        with pytest.raises(normalise.Rejected):
            normalise.canonicalise("hostname", bad)
    with pytest.raises(normalise.Rejected):
        normalise.canonicalise("ip", "999.999.999.999")


def test_a_dns_service_name_is_kept_and_flagged():
    shape = normalise.canonicalise("hostname", "_dc-mx.abc123.everestbankltd.com")
    assert shape["canonical"].startswith("_dc-mx.")
    assert "UNDERSCORE_LABEL" in shape["flags"], (
        "a legal DNS name that is not a valid hostname is kept, and marked"
    )


def test_an_underscore_does_not_let_rubbish_through():
    for bad in ("_.", "_a b.com", "_" + "x" * 300 + ".com"):
        with pytest.raises(normalise.Rejected):
            normalise.canonicalise("hostname", bad)


# --- minimisation ---------------------------------------------------------


def test_fields_that_are_never_stored_are_dropped_and_named():
    kept, dropped = normalise.minimise({
        "record": "A", "query_string": "?otp=123456",
        "registrant_name": "a person", "credential": "hunter2",
    })
    assert kept == {"record": "A"}
    assert set(dropped) == {"query_string", "registrant_name", "credential"}


def test_a_dropped_field_is_recorded_on_the_observation(db):
    normalise.record(db, obs(extra={"page_content": "<html>", "record": "A"}))
    row = db.execute("SELECT minimised, enrichment FROM collection_observations").fetchone()
    assert json.loads(row["minimised"]) == ["page_content"]
    assert "page_content" not in row["enrichment"]


# --- identity and merging -------------------------------------------------


def test_the_same_value_from_two_sources_is_one_row(db):
    normalise.record(db, obs(connector="dns"))
    normalise.record(db, obs(connector="crtsh"))
    rows = db.execute("SELECT sources FROM collection_observations").fetchall()
    assert len(rows) == 1
    assert set(json.loads(rows[0]["sources"])) == {"dns", "crtsh"}


def test_corroboration_by_a_second_source_raises_confidence(db):
    normalise.record(db, obs(connector="dns", confidence=0.5))
    before = db.execute("SELECT confidence FROM collection_observations").fetchone()["confidence"]
    normalise.record(db, obs(connector="crtsh"))
    after = db.execute("SELECT confidence FROM collection_observations").fetchone()["confidence"]
    assert after > before


def test_the_same_source_twice_does_not_raise_confidence(db):
    normalise.record(db, obs(connector="dns"))
    before = db.execute("SELECT confidence FROM collection_observations").fetchone()["confidence"]
    normalise.record(db, obs(connector="dns"))
    after = db.execute("SELECT confidence FROM collection_observations").fetchone()["confidence"]
    assert after == before


def test_first_seen_is_never_overwritten_by_a_later_sighting(db):
    normalise.record(db, obs(first_seen="2024-06-14T00:00:00"))
    normalise.record(db, obs(first_seen="2026-01-01T00:00:00"))
    row = db.execute("SELECT first_seen, last_seen FROM collection_observations").fetchone()
    assert row["first_seen"].startswith("2024-06-14"), (
        "the earliest evidence is what says how long something went unnoticed"
    )
    assert row["last_seen"] > row["first_seen"]


def test_an_earlier_sighting_arriving_later_moves_first_seen_back(db):
    normalise.record(db, obs(first_seen="2026-01-01T00:00:00"))
    normalise.record(db, obs(first_seen="2024-06-14T00:00:00"))
    row = db.execute("SELECT first_seen FROM collection_observations").fetchone()
    assert row["first_seen"].startswith("2024-06-14")


def test_different_types_with_the_same_text_are_different_observations(db):
    normalise.record(db, obs(type="hostname", value="1.2.3.4"))
    normalise.record(db, obs(type="ip", value="1.2.3.4"))
    assert db.execute("SELECT COUNT(*) n FROM collection_observations").fetchone()["n"] == 2


# --- attribution ----------------------------------------------------------


def test_an_observation_records_every_requirement_that_asked_for_it(db):
    class Q:
        requirements = ["IR-02", "IR-07"]
        selector = base.Selector("domain", "nabilbank.com", "asset-1", "identity")

    normalise.record(db, obs(), Q(), run_id="run-1")
    row = db.execute("SELECT * FROM collection_observations").fetchone()
    assert json.loads(row["requirement_ids"]) == ["IR-02", "IR-07"]
    assert json.loads(row["run_ids"]) == ["run-1"]
    assert row["selector"] == "nabilbank.com"
    assert row["generator"] == "identity"
    assert row["asset_id"] == "asset-1"


# --- the sink -------------------------------------------------------------


def test_the_sink_counts_and_names_what_it_refused(db):
    handle = normalise.sink(db, "run-1")
    handle(obs(value="good.com"), None)
    handle(obs(value="\u0007bad.com"), None)
    handle(obs(value="good.com"), None)
    assert handle.tally["stored"] == 1
    assert handle.tally["merged"] == 1
    assert handle.tally["rejected"] == 1
    assert handle.tally["rejections"], "a rejection must say what it was"


# --- links ----------------------------------------------------------------


def test_an_observation_is_linked_to_the_name_it_was_found_for(db):
    normalise.record(db, obs(type="hostname", value="bank.example"))
    normalise.record(db, obs(type="ip", value="1.2.3.4",
                             extra={"record": "A", "host": "bank.example"}))
    rows = db.execute("SELECT * FROM observation_links").fetchall()
    assert len(rows) == 1
    # The kind comes from the record type. It was `observed_for` whatever the
    # record was, so an address, a nameserver and a mail exchanger all arrived
    # on one edge and every reader had to filter on the far node's type.
    assert rows[0]["kind"] == "resolves_to"


def test_a_second_name_on_the_same_address_is_linked_too(db):
    """Shared infrastructure is only visible if the merge path links as well.

    Linking only when an observation is first inserted made the question IR-07
    asks unanswerable, because the second institution on an address never
    created an edge.
    """
    for name in ("one.example", "two.example"):
        normalise.record(db, obs(type="hostname", value=name))
        normalise.record(db, obs(type="ip", value="1.2.3.4",
                                 extra={"record": "A", "host": name}))
    shared = normalise.shared(db)
    assert len(shared) == 1
    assert shared[0]["owners"] == 2
    assert set(shared[0]["names"].split(",")) == {"one.example", "two.example"}


def test_an_address_used_by_one_name_is_not_called_shared(db):
    normalise.record(db, obs(type="hostname", value="only.example"))
    normalise.record(db, obs(type="ip", value="1.2.3.4",
                             extra={"record": "A", "host": "only.example"}))
    assert normalise.shared(db) == []


def test_a_mail_exchanger_is_linked_as_one(db):
    normalise.record(db, obs(type="hostname", value="bank.example"))
    normalise.record(db, obs(type="hostname", value="mx.provider.net",
                             extra={"record": "MX", "host": "bank.example",
                                    "mail_exchanger_for": "bank.example"}))
    kinds = {r["kind"] for r in db.execute("SELECT kind FROM observation_links")}
    assert "mail_exchanger_of" in kinds


def test_a_link_is_not_made_to_a_name_that_was_never_observed(db):
    normalise.record(db, obs(type="ip", value="1.2.3.4",
                             extra={"record": "A", "host": "never-seen.example"}))
    assert db.execute("SELECT COUNT(*) n FROM observation_links").fetchone()["n"] == 0


def test_the_same_link_twice_is_one_row_with_a_later_timestamp(db):
    normalise.record(db, obs(type="hostname", value="bank.example"))
    for _ in range(3):
        normalise.record(db, obs(type="ip", value="1.2.3.4",
                                 extra={"record": "A", "host": "bank.example"}))
    assert db.execute("SELECT COUNT(*) n FROM observation_links").fetchone()["n"] == 1
