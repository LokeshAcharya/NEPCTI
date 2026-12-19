"""Registration dates by two routes, because Nepal has no standards-based one."""

import json
import pytest

from nepcti import enrich, normalise, registration, store
from nepcti.connect import base, npregistry, rdap


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


def store_host(conn, host):
    return normalise.record(
        conn,
        base.Observation(type="hostname", value=host, connector="gate",
                         selector=host),
        run_id="r1",
    )


# The real page puts each label and its value in separate table cells, so each
# lands on its own line. Reading them as "label: value" found nothing.
RECORD_PAGE = """
<html><body><h3>WHOIS search results</h3>
<table>
<tr><td>Domain Name:</td><td>nabilbank.com.np</td></tr>
<tr><td>First registered date:</td><td>2013-09-13 05:19:06</td></tr>
<tr><td>Primary name server:</td><td>sungava.mos.com.np</td></tr>
<tr><td>Secondary name server:</td><td>manaslu.mos.com.np</td></tr>
<tr><td>Registrant Email:</td><td>hostmaster@mercantile.com.np</td></tr>
<tr><td>Administrative Email :</td><td>domain.admin@nabilbank.com</td></tr>
<tr><td>Contact person:</td><td>A Person</td></tr>
</table></body></html>
"""

FRESH_PAGE = RECORD_PAGE.replace("2013-09-13 05:19:06", "2023-02-16 16:06:40")

EMPTY_FIELD_PAGE = """
<table>
<tr><td>Domain Name:</td><td>x.com.np</td></tr>
<tr><td>First registered date:</td><td>2020-01-02 03:04:05</td></tr>
<tr><td>Primary name server:</td><td></td></tr>
<tr><td>Secondary name server:</td><td>ns2.example.np</td></tr>
</table>
"""


# --- the .np registry page ------------------------------------------------


def test_a_label_and_its_value_sit_on_separate_lines(db):
    fields = npregistry.parse_record(FRESH_PAGE)
    assert fields["domain"] == "nabilbank.com.np"
    assert fields["registered"] == "2023-02-16 16:06:40"
    assert fields["primary_ns"] == "sungava.mos.com.np"
    assert fields["secondary_ns"] == "manaslu.mos.com.np"


def test_a_label_with_a_space_before_its_colon_is_still_read():
    fields = npregistry.parse_record(FRESH_PAGE)
    assert fields["admin_email"] == "domain.admin@nabilbank.com"


def test_an_empty_field_does_not_swallow_the_next_label():
    fields = npregistry.parse_record(EMPTY_FIELD_PAGE)
    assert "primary_ns" not in fields
    assert fields["secondary_ns"] == "ns2.example.np"


def test_the_migration_timestamp_becomes_a_floor_and_never_a_date():
    """Every domain predating the migration carries this one shared value."""
    fields = npregistry.parse_record(RECORD_PAGE)
    assert fields["registered"] == ""
    assert fields["registered_floor"] == npregistry.MIGRATION_FLOOR
    assert fields["registered_note"]


def test_a_real_date_is_left_alone():
    fields = npregistry.parse_record(FRESH_PAGE)
    assert fields["registered"] == "2023-02-16 16:06:40"
    assert "registered_floor" not in fields


def test_contact_fields_are_named_so_minimisation_drops_them(db):
    """The record is evidence a registration exists; its contacts are not ours."""
    fields = npregistry.parse_record(FRESH_PAGE)
    result = normalise.record(
        db,
        base.Observation(type="hostname", value="nabilbank.com.np",
                         connector="npregistry", extra=fields),
    )
    assert set(result["dropped"]) >= {"registrant_email", "admin_email",
                                      "registrant_name"}
    stored = db.execute(
        "SELECT enrichment FROM collection_observations WHERE canonical = ?",
        ("nabilbank.com.np",),
    ).fetchone()["enrichment"]
    assert "@" not in stored, stored


def test_a_name_is_split_into_the_label_and_extension_the_form_wants():
    assert npregistry.split_name("nabilbank.com.np") == ("nabilbank", ".com.np")
    assert npregistry.split_name("nrb.org.np") == ("nrb", ".org.np")


def test_a_subdomain_has_no_registration_of_its_own():
    assert npregistry.split_name("mail.nabilbank.com.np") == ("", "")


def test_a_name_outside_np_is_refused_by_this_registry():
    assert npregistry.split_name("nabilbank.com") == ("", "")
    connector = npregistry.NpRegistryConnector()
    result = connector.search(base.Selector(type="domain", value="nabilbank.com"))
    assert result.status == base.NOT_COVERED


def test_the_form_token_is_found_without_a_pattern():
    page = '<input type="hidden" name="_token" value="abc123DEF456">'
    assert npregistry.csrf_token(page) == "abc123DEF456"


def test_a_missing_token_is_reported_rather_than_guessed():
    assert npregistry.csrf_token("<form></form>") == ""


def test_a_token_carrying_punctuation_is_refused():
    page = '<input name="_token" value="abc<script>">'
    assert npregistry.csrf_token(page) == ""


# --- RDAP -----------------------------------------------------------------


BOOTSTRAP = {
    "version": "1.0",
    "services": [
        [["com", "net"], ["https://rdap.verisign.example/"]],
        [["org"], ["https://rdap.publicinterest.example/"]],
    ],
}


def fitted(connector, table=None, responses=None):
    """An RDAP connector whose network answers are dictated by the test."""
    connector._bootstrap = table if table is not None else {
        "com": "https://rdap.verisign.example",
        "net": "https://rdap.verisign.example",
        "org": "https://rdap.publicinterest.example",
    }
    responses = responses or {}
    connector._get = lambda url: responses.get(url, (None, "not found"))
    return connector


def test_the_bootstrap_is_turned_into_a_tld_map():
    connector = rdap.RdapConnector()
    connector._get = lambda url: (BOOTSTRAP, "")
    table = connector._services()
    assert table["com"] == "https://rdap.verisign.example"
    assert table["org"] == "https://rdap.publicinterest.example"


def test_only_the_last_label_can_match_the_bootstrap():
    """The registry holds single labels, so com.np could never appear in it."""
    connector = fitted(rdap.RdapConnector())
    assert connector.base_for("nabilbank.com") == "https://rdap.verisign.example"
    assert connector.base_for("nabilbank.com.np") == ""


def test_a_namespace_with_no_rdap_is_not_covered_rather_than_empty():
    """Empty would claim the name has no registration. It claims nothing."""
    connector = fitted(rdap.RdapConnector())
    for host in ("nabilbank.com.np", "sample-lookalike.ph"):
        result = connector.search(base.Selector(type="domain", value=host))
        assert result.status == base.NOT_COVERED, host
        assert "no RDAP service" in result.detail


def test_a_registration_event_is_read_out_of_the_record():
    connector = fitted(rdap.RdapConnector(), responses={
        "https://rdap.verisign.example/domain/nabilbank.com": (
            {"events": [{"eventAction": "registration",
                         "eventDate": "2004-02-06T05:00:00Z"},
                        {"eventAction": "expiration",
                         "eventDate": "2028-02-06T05:00:00Z"}]}, ""),
    })
    result = connector.search(base.Selector(type="domain",
                                            value="nabilbank.com"))
    assert result.status == base.OK
    extra = result.observations[0].extra
    assert extra["registered"].startswith("2004-02-06")
    assert extra["expires"].startswith("2028-02-06")
    assert extra["registration_source"] == "rdap"


def test_a_record_without_a_registration_event_is_a_verified_empty():
    connector = fitted(rdap.RdapConnector(), responses={
        "https://rdap.verisign.example/domain/a.com": ({"events": []}, ""),
    })
    result = connector.search(base.Selector(type="domain", value="a.com"))
    assert result.status == base.EMPTY_VERIFIED


def test_a_failed_bootstrap_is_a_failure_not_a_coverage_statement():
    connector = rdap.RdapConnector()
    connector._get = lambda url: (None, "network unreachable")
    result = connector.search(base.Selector(type="domain", value="a.com"))
    assert result.status == base.FAILED


# --- routing --------------------------------------------------------------


def test_np_names_route_to_the_registry_and_the_rest_to_rdap():
    assert registration.route_for("nabilbank.com.np") == "npregistry"
    assert registration.route_for("nrb.org.np") == "npregistry"
    assert registration.route_for("nabilbank.com") == "rdap"
    assert registration.route_for("sample-lookalike.ph") == "rdap"


def test_a_name_already_dated_is_not_asked_again(db):
    obs = store_host(db, "a.com")
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               ('{"registered": "2004-02-06"}', obs["id"]))
    db.commit()
    assert [r["canonical"] for r in registration.needs_a_date(db)] == []


def test_a_name_holding_only_a_floor_is_not_asked_again(db):
    obs = store_host(db, "a.com.np")
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               ('{"registered_floor": "2013-09-13"}', obs["id"]))
    db.commit()
    assert [r["canonical"] for r in registration.needs_a_date(db)] == []


def test_a_namespace_without_a_service_is_never_asked_twice(db):
    """It will not grow an RDAP service tomorrow, so the answer is reusable."""
    store_host(db, "sample-lookalike.ph")
    db.execute(
        """INSERT INTO query_log (run_id, requirement_ids, connector,
               selector_type, selector_value, status, started_at)
           VALUES ('r1', '', 'rdap', 'domain', 'sample-lookalike.ph',
                   'not_covered', '2026-01-01')"""
    )
    db.commit()
    assert [r["canonical"] for r in registration.needs_a_date(db)] == []


def test_infrastructure_is_never_dated(db):
    obs = store_host(db, "ns1.parking.net")
    db.execute("UPDATE collection_observations SET status = ? WHERE id = ?",
               (enrich.INFRASTRUCTURE, obs["id"]))
    db.commit()
    assert [r["canonical"] for r in registration.needs_a_date(db)] == []


# --- what triage does with a date ----------------------------------------


def test_a_date_becomes_an_age_triage_can_use(db):
    import datetime as dt

    yesterday = (dt.datetime.now(dt.timezone.utc).date()
                 - dt.timedelta(days=1)).isoformat()
    obs = store_host(db, "laxmi-nid.com")
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               (json.dumps({"registered": yesterday,
                            "registration_source": "rdap"}), obs["id"]))
    db.commit()
    row = db.execute("SELECT * FROM collection_observations WHERE id = ?",
                     (obs["id"],)).fetchone()
    state = enrich.age_state(row, db)
    assert state["age"] == enrich.PRESENT
    assert state["age_days"] == 1


def test_a_floor_is_not_turned_into_an_age(db):
    obs = store_host(db, "nabilbank.com.np")
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               (json.dumps({"registered_floor": "2013-09-13",
                            "registered_note": "migration timestamp"}),
                obs["id"]))
    db.commit()
    row = db.execute("SELECT * FROM collection_observations WHERE id = ?",
                     (obs["id"],)).fetchone()
    state = enrich.age_state(row, db)
    assert state["age"] == "floor"
    assert "age_days" not in state
    assert enrich.classify({"resolves": enrich.ABSENT, "mail": enrich.ABSENT,
                            **state})["fresh"] is False


def test_an_uncovered_namespace_says_so_rather_than_guessing(db):
    store_host(db, "sample-lookalike.ph")
    db.execute(
        """INSERT INTO query_log (run_id, requirement_ids, connector,
               selector_type, selector_value, status, detail, started_at)
           VALUES ('r1', '', 'rdap', 'domain', 'sample-lookalike.ph',
                   'not_covered', 'no RDAP service is published for .ph',
                   '2026-01-01')"""
    )
    db.commit()
    row = db.execute("SELECT * FROM collection_observations WHERE canonical = ?",
                     ("sample-lookalike.ph",)).fetchone()
    state = enrich.age_state(row, db)
    assert state["age"] == enrich.UNAVAILABLE
    assert ".ph" in state["age_reason"]


def test_an_np_name_nobody_has_looked_up_explains_why(db):
    store_host(db, "sanjeevani.com.np")
    row = db.execute("SELECT * FROM collection_observations WHERE canonical = ?",
                     ("sanjeevani.com.np",)).fetchone()
    state = enrich.age_state(row, db)
    assert state["age"] == enrich.UNAVAILABLE
    assert "no RDAP" in state["age_reason"]


def test_enrichment_keeps_a_registration_date_it_did_not_fetch(db):
    """Replacing the blob rather than adding to it threw the date away."""
    from nepcti import dnsq

    class Dead:
        usable = True

        def _a(self, name, rtype):
            return dnsq.Answer(name=name, rtype=rtype, status=dnsq.NO_RECORD)

        def query(self, n, r):
            return self._a(n, r)

        def addresses(self, n):
            return self._a(n, "A")

        def mx(self, n):
            return self._a(n, "MX")

        def txt(self, n):
            return self._a(n, "TXT")

    obs = store_host(db, "a.com")
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               ('{"registered": "2004-02-06", "registration_source": "rdap"}',
                obs["id"]))
    db.commit()
    enrich.enrich(db, Dead())
    facts = json.loads(db.execute(
        "SELECT enrichment FROM collection_observations WHERE id = ?",
        (obs["id"],)).fetchone()["enrichment"])
    assert facts["registered"] == "2004-02-06"
    assert facts["age"] == enrich.PRESENT


def test_coverage_counts_dates_floors_and_neither(db):
    for host, blob in (("a.com", '{"registered": "2004-02-06"}'),
                       ("b.com.np", '{"registered_floor": "2013-09-13"}'),
                       ("c.ph", "{}")):
        obs = store_host(db, host)
        db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
                   (blob, obs["id"]))
    db.commit()
    report = registration.coverage(db)
    assert report["dated"] == 1
    assert report["floor"] == 1
    assert report["unknown"] == 1


# --- what the live registry actually returns -------------------------------

# A real record, as register.com.np renders one. Empty fields come back as the
# literal string NULL, and the registry publishes an individual's name, phone
# number and area, which gTLD registries redact.
LIVE_SHAPE = """
<table>
<tr><td>Domain Name:</td><td>khalti.com.np</td></tr>
<tr><td>First registered date:</td><td>2016-06-22 18:15:00</td></tr>
<tr><td>Primary name server:</td><td>ns-558.awsdns-05.net</td></tr>
<tr><td>Secondary name server:</td><td>ns-1221.awsdns-24.org</td></tr>
<tr><td>Registrant Email:</td><td>someone@example.com</td></tr>
<tr><td>Contact person:</td><td>A Named Person</td></tr>
<tr><td>Company name:</td><td>Sparrow Pay Pvt.Ltd.</td></tr>
<tr><td>Administrative Email :</td><td>admin@example.com</td></tr>
<tr><td>Telephone:</td><td>9851128410</td></tr>
<tr><td>Address:</td><td>Pulchowk, Lalitpur</td></tr>
</table>
"""

NULL_SHAPE = """
<table>
<tr><td>Domain Name:</td><td>x.com.np</td></tr>
<tr><td>First registered date:</td><td>2020-01-02 03:04:05</td></tr>
<tr><td>Contact person:</td><td>NULL</td></tr>
<tr><td>Company name:</td><td>NULL</td></tr>
<tr><td>Primary name server:</td><td>n/a</td></tr>
</table>
"""


def test_the_registrant_organisation_is_kept_because_it_answers_ir_01():
    """Who registered a lookalike is the question. A company is not a person."""
    fields = npregistry.parse_record(LIVE_SHAPE)
    assert fields["registrant_org"] == "Sparrow Pay Pvt.Ltd."


def test_the_literal_string_null_is_not_an_answer():
    """The form prints NULL for a field it holds nothing for."""
    fields = npregistry.parse_record(NULL_SHAPE)
    assert "registrant_name" not in fields
    assert "registrant_org" not in fields
    assert "primary_ns" not in fields
    assert fields["registered"] == "2020-01-02 03:04:05"


def test_every_personal_field_the_registry_publishes_is_named_and_dropped(db):
    """The registry publishes names, phone numbers and areas. None is stored."""
    fields = npregistry.parse_record(LIVE_SHAPE)
    # Parsed, because you cannot know what a field holds without reading it.
    assert fields["registrant_name"] == "A Named Person"
    assert fields["registrant_phone"] == "9851128410"
    assert fields["registrant_address"] == "Pulchowk, Lalitpur"

    result = normalise.record(
        db,
        base.Observation(type="hostname", value="khalti.com.np",
                         connector="npregistry", extra=fields),
    )
    assert set(result["dropped"]) == {"registrant_name", "registrant_phone",
                                      "registrant_address", "registrant_email",
                                      "admin_email"}

    stored = db.execute(
        "SELECT enrichment FROM collection_observations WHERE canonical = ?",
        ("khalti.com.np",),
    ).fetchone()["enrichment"]
    for leak in ("A Named Person", "9851128410", "Pulchowk", "@example.com"):
        assert leak not in stored, leak
    # What answers a requirement survives.
    assert "Sparrow Pay" in stored
    assert "2016-06-22" in stored


def test_nothing_personal_reaches_the_database_file_at_all(db, tmp_path):
    """Checked against the file's bytes, not only through the query layer."""
    fields = npregistry.parse_record(LIVE_SHAPE)
    normalise.record(
        db,
        base.Observation(type="hostname", value="khalti.com.np",
                         connector="npregistry", extra=fields),
    )
    db.commit()
    raw = (tmp_path / "t.db").read_bytes().decode("utf-8", "replace")
    for leak in ("A Named Person", "9851128410", "Pulchowk", "@example.com"):
        assert leak not in raw, leak
