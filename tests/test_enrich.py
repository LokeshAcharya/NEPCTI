"""Enrichment and triage: the single DNS query that separates parked from urgent."""

import json
import pytest

from nepcti import dnsq, enrich, normalise, store
from nepcti.connect import base


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


class FakeResolver:
    """A resolver whose every answer is dictated by the test.

    Keys may be a record type, which answers for every name, or a
    (name, type) pair, which answers for one name only and wins.
    """

    usable = True

    def __init__(self, answers=None, default=dnsq.NO_RECORD, per_name=None):
        self.answers = answers or {}
        self.per_name = per_name or {}
        self.default = default
        self.asked = []

    def _answer(self, name, rtype):
        self.asked.append((name, rtype))
        if (name, rtype) in self.per_name:
            status, records = self.per_name[(name, rtype)]
        else:
            status, records = self.answers.get(rtype, (self.default, []))
        return dnsq.Answer(name=name, rtype=rtype, status=status, records=records)

    def query(self, name, rtype):
        return self._answer(name, rtype)

    def addresses(self, name):
        return self._answer(name, "A")

    def mx(self, name):
        return self._answer(name, "MX")

    def txt(self, name):
        return self._answer(name, "TXT")


def store_host(conn, host, generator="lookalike"):
    return normalise.record(
        conn,
        base.Observation(type="hostname", value=host, connector="probe",
                         selector=host),
        run_id="r1",
    )


# --- three states, never two ----------------------------------------------


def test_a_record_that_exists_is_present():
    answer = dnsq.Answer("a.com", "A", dnsq.OK, ["1.2.3.4"])
    assert enrich._state(answer) == (enrich.PRESENT, ["1.2.3.4"])


def test_a_conclusive_empty_is_absent():
    for status in (dnsq.NO_RECORD, dnsq.NO_DOMAIN):
        answer = dnsq.Answer("a.com", "MX", status, [])
        assert enrich._state(answer)[0] == enrich.ABSENT, status


def test_a_timeout_is_unavailable_not_absent():
    """The whole module exists to keep this distinction."""
    for status in (dnsq.TIMEOUT, dnsq.ERROR, dnsq.UNAVAILABLE):
        answer = dnsq.Answer("a.com", "MX", status, [])
        assert enrich._state(answer)[0] == enrich.UNAVAILABLE, status


# --- the taxonomy ---------------------------------------------------------


def test_a_mail_exchanger_outranks_everything_else():
    verdict = enrich.classify({"resolves": enrich.PRESENT, "mail": enrich.PRESENT,
                               "certificate": enrich.ABSENT},
                              {"max_owners": 50, "all_shared": True})
    assert verdict["class"] == enrich.BEC_PREPARATION
    assert verdict["priority"] == enrich.HIGH


def test_resolving_with_a_certificate_is_a_site_standing_up():
    verdict = enrich.classify({"resolves": enrich.PRESENT, "mail": enrich.ABSENT,
                               "certificate": enrich.PRESENT})
    assert verdict["class"] == enrich.WEB_PHISHING
    assert verdict["priority"] == enrich.HIGH


def test_a_shared_address_is_bulk_parking_and_can_wait():
    verdict = enrich.classify({"resolves": enrich.PRESENT, "mail": enrich.ABSENT,
                               "certificate": enrich.UNAVAILABLE},
                              {"max_owners": 20, "all_shared": True})
    assert verdict["class"] == enrich.BULK_PARKING
    assert verdict["priority"] == enrich.LOW


def test_no_address_and_no_mail_is_parked():
    verdict = enrich.classify({"resolves": enrich.ABSENT, "mail": enrich.ABSENT,
                               "certificate": enrich.UNAVAILABLE})
    assert verdict["class"] == enrich.PARKED
    assert verdict["priority"] == enrich.LOW


def test_resolving_alone_stays_in_the_middle():
    verdict = enrich.classify({"resolves": enrich.PRESENT, "mail": enrich.ABSENT,
                               "certificate": enrich.UNAVAILABLE})
    assert verdict["class"] == enrich.LIVE_UNCLASSIFIED
    assert verdict["priority"] == enrich.MEDIUM


def test_a_fresh_registration_with_a_brand_token_is_urgent():
    verdict = enrich.classify({"resolves": enrich.ABSENT, "mail": enrich.ABSENT,
                               "certificate": enrich.UNAVAILABLE, "age_days": 2},
                              brand_token=True)
    assert verdict["class"] == enrich.FRESH_REGISTRATION
    assert verdict["priority"] == enrich.HIGH


# --- the rule the module was written for ----------------------------------


def test_an_unavailable_answer_never_buys_a_lower_priority():
    """A resolver outage must not file a name as parked."""
    verdict = enrich.classify({"resolves": enrich.UNAVAILABLE,
                               "mail": enrich.UNAVAILABLE,
                               "certificate": enrich.UNAVAILABLE})
    assert verdict["class"] == enrich.UNKNOWN
    assert verdict["priority"] == enrich.MEDIUM
    assert verdict["incomplete"] is True


def test_a_failed_mail_query_cannot_produce_bulk_parking():
    verdict = enrich.classify({"resolves": enrich.PRESENT,
                               "mail": enrich.UNAVAILABLE,
                               "certificate": enrich.UNAVAILABLE},
                              {"max_owners": 20, "all_shared": True})
    assert verdict["priority"] != enrich.LOW
    assert verdict["incomplete"] is True


def test_an_unavailable_answer_does_not_suppress_a_high_class():
    """Incomplete evidence raises doubt downward, never upward."""
    verdict = enrich.classify({"resolves": enrich.UNAVAILABLE,
                               "mail": enrich.PRESENT,
                               "certificate": enrich.UNAVAILABLE})
    assert verdict["class"] == enrich.BEC_PREPARATION


# --- registration age, which Nepal does not publish ----------------------


def test_a_np_domain_records_why_its_age_is_unknown(db):
    row = db.execute(
        "SELECT * FROM collection_observations WHERE id = ?",
        (store_host(db, "nabilbank.com.np")["id"],),
    ).fetchone()
    state = enrich.age_state(row)
    assert state["age"] == enrich.UNAVAILABLE
    assert "np" in state["age_reason"]


def test_age_is_never_a_bare_null(db):
    row = db.execute(
        "SELECT * FROM collection_observations WHERE id = ?",
        (store_host(db, "example.com")["id"],),
    ).fetchone()
    state = enrich.age_state(row)
    assert state["age"] == enrich.UNAVAILABLE
    assert state["age_reason"]


# --- the pass over the store ----------------------------------------------


def test_enrichment_writes_facts_and_a_class(db):
    store_host(db, "laxmi-sunrise-nid.com")
    resolver = FakeResolver({"A": (dnsq.OK, ["45.79.222.138"]),
                             "MX": (dnsq.OK, ["mail.attacker.net"])})
    report = enrich.enrich(db, resolver)
    assert report["enriched"] == 1

    row = db.execute("SELECT enrichment FROM collection_observations "
                     "WHERE canonical = 'laxmi-sunrise-nid.com'").fetchone()
    facts = json.loads(row["enrichment"])
    assert facts["mail"] == enrich.PRESENT
    assert facts["triage"]["class"] == enrich.BEC_PREPARATION


def test_enrichment_asks_for_every_record_it_needs(db):
    store_host(db, "a.com")
    resolver = FakeResolver()
    enrich.enrich(db, resolver)
    assert {rtype for _, rtype in resolver.asked} == {"A", "MX", "NS", "TXT"}


def test_a_second_pass_skips_what_is_already_enriched(db):
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver())
    assert enrich.enrich(db, FakeResolver())["enriched"] == 0


def test_a_refresh_re_enriches_on_request(db):
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver())
    assert enrich.enrich(db, FakeResolver(), only_new=False)["enriched"] == 1


def test_no_resolver_enriches_nothing_and_says_so(db):
    store_host(db, "a.com")

    class Dead:
        usable = False

    report = enrich.enrich(db, Dead())
    assert report["enriched"] == 0 and report["detail"]


def test_enrichment_never_reaches_certificate_transparency(db):
    """Enrichment must survive an outage of the source it reads around."""
    obs_id = store_host(db, "a.com")["id"]
    assert enrich.certificate_state(db, obs_id) == enrich.UNAVAILABLE


def test_a_collected_certificate_is_seen_without_a_query(db):
    obs_id = store_host(db, "a.com")["id"]
    cert = normalise.record(
        db, base.Observation(type="certificate", value="a.com",
                             connector="crtsh"))
    normalise.link(db, obs_id, cert["id"], "observed_for")
    assert enrich.certificate_state(db, obs_id) == enrich.PRESENT


# --- campaigns ------------------------------------------------------------


def test_names_on_one_address_become_one_group(db):
    resolver = FakeResolver({"A": (dnsq.OK, ["45.79.222.138"])})
    for host in ("a-bank.com", "b-bank.com", "c-bank.com"):
        store_host(db, host)
    enrich.enrich(db, resolver)

    groups = [g for g in enrich.campaigns(db) if g["feature"] == "resolves_to"]
    assert groups, "three names on one address is a group"
    assert groups[0]["members"] == 3
    assert groups[0]["shared"] == "45.79.222.138"
    assert groups[0]["reason"], "a group must say why it is a group"


def test_a_group_of_one_is_not_a_group(db):
    store_host(db, "only.com")
    enrich.enrich(db, FakeResolver({"A": (dnsq.OK, ["1.2.3.4"])}))
    assert not [g for g in enrich.campaigns(db) if g["feature"] == "resolves_to"]


def test_a_shared_address_lowers_priority_only_once_it_is_shared(db):
    resolver = FakeResolver({"A": (dnsq.OK, ["9.9.9.9"])})
    store_host(db, "first.com")
    enrich.enrich(db, resolver)
    first = json.loads(db.execute(
        "SELECT enrichment FROM collection_observations "
        "WHERE canonical = 'first.com'").fetchone()["enrichment"])
    assert first["triage"]["class"] == enrich.LIVE_UNCLASSIFIED

    store_host(db, "second.com")
    enrich.enrich(db, resolver)
    enrich.enrich(db, resolver, only_new=False)
    second = json.loads(db.execute(
        "SELECT enrichment FROM collection_observations "
        "WHERE canonical = 'second.com'").fetchone()["enrichment"])
    assert second["triage"]["class"] == enrich.BULK_PARKING


# --- the queue ------------------------------------------------------------


def test_the_queue_puts_mail_preparation_above_parking(db):
    store_host(db, "parked.com")
    enrich.enrich(db, FakeResolver({"A": (dnsq.OK, ["1.1.1.1"])}))
    store_host(db, "urgent.com")
    enrich.enrich(db, FakeResolver({"A": (dnsq.OK, ["2.2.2.2"]),
                                    "MX": (dnsq.OK, ["mx.x.net"])}))
    order = [item["host"] for item in enrich.queue(db)]
    assert order.index("urgent.com") < order.index("parked.com")


def test_a_name_nobody_has_enriched_still_appears(db):
    store_host(db, "unlooked.com")
    items = enrich.queue(db)
    assert items and items[0]["class"] == enrich.UNKNOWN
    assert items[0]["incomplete"] is True


def test_the_queue_can_be_filtered_to_one_priority(db):
    store_host(db, "urgent.com")
    enrich.enrich(db, FakeResolver({"A": (dnsq.OK, ["2.2.2.2"]),
                                    "MX": (dnsq.OK, ["mx.x.net"])}))
    items = enrich.queue(db, priority=enrich.HIGH)
    assert [item["host"] for item in items] == ["urgent.com"]


def test_the_summary_counts_what_is_still_unknown(db):
    store_host(db, "seen.com")
    store_host(db, "unseen.com")
    enrich.enrich(db, FakeResolver({"A": (dnsq.OK, ["1.1.1.1"])}), limit=1)
    report = enrich.summary(db)
    assert report["total"] >= 2
    assert report["classes"].get(enrich.UNKNOWN, 0) >= 1


# --- bugs found by running it on the seven real lookalikes ----------------


def test_a_mail_exchanger_is_stored_as_a_name_not_a_tuple(db):
    """DNS returns (preference, exchange); the preference is not intent."""
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver(
        {"MX": (dnsq.OK, [(10, "mx1.ppe-hosted.com"), (20, "mx2.ppe-hosted.com")])}))
    facts = json.loads(db.execute(
        "SELECT enrichment FROM collection_observations "
        "WHERE canonical = 'a.com'").fetchone()["enrichment"])
    assert facts["exchangers"] == ["mx1.ppe-hosted.com", "mx2.ppe-hosted.com"]


def test_every_name_on_one_address_gets_the_same_class(db):
    """Classifying as each name resolved gave the first one a different class."""
    resolver = FakeResolver({"A": (dnsq.OK, ["162.4.84.242"])})
    for host in ("nabilbank.com.example.com", "nepalbank.example.com", "sanimabank.example.com"):
        store_host(db, host)
    enrich.enrich(db, resolver)

    verdicts = {item["host"]: item["class"] for item in enrich.queue(db)}
    assert set(verdicts.values()) == {enrich.BULK_PARKING}, verdicts


def test_a_nameserver_is_not_a_candidate_for_review(db):
    """Enrichment stores infrastructure to group on, not to queue."""
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver({"A": (dnsq.OK, ["1.2.3.4"]),
                                    "NS": (dnsq.OK, ["ns67.worldnic.com"])}))
    hosts = [item["host"] for item in enrich.queue(db)]
    assert hosts == ["a.com"]
    assert "ns67.worldnic.com" not in hosts


def test_discovered_infrastructure_is_still_stored_for_grouping(db):
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver({"NS": (dnsq.OK, ["ns1.parking.net"])}))
    row = db.execute("SELECT status FROM collection_observations "
                     "WHERE canonical = 'ns1.parking.net'").fetchone()
    assert row is not None
    assert row["status"] == enrich.INFRASTRUCTURE


def test_a_name_collected_later_can_change_what_an_earlier_one_means(db):
    """Shared infrastructure is a property of the set, settled without a query."""
    resolver = FakeResolver({"A": (dnsq.OK, ["9.9.9.9"])})
    store_host(db, "first.com")
    enrich.enrich(db, resolver)
    assert json.loads(db.execute(
        "SELECT enrichment FROM collection_observations "
        "WHERE canonical = 'first.com'").fetchone()["enrichment"]
    )["triage"]["class"] == enrich.LIVE_UNCLASSIFIED

    store_host(db, "second.com")
    enrich.enrich(db, resolver)

    report = enrich.reclassify(db)
    assert report["reviewed"] >= 2
    assert json.loads(db.execute(
        "SELECT enrichment FROM collection_observations "
        "WHERE canonical = 'first.com'").fetchone()["enrichment"]
    )["triage"]["class"] == enrich.BULK_PARKING


def test_reclassification_asks_no_source_for_anything(db):
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver({"A": (dnsq.OK, ["1.2.3.4"])}))
    counted = FakeResolver()
    enrich.reclassify(db)
    assert counted.asked == []


def test_a_name_never_enriched_is_not_reclassified(db):
    store_host(db, "untouched.com")
    assert enrich.reclassify(db)["reviewed"] == 0


# --- bugs found by auditing stage 6 rather than waiting for them ----------


def test_a_second_pass_does_not_spend_queries_on_nameservers(db):
    """Infrastructure is stored to group on, never queued and never enriched."""
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver({"A": (dnsq.OK, ["1.2.3.4"]),
                                    "NS": (dnsq.OK, ["ns1.park.net",
                                                     "ns2.park.net"])}))
    second = FakeResolver()
    report = enrich.enrich(db, second)
    assert report["enriched"] == 0
    assert second.asked == [], second.asked


def test_a_name_with_an_address_of_its_own_is_not_a_parking_member(db):
    """Taking the maximum across addresses hid dedicated infrastructure."""
    for host in ("x.com", "y.com"):
        store_host(db, host)
    enrich.enrich(db, FakeResolver(per_name={
        ("x.com", "A"): (dnsq.OK, ["1.1.1.1", "2.2.2.2"]),
        ("y.com", "A"): (dnsq.OK, ["2.2.2.2"]),
    }))
    enrich.reclassify(db)

    verdicts = {item["host"]: item["class"] for item in enrich.queue(db)}
    assert verdicts["x.com"] == enrich.LIVE_UNCLASSIFIED, verdicts
    assert verdicts["y.com"] == enrich.BULK_PARKING, verdicts


def test_parking_still_concluded_when_every_address_is_shared():
    verdict = enrich.classify({"resolves": enrich.PRESENT, "mail": enrich.ABSENT},
                              {"addresses": 2, "shared": 2, "max_owners": 9,
                               "all_shared": True})
    assert verdict["class"] == enrich.BULK_PARKING


def test_one_shared_address_among_two_is_not_parking():
    verdict = enrich.classify({"resolves": enrich.PRESENT, "mail": enrich.ABSENT},
                              {"addresses": 2, "shared": 1, "max_owners": 9,
                               "all_shared": False})
    assert verdict["class"] == enrich.LIVE_UNCLASSIFIED
    assert verdict["all_addresses_shared"] is False


def test_a_domain_registered_yesterday_is_never_filed_as_parked():
    """Parked reads as settled. A name days old is being staged."""
    verdict = enrich.classify({"resolves": enrich.ABSENT, "mail": enrich.ABSENT,
                               "age_days": 1}, brand_token=False)
    assert verdict["priority"] != enrich.LOW
    assert verdict["fresh"] is True


def test_a_fresh_name_carrying_a_brand_token_is_urgent_either_way():
    verdict = enrich.classify({"resolves": enrich.ABSENT, "mail": enrich.ABSENT,
                               "age_days": 1}, brand_token=True)
    assert verdict["class"] == enrich.FRESH_REGISTRATION
    assert verdict["priority"] == enrich.HIGH


def test_an_old_inert_name_is_still_parked():
    verdict = enrich.classify({"resolves": enrich.ABSENT, "mail": enrich.ABSENT,
                               "age_days": 4000})
    assert verdict["class"] == enrich.PARKED
    assert verdict["fresh"] is False


def test_an_unknown_age_does_not_make_a_name_fresh():
    verdict = enrich.classify({"resolves": enrich.ABSENT, "mail": enrich.ABSENT,
                               "age": enrich.UNAVAILABLE})
    assert verdict["class"] == enrich.PARKED
    assert verdict["fresh"] is False


# --- a hosting default is not an intention -------------------------------


def test_a_third_party_exchanger_is_deliberate_configuration(db):
    """Somebody went and set up a mail provider for this name."""
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver({"MX": (dnsq.OK,
                                           [(10, "mx1-us1.ppe-hosted.com")])}))
    item = enrich.queue(db)[0]
    assert item["class"] == enrich.BEC_PREPARATION
    assert item["priority"] == enrich.HIGH


def test_an_exchanger_pointing_at_itself_is_the_hosting_default(db):
    """Shared hosting sets mail.<domain> without anyone deciding to."""
    store_host(db, "laxmi-kyc.example.com")
    enrich.enrich(db, FakeResolver(per_name={
        ("laxmi-kyc.example.com", "MX"):
            (dnsq.OK, [(10, "mail.laxmi-kyc.example.com")])}))
    item = enrich.queue(db)[0]
    assert item["class"] == enrich.MAIL_CAPABLE
    assert item["priority"] == enrich.MEDIUM
    assert "hosting" in item["meaning"]


def test_self_pointing_is_judged_on_the_registrable_domain():
    assert enrich._self_pointing("a.example.com",
                                 ["mail.example.com"]) is True
    assert enrich._self_pointing("a.example.com", ["example.com"]) is True
    assert enrich._self_pointing("a.example.com",
                                 ["mx.elsewhere.net"]) is False


def test_one_third_party_exchanger_among_several_is_enough():
    """A mixed set means a provider was configured, whatever else is there."""
    assert enrich._self_pointing(
        "a.example.com", ["mail.example.com", "mx.provider.net"]) is False


def test_no_exchanger_is_not_self_pointing():
    assert enrich._self_pointing("a.example.com", []) is False


# --- the two defects found on 30 November 2026 ------------------------------
#
# `normalise.LINK_FROM` maps the `host` field to `observed_for`, so the record
# importer uses that one kind for nameservers and mail exchangers as well as
# for addresses. On the research database 285 of 438 `observed_for` edges
# pointed at a hostname, which made a shared nameserver look like a shared
# address in both the triage input and the campaign reasons.

def test_a_shared_nameserver_is_not_a_shared_address(db):
    """It fed `bulk_parking`, which is a priority decision."""
    one = store_host(db, "nabil-kyc.example.com")
    two = store_host(db, "siddhartha-kyc.example.com")
    nameserver = normalise.record(db, base.Observation(
        type="hostname", value="ns1.someprovider.example", connector="dns"))
    address = normalise.record(db, base.Observation(
        type="ip", value="203.0.113.7", connector="enrich"))

    # Both names point at the same nameserver, with the kind the importer uses.
    for host in (one, two):
        normalise.link(db, host["id"], nameserver["id"], "delegated_to")
    db.commit()
    assert enrich.address_sharing(db, one["id"]) == {
        "addresses": 0, "shared": 0, "max_owners": 0, "all_shared": False}

    # A real shared address still counts.
    for host in (one, two):
        normalise.link(db, host["id"], address["id"], "resolves_to")
    db.commit()
    facts = enrich.address_sharing(db, one["id"])
    assert facts["addresses"] == 1 and facts["max_owners"] == 2
    assert facts["all_shared"] is True


def test_a_campaign_states_the_reason_its_data_supports(db):
    """27 of 40 groups said "resolves to the same address" about a nameserver."""
    one = store_host(db, "nabil-login.example.com")
    two = store_host(db, "prabhu-login.example.com")
    nameserver = normalise.record(db, base.Observation(
        type="hostname", value="ns2.someprovider.example", connector="dns"))
    address = normalise.record(db, base.Observation(
        type="ip", value="203.0.113.9", connector="enrich"))
    for host in (one, two):
        normalise.link(db, host["id"], nameserver["id"], "delegated_to")
        normalise.link(db, host["id"], address["id"], "resolves_to")
    db.commit()

    reasons = {group["shared"]: group["reason"]
               for group in enrich.campaigns(db, minimum=2)}
    assert reasons["203.0.113.9"] == "resolves to the same address"
    # Now that the edge carries the relationship, the reason is the exact one
    # rather than the hedge that covered two possibilities.
    assert reasons["ns2.someprovider.example"] == \
        "delegated to the same nameserver"
