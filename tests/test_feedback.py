"""The sixth lifecycle step: whether any of this helped."""

import datetime as dt
import json
import pytest

from nepcti import (dnsq, enrich, feedback, normalise,
                    requirements as R, store)
from nepcti.connect import base


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


class FakeResolver:
    usable = True

    def __init__(self, per_name=None):
        self.per_name = per_name or {}

    def _a(self, n, r):
        s, rec = self.per_name.get((n, r), (dnsq.NO_RECORD, []))
        return dnsq.Answer(name=n, rtype=r, status=s, records=rec)

    def query(self, n, r):
        return self._a(n, r)

    def addresses(self, n):
        return self._a(n, "A")

    def mx(self, n):
        return self._a(n, "MX")

    def txt(self, n):
        return self._a(n, "TXT")


def host(conn, value, first_seen, **kw):
    return normalise.record(
        conn,
        base.Observation(type="hostname", value=value, connector="p",
                         first_seen=first_seen, **kw),
        run_id="r")


def surfaced_at(conn, obs_id, when):
    """Set when **this tool** recorded a name.

    Detection is measured from this clock, not from `first_seen`. These tests
    used to set `first_seen` and expect the gap measured from it, which is the
    conflation D11 names: for a name found through certificate transparency
    `first_seen` is the certificate's own date, so the gap read zero. The
    clock under test is now stated explicitly rather than implied.
    """
    conn.execute("UPDATE collection_observations SET ingested_at = ?"
                 " WHERE id = ?", (when, obs_id))
    conn.commit()


# --- time to detection ----------------------------------------------------


def test_the_manual_baseline_is_stated_so_a_figure_means_something(db):
    data = feedback.time_to_detection(db)
    assert data["baseline_days"] == 29
    assert data["baseline_name"] == "connectipss-sample.dpdns.org"


def test_a_registration_date_gives_the_strongest_measurement(db):
    obs = host(db, "laxmi-nid.example.com", "2026-11-10T00:00:00+00:00")
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               (json.dumps({"registered": "2026-11-05T00:00:00+00:00"}),
                obs["id"]))
    surfaced_at(db, obs["id"], "2026-11-10T00:00:00+00:00")
    db.commit()
    data = feedback.time_to_detection(db)
    assert data["from_registration"]["count"] == 1
    assert data["from_registration"]["median_days"] == 5.0


def test_a_certificate_is_used_where_no_registration_date_exists(db):
    """For .np and .ph a certificate is the only earlier event there is."""
    name = host(db, "bank-kyc.com.np", "2026-11-22T00:00:00+00:00")
    cert = normalise.record(db, base.Observation(
        type="certificate", value="bank-kyc.com.np", connector="crtsh",
        first_seen="2026-11-12T00:00:00+00:00"))
    normalise.link(db, name["id"], cert["id"], "observed_for")
    surfaced_at(db, name["id"], "2026-11-22T00:00:00+00:00")
    db.commit()
    data = feedback.time_to_detection(db)
    assert data["from_certificate"]["count"] == 1
    assert data["from_certificate"]["median_days"] == 10.0


def test_a_platform_host_is_counted_and_not_averaged_in_as_a_zero(db):
    """A free subdomain service publishes no registration event at all."""
    host(db, "lure.vercel.app", "2026-11-20T00:00:00+00:00")
    db.commit()
    data = feedback.time_to_detection(db)
    assert data["no_earlier_event"] == 1
    assert data["from_registration"]["count"] == 0
    assert data["from_certificate"]["count"] == 0


def test_a_name_with_no_earlier_event_at_all_is_counted_separately(db):
    host(db, "plain.example.com", "2026-11-20T00:00:00+00:00")
    db.commit()
    assert feedback.time_to_detection(db)["undated"] == 1


def test_a_negative_interval_is_refused_rather_than_reported(db):
    """A name surfaced before its own registration date is not a finding."""
    obs = host(db, "a.example.com", "2026-11-01T00:00:00+00:00")
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               (json.dumps({"registered": "2026-11-10T00:00:00+00:00"}),
                obs["id"]))
    surfaced_at(db, obs["id"], "2026-11-01T00:00:00+00:00")
    db.commit()
    data = feedback.time_to_detection(db)
    assert data["from_registration"]["count"] == 0


def test_infrastructure_is_left_out_of_the_measurement(db):
    obs = host(db, "ns1.parking.example", "2026-11-20T00:00:00+00:00")
    db.execute("UPDATE collection_observations SET status = ? WHERE id = ?",
               (enrich.INFRASTRUCTURE, obs["id"]))
    db.commit()
    data = feedback.time_to_detection(db)
    assert data["undated"] == 0


# --- the coverage matrix --------------------------------------------------


def test_the_matrix_names_requirements_no_source_can_answer(db):
    R.load_pack(db, "requirements/nepal-financial", actor="t")
    matrix = feedback.coverage_matrix(db)
    assert matrix["total"] == 12  # IR-11 and IR-12 added 8 Dec 2026
    assert matrix["gaps"], "some requirements have no connector behind them"
    for gap in matrix["gaps"]:
        row = next(r for r in matrix["requirements"] if r["id"] == gap)
        assert row["reasons"], f"{gap} must say why it cannot be answered"


def test_the_matrix_names_connectors_nothing_asks_for(db):
    matrix = feedback.coverage_matrix(db)
    assert "crtsh" in matrix["unused_connectors"]
    assert "dns" in matrix["unused_connectors"]


def test_a_requirement_with_a_source_is_not_a_gap(db):
    R.load_pack(db, "requirements/nepal-financial", actor="t")
    matrix = feedback.coverage_matrix(db)
    answered = [r for r in matrix["requirements"] if not r["gap"]]
    assert answered, "at least one requirement has a source behind it"
    assert all(r["connectors"] for r in answered)


# --- analyst burden ------------------------------------------------------


def test_burden_counts_what_is_waiting_and_what_is_urgent(db):
    host(db, "a.example.com", "2026-11-20T00:00:00+00:00")
    enrich.enrich(db, FakeResolver({("a.example.com", "MX"):
                                    (dnsq.OK, [(10, "mx.x.example")])}))
    data = feedback.analyst_burden(db)
    assert data["waiting"] == 1
    assert data["urgent_waiting"] == 1


def test_precision_is_absent_rather_than_zero_when_nobody_decided(db):
    data = feedback.analyst_burden(db)
    assert data["precision"] is None
    assert "ground truth" in data["note"]


def test_precision_is_the_share_of_decisions_that_confirmed_something(db):
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    for action in ("confirm", "confirm", "reject"):
        db.execute(
            """INSERT INTO audit (at, actor, action, host, reason)
               VALUES (?, 'analyst', ?, 'a.example.com', 'x')""",
            (now, action))
    db.commit()
    data = feedback.analyst_burden(db)
    assert data["decisions_made"] == 3
    assert data["confirmed"] == 2
    assert data["precision"] == round(2 / 3, 3)


# --- what cannot be measured ---------------------------------------------


def test_the_two_unmeasurable_metrics_say_why(db):
    data = feedback.report(db)
    assert set(data["not_measurable"]) == {"detection_lead_time",
                                           "rule_efficacy"}
    for reason in data["not_measurable"].values():
        assert len(reason) > 20


def test_the_page_names_them_rather_than_omitting_them(db):
    page = feedback.summarise(feedback.report(db))
    assert "NOT MEASURABLE HERE" in page
    assert "rule_efficacy" in page


def test_the_page_states_the_baseline_to_beat(db):
    page = feedback.summarise(feedback.report(db))
    assert "29 days" in page
    assert "connectipss-sample.dpdns.org" in page


def test_one_name_is_not_called_names(db):
    obs = host(db, "a.example.com", "2026-11-10T00:00:00+00:00")
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               (json.dumps({"registered": "2026-11-05T00:00:00+00:00"}),
                obs["id"]))
    db.commit()
    page = feedback.summarise(feedback.report(db))
    assert "1 name:" in page
    assert "1 names" not in page


def test_the_plural_helper_is_right_at_the_boundaries():
    assert feedback.plural(0, "name") == "0 names"
    assert feedback.plural(1, "name") == "1 name"
    assert feedback.plural(2, "name") == "2 names"
    assert feedback.plural(1, "query", "queries") == "1 query"
    assert feedback.plural(3, "query", "queries") == "3 queries"


# --- bugs found by auditing stage 11 -------------------------------------


def test_an_empty_measurement_still_answers_every_question(db):
    """Omitting the keys makes every consumer guard, and one will forget."""
    part = feedback.time_to_detection(db)["from_registration"]
    assert part["count"] == 0
    for key in ("median_days", "worst_days", "best_days", "worst_name"):
        assert key in part, key


def test_exceptions_are_grouped_by_rule_and_not_by_wording(db):
    """Two exceptions against one rule are one expensive rule."""
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    for rules, reason in (("R07", "vendor portal, confirmed by IT"),
                          ("R07", "same vendor, a second host"),
                          ("R12", "a known marketing domain")):
        db.execute(
            """INSERT INTO audit (at, actor, action, host, reason,
                   rules_overridden)
               VALUES (?, 'analyst', 'exception', 'a.example.com', ?, ?)""",
            (now, reason, rules))
    db.commit()
    costs = feedback.false_positive_cost(db)
    assert costs["exceptions"] == 3
    assert [(item["rule"], item["count"]) for item in costs["by_rule"]] == \
        [("R07", 2), ("R12", 1)]
    assert costs["most_expensive"] == "R07"


def test_an_exception_against_several_rules_counts_against_each(db):
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    db.execute(
        """INSERT INTO audit (at, actor, action, host, reason,
               rules_overridden)
           VALUES (?, 'analyst', 'exception', 'a.example.com', 'x', 'R07,R12')""",
        (now,))
    db.commit()
    costs = feedback.false_positive_cost(db)
    assert {item["rule"] for item in costs["by_rule"]} == {"R07", "R12"}


def test_an_exception_with_no_rule_recorded_is_still_counted(db):
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    db.execute(
        """INSERT INTO audit (at, actor, action, host, reason)
           VALUES (?, 'analyst', 'exception', 'a.example.com', 'x')""",
        (now,))
    db.commit()
    costs = feedback.false_positive_cost(db)
    assert costs["exceptions"] == 1
    assert costs["by_rule"][0]["rule"] == "(no rule recorded)"


def test_the_page_names_the_most_expensive_rule(db):
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    db.execute(
        """INSERT INTO audit (at, actor, action, host, reason,
               rules_overridden)
           VALUES (?, 'analyst', 'exception', 'a.example.com', 'vendor', 'R07')""",
        (now,))
    db.commit()
    page = feedback.summarise(feedback.report(db))
    assert "WHAT THE ANALYST HAD TO OVERRULE" in page
    assert "most expensive rule was R07" in page


def test_certificates_are_fetched_in_one_query_not_one_per_name(db):
    """A query per row is fine at four hundred names and not at a hundred
    thousand generated ones."""
    for index in range(50):
        host(db, f"h{index}.example.com", "2026-11-20T00:00:00+00:00")
    db.commit()
    statements = []
    db.set_trace_callback(statements.append)
    feedback.time_to_detection(db)
    db.set_trace_callback(None)
    assert len(statements) <= 4, len(statements)
