"""Sigma rules, the management report and the customer advisory."""

import datetime as dt
import pytest

from nepcti import dnsq, emit, enrich, normalise, report, store
from nepcti.connect import base
from nepcti.emit import sigma


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


def entry(host="laxmi-nid.example.com", action="block", label="phishing",
          **kw):
    kw.setdefault("reason", "analyst-confirmed phishing")
    kw.setdefault("first_seen", "2026-10-22T19:56:01")
    return emit.Entry(host=host, action=action, label=label, **kw)


# --- Sigma ----------------------------------------------------------------


def test_a_rule_is_valid_yaml_with_the_fields_sigma_requires():
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(sigma.rule(entry()))
    for field in ("title", "id", "status", "description", "logsource",
                  "detection", "level"):
        assert field in doc, field
    assert doc["detection"]["condition"]


def test_a_rule_matches_the_name_and_what_is_under_it_and_nothing_else():
    """A bare endswith also matched evil-<name>, which over-matches."""
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(sigma.rule(entry(host="nid.example.com")))
    detection = doc["detection"]
    assert detection["exact"]["query"] == "nid.example.com"
    assert detection["subdomains"]["query|endswith"] == ".nid.example.com"
    assert detection["condition"] == "exact or subdomains"


def test_only_a_confirmed_indicator_reaches_a_level_that_asks_for_action():
    yaml = pytest.importorskip("yaml")
    confirmed = yaml.safe_load(sigma.rule(entry(action="block")))
    recorded = yaml.safe_load(sigma.rule(entry(action="alert")))
    assert confirmed["level"] == "high"
    assert confirmed["status"] == "stable"
    assert recorded["level"] == "medium"
    assert recorded["status"] == "experimental"
    assert "not for blocking" in recorded["description"]


def test_an_unconfirmed_rule_says_so_in_its_tags():
    assert "nepcti.unconfirmed" in sigma.rule(entry(action="alert"))
    assert "nepcti.confirmed" in sigma.rule(entry(action="block"))


def test_a_rule_id_is_stable_across_runs():
    assert sigma.rule_id("a.example.com") == sigma.rule_id("a.example.com")
    assert sigma.rule_id("a.example.com") != sigma.rule_id("b.example.com")


def test_a_label_carries_its_attack_technique():
    assert "attack.t1566" in sigma.rule(entry(label="phishing"))
    assert "attack.t1656" in sigma.rule(entry(label="brand abuse"))


def test_a_name_that_cannot_be_validated_is_not_written():
    with pytest.raises(ValueError):
        sigma.rule(entry(host="not a hostname"))


def test_one_bad_name_does_not_stop_the_rest():
    out = sigma.rules([entry(host="good.example.com"),
                       entry(host="not a hostname")])
    assert len(out) == 1


def test_there_is_one_file_per_indicator():
    out = sigma.rules([entry(host="a.example.com"),
                       entry(host="b.example.com")])
    assert len(out) == 2
    assert all(name.endswith(".yml") for name in out)


def test_a_filename_cannot_escape_its_directory():
    name = sigma.filename(entry(host="a.example.com"))
    assert "/" not in name and ".." not in name


def test_the_index_tells_an_operator_how_to_convert_them():
    text = sigma.index([entry(action="block"), entry(host="b.example.com",
                                                     action="alert")])
    assert "sigma convert" in text
    assert "1 analyst-confirmed" in text


def test_rules_are_written_by_the_emit_pass(db, tmp_path):
    normalise.record(db, base.Observation(type="hostname", value="a.com",
                                          connector="probe"))
    written = emit.write_all(db, tmp_path / "out")
    assert written["counts"]["total"] >= 0
    assert (tmp_path / "out" / "sigma" / "README.txt").exists()


# --- the management report ------------------------------------------------


def test_a_report_with_no_queries_says_the_window_was_unobserved(db):
    """A report saying nothing was found when nobody looked is worse than none."""
    text = report.management(db, hours=24)
    assert "unobserved window, not a quiet one" in text
    assert "means nothing" in text


def test_a_report_counts_one_query_in_the_singular(db):
    db.execute(
        """INSERT INTO query_log (run_id, requirement_ids, connector,
               selector_type, selector_value, status, started_at)
           VALUES ('r1', '', 'dns', 'domain', 'a.com', 'ok', ?)""",
        (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),),
    )
    db.commit()
    text = report.management(db, hours=24)
    assert "1 query." in text
    assert "1 queries" not in text


def test_a_report_leads_with_what_needs_a_decision(db):
    class Fixed:
        usable = True

        def __init__(self, per=None):
            self.per = per or {}

        def _a(self, n, r):
            s, rec = self.per.get((n, r), (dnsq.NO_RECORD, []))
            return dnsq.Answer(name=n, rtype=r, status=s, records=rec)

        def query(self, n, r):
            return self._a(n, r)

        def addresses(self, n):
            return self._a(n, "A")

        def mx(self, n):
            return self._a(n, "MX")

        def txt(self, n):
            return self._a(n, "TXT")

    normalise.record(db, base.Observation(type="hostname",
                                          value="laxmi-nid.example.com",
                                          connector="probe"))
    enrich.enrich(db, Fixed({("laxmi-nid.example.com", "MX"):
                             (dnsq.OK, [(10, "mx.attacker.example")])}))
    text = report.management(db, hours=24)
    assert "NEEDS A DECISION" in text
    assert "laxmi-nid.example.com" in text
    assert "mx.attacker.example" in text


def test_a_report_states_what_it_does_not_cover(db):
    text = report.management(db, hours=24)
    assert "Nothing here was blocked by this tool" in text
    assert "No practitioner or customer was surveyed" in text


def test_a_report_says_how_many_verdicts_rest_on_incomplete_evidence(db):
    obs = normalise.record(db, base.Observation(type="hostname", value="a.com",
                                                connector="probe"))
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               ('{"triage": {"class": "unknown", "priority": "medium", '
                '"meaning": "x", "incomplete": true}}', obs["id"]))
    db.commit()
    assert "rest on incomplete" in report.management(db, hours=24)


# --- the customer advisory ------------------------------------------------


def test_an_advisory_never_carries_a_live_link():
    """One that does teaches the reader to click one."""
    text = report.advisory("esewa99.example.com", kind="brand_abuse")
    assert "esewa99[.]example[.]com" in text
    assert "esewa99.example.com" not in text
    assert "http" not in text.lower()


def test_an_advisory_names_the_institution_when_given_one():
    assert "ESEWA" in report.advisory("a.example.com", institution="eSewa")


def test_each_kind_of_finding_gets_its_own_instruction():
    phishing = report.advisory("a.example.com", kind="phishing")
    abuse = report.advisory("a.example.com", kind="brand_abuse")
    app = report.advisory("a.example.com", kind="fake_app")
    assert "one-time code" in phishing
    assert "we do not operate" in abuse
    assert "official store" in app


def test_an_advisory_is_honest_about_what_the_institution_cannot_do():
    text = report.advisory("a.example.com")
    assert "not in our hands" in text


def test_an_advisory_tells_customers_what_will_never_be_asked():
    assert "never ask for your password" in report.advisory("a.example.com")


def test_an_unknown_kind_falls_back_to_the_safest_wording():
    assert "one-time code" in report.advisory("a.example.com", kind="nonsense")


# --- bugs found by auditing stage 10 -------------------------------------


def test_brand_abuse_is_impersonation_and_not_phishing():
    """The stored label is brand_abuse, which never matched "brand abuse"."""
    tags = sigma._tags(emit.Entry(host="esewa99.example", action="alert",
                                  label="brand_abuse"))
    assert "attack.t1656" in tags
    assert "attack.t1566" not in tags


def test_separators_in_a_label_do_not_change_its_technique():
    for label in ("brand_abuse", "brand-abuse", "brand abuse", "Brand Abuse"):
        tags = sigma._tags(emit.Entry(host="a.example.com", action="alert",
                                      label=label))
        assert "attack.t1656" in tags, label


def test_a_longer_label_wins_over_the_prefix_it_contains():
    tags = sigma._tags(emit.Entry(host="a.example.com", action="alert",
                                  label="phishing_other_target"))
    assert "attack.t1566.002" in tags


def test_a_benign_label_claims_no_technique():
    tags = sigma._tags(emit.Entry(host="a.example.com", action="alert",
                                  label="benign parked"))
    assert not [tag for tag in tags if tag.startswith("attack.")]


def test_an_urgent_name_is_found_however_long_ago_it_was_seen(db):
    """Reading a window of recent names and filtering in Python lost it."""
    import json

    old = normalise.record(db, base.Observation(
        type="hostname", value="old-urgent.example.com", connector="p",
        first_seen="2026-01-01T00:00:00+00:00"))
    db.execute(
        """UPDATE collection_observations SET enrichment = ?, last_seen = ?,
               triage_class = 'bec_preparation', triage_priority = 'high'
            WHERE id = ?""",
        (json.dumps({"mail": "present", "exchangers": ["mx.x.example"],
                     "triage": {"class": "bec_preparation", "priority": "high",
                                "meaning": "set up to receive mail",
                                "incomplete": False}}),
         "2026-01-01T00:00:00+00:00", old["id"]))
    for index in range(2100):
        normalise.record(db, base.Observation(
            type="hostname", value=f"noise{index}.example.com", connector="p"))
    db.commit()

    found = [item["host"] for item in enrich.queue(db, priority=enrich.HIGH)]
    assert found == ["old-urgent.example.com"]
    assert "old-urgent.example.com" in report.management(db, hours=24)


def test_an_unenriched_name_still_reaches_the_queue(db):
    normalise.record(db, base.Observation(type="hostname", value="new.example.com",
                                          connector="p"))
    db.commit()
    items = enrich.queue(db)
    assert [item["host"] for item in items] == ["new.example.com"]
    assert items[0]["class"] == enrich.UNKNOWN


def test_an_existing_database_keeps_its_verdicts_through_the_migration(tmp_path):
    """The columns are new, so they are backfilled from the stored verdict."""
    import json

    from nepcti import store as store_module

    path = tmp_path / "old.db"
    conn = store_module.init_db(path)
    obs = normalise.record(conn, base.Observation(
        type="hostname", value="urgent.example.com", connector="p"))
    conn.execute(
        "UPDATE collection_observations SET enrichment = ? WHERE id = ?",
        (json.dumps({"triage": {"class": "bec_preparation",
                                "priority": "high", "meaning": "x",
                                "incomplete": False}}), obs["id"]))
    # Put the row back into the pre-migration shape.
    conn.execute("UPDATE collection_observations SET triage_priority = NULL, "
                 "triage_class = NULL WHERE id = ?", (obs["id"],))
    conn.commit()
    conn.close()

    moved = store_module._backfill_triage(store_module.connect(path))
    assert moved == 1

    conn = store_module.connect(path)
    row = conn.execute(
        "SELECT triage_priority FROM collection_observations WHERE id = ?",
        (obs["id"],)).fetchone()
    conn.close()
    assert row["triage_priority"] == "high"
