"""Intelligence requirements: parsing, reconciliation and coverage."""

import pytest

from nepcti import assets, requirements as R, store

USER = "analyst"

GOOD = """
id: IR-TEST
question: Is someone preparing to impersonate us?
rationale: Because a lookalike is registered before it is used.
owner: Head of Information Security
priority: 1
protects: [customers, institution]
asset_scope:
  types: [domain]
selectors:
  - generator: lookalike
    params: {max_per_domain: 100}
connectors: [dns]
schedule: daily
acceptance: Every lookalike checked within 7 days.
outputs: [queue, sigma]
recommended: true
"""


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


@pytest.fixture
def pack(tmp_path):
    folder = tmp_path / "pack"
    folder.mkdir()
    (folder / "ir-test.yml").write_text(GOOD, encoding="utf-8")
    return folder


# --- the YAML attack surface ----------------------------------------------


def test_a_file_cannot_construct_python_objects():
    hostile = "!!python/object/apply:os.system ['echo pwned']\n"
    with pytest.raises(R.RequirementError):
        R.parse(hostile, "hostile.yml")


def test_anchors_and_aliases_are_refused():
    bomb = """
id: IR-BOMB
a: &anchor ["x", "x", "x"]
b: *anchor
question: q
rationale: r
owner: o
priority: 1
protects: [staff]
selectors: [{generator: identity}]
schedule: daily
acceptance: a
outputs: [queue]
"""
    with pytest.raises(R.RequirementError, match="anchors"):
        R.parse(bomb, "bomb.yml")


def test_an_oversized_file_is_refused():
    with pytest.raises(R.RequirementError, match="larger than"):
        R.parse("id: IR-X\n# " + "p" * R.MAX_FILE_BYTES, "big.yml")


def test_text_that_is_not_a_mapping_is_refused():
    for bad in ("- just\n- a\n- list\n", "a plain string", "42"):
        with pytest.raises(R.RequirementError):
            R.parse(bad, "bad.yml")


# --- validation -----------------------------------------------------------


def test_a_good_requirement_parses():
    body = R.parse(GOOD, "ok.yml")
    assert body["id"] == "IR-TEST"
    assert body["priority"] == 1
    assert body["selectors"][0]["generator"] == "lookalike"
    assert body["recommended"] is True


def test_every_required_field_is_required():
    for field in R.REQUIRED:
        text = "\n".join(
            line for line in GOOD.splitlines()
            if not line.startswith(f"{field}:")
        )
        if field in ("selectors", "protects", "outputs"):
            text = "\n".join(
                line for line in text.splitlines()
                if not line.startswith(("  - generator", "    params", "  -"))
            )
        with pytest.raises(R.RequirementError):
            R.parse(text, f"missing-{field}.yml")


def test_an_unknown_generator_names_the_choices():
    text = GOOD.replace("generator: lookalike", "generator: telepathy")
    with pytest.raises(R.RequirementError, match="unknown selector generator"):
        R.parse(text, "x.yml")


def test_an_unknown_output_is_refused():
    text = GOOD.replace("outputs: [queue, sigma]", "outputs: [queue, launch_missiles]")
    with pytest.raises(R.RequirementError, match="unknown output"):
        R.parse(text, "x.yml")


def test_an_unknown_protects_value_is_refused():
    text = GOOD.replace("protects: [customers, institution]", "protects: [shareholders]")
    with pytest.raises(R.RequirementError, match="unknown protects"):
        R.parse(text, "x.yml")


def test_a_bad_priority_or_schedule_is_refused():
    for text in (GOOD.replace("priority: 1", "priority: 9"),
                 GOOD.replace("schedule: daily", "schedule: whenever")):
        with pytest.raises(R.RequirementError):
            R.parse(text, "x.yml")


def test_a_file_cannot_enable_itself():
    with pytest.raises(R.RequirementError, match="cannot enable itself"):
        R.parse(GOOD + "\nenabled: true\n", "x.yml")


# --- reconciliation -------------------------------------------------------


def test_a_pack_loads_and_arrives_disabled(db, pack):
    report = R.load_pack(db, pack, actor=USER)
    assert report["created"] == 1 and report["errors"] == []
    row = R.get(db, "IR-TEST")
    assert row["enabled"] == 0, "an installed pack must not start collecting unasked"
    assert row["version"] == 1


def test_loading_twice_changes_nothing(db, pack):
    R.load_pack(db, pack, actor=USER)
    report = R.load_pack(db, pack, actor=USER)
    assert report["unchanged"] == 1 and report["updated"] == 0
    assert R.get(db, "IR-TEST")["version"] == 1


def test_a_changed_file_makes_a_new_version_and_keeps_the_old(db, pack):
    R.load_pack(db, pack, actor=USER)
    (pack / "ir-test.yml").write_text(
        GOOD.replace("priority: 1", "priority: 2"), encoding="utf-8")
    report = R.load_pack(db, pack, actor=USER)
    assert report["updated"] == 1
    assert R.get(db, "IR-TEST")["version"] == 2
    kept = db.execute(
        "SELECT version FROM requirement_versions WHERE requirement_id = ?",
        ("IR-TEST",)).fetchall()
    assert {r["version"] for r in kept} == {1, 2}


def test_a_deleted_file_retires_the_requirement_without_deleting_it(db, pack):
    R.load_pack(db, pack, actor=USER)
    R.set_enabled(db, "IR-TEST", True, actor=USER)
    (pack / "ir-test.yml").unlink()
    (pack / "other.yml").write_text(GOOD.replace("IR-TEST", "IR-OTHER"), encoding="utf-8")
    report = R.load_pack(db, pack, actor=USER)
    assert report["retired"] == 1
    row = R.get(db, "IR-TEST")
    assert row is not None, "history must survive the file going away"
    assert row["retired_at"] and row["enabled"] == 0


def test_restoring_the_file_brings_the_requirement_back(db, pack):
    R.load_pack(db, pack, actor=USER)
    text = (pack / "ir-test.yml").read_text()
    (pack / "ir-test.yml").unlink()
    (pack / "keep.yml").write_text(GOOD.replace("IR-TEST", "IR-KEEP"), encoding="utf-8")
    R.load_pack(db, pack, actor=USER)
    (pack / "ir-test.yml").write_text(text, encoding="utf-8")
    R.load_pack(db, pack, actor=USER)
    assert R.get(db, "IR-TEST")["retired_at"] is None


def test_one_bad_file_does_not_stop_the_others(db, pack):
    (pack / "broken.yml").write_text("id: IR-BROKEN\nquestion: no other fields\n",
                                     encoding="utf-8")
    report = R.load_pack(db, pack, actor=USER)
    assert report["created"] == 1
    assert len(report["errors"]) == 1 and "broken.yml" in report["errors"][0]


def test_two_files_with_the_same_id_are_reported(db, pack):
    (pack / "copy.yml").write_text(GOOD, encoding="utf-8")
    report = R.load_pack(db, pack, actor=USER)
    assert any("duplicate id" in e for e in report["errors"])


def test_enabling_is_recorded_in_the_audit_log(db, pack):
    R.load_pack(db, pack, actor=USER)
    assert R.set_enabled(db, "IR-TEST", True, actor=USER, reason="the bank asked")
    actions = [r["action"] for r in db.execute(
        "SELECT action FROM audit WHERE host = 'IR-TEST'").fetchall()]
    assert "requirement_enable" in actions
    assert R.set_enabled(db, "IR-NOPE", True, actor=USER) is False


# --- coverage -------------------------------------------------------------


def test_a_requirement_nobody_enabled_reads_as_disabled(db, pack):
    R.load_pack(db, pack, actor=USER)
    assets.add(db, "domain", "nabilbank.com", actor=USER)
    detail = R.coverage(db, R.get(db, "IR-TEST"), {"dns": {"domain"}})
    assert detail["status"] == R.DISABLED


def test_without_the_right_assets_it_reads_as_uncovered(db, pack):
    R.load_pack(db, pack, actor=USER)
    R.set_enabled(db, "IR-TEST", True, actor=USER)
    detail = R.coverage(db, R.get(db, "IR-TEST"), {"dns": {"domain"}})
    assert detail["status"] == R.UNCOVERED
    assert any("needs an asset of type domain" in r for r in detail["reasons"])


def test_without_the_connector_it_reads_as_partial_and_names_it(db, pack):
    R.load_pack(db, pack, actor=USER)
    R.set_enabled(db, "IR-TEST", True, actor=USER)
    assets.add(db, "domain", "nabilbank.com", actor=USER)
    detail = R.coverage(db, R.get(db, "IR-TEST"), {})
    assert detail["status"] == R.PARTIAL
    assert any("dns" in r for r in detail["reasons"])


def test_an_enabled_requirement_that_never_ran_is_stale(db, pack):
    R.load_pack(db, pack, actor=USER)
    R.set_enabled(db, "IR-TEST", True, actor=USER)
    assets.add(db, "domain", "nabilbank.com", actor=USER)
    detail = R.coverage(db, R.get(db, "IR-TEST"), {"dns": {"domain"}})
    assert detail["status"] == R.STALE


def test_a_recent_run_makes_it_covered(db, pack):
    from datetime import datetime, timezone
    R.load_pack(db, pack, actor=USER)
    R.set_enabled(db, "IR-TEST", True, actor=USER)
    assets.add(db, "domain", "nabilbank.com", actor=USER)
    db.execute("UPDATE requirements SET last_run_at = ? WHERE id = ?",
               (datetime.now(timezone.utc).isoformat(), "IR-TEST"))
    detail = R.coverage(db, R.get(db, "IR-TEST"), {"dns": {"domain"}})
    assert detail["status"] == R.COVERED


def test_a_retired_requirement_says_so(db, pack):
    R.load_pack(db, pack, actor=USER)
    (pack / "ir-test.yml").unlink()
    (pack / "k.yml").write_text(GOOD.replace("IR-TEST", "IR-K"), encoding="utf-8")
    R.load_pack(db, pack, actor=USER)
    detail = R.coverage(db, R.get(db, "IR-TEST"), {"dns": {"domain"}})
    assert detail["status"] == R.RETIRED


def test_no_connector_registry_is_reported_honestly(db, pack):
    R.load_pack(db, pack, actor=USER)
    R.set_enabled(db, "IR-TEST", True, actor=USER)
    assets.add(db, "domain", "nabilbank.com", actor=USER)
    detail = R.coverage(db, R.get(db, "IR-TEST"), None)
    assert detail["status"] == R.PARTIAL
    assert any("no connector registry" in r for r in detail["reasons"])


# --- the shipped pack -----------------------------------------------------


def test_the_shipped_pack_is_valid(db):
    from pathlib import Path
    folder = Path(__file__).resolve().parent.parent / "requirements" / "nepal-financial"
    report = R.load_pack(db, folder, actor=USER)
    assert report["errors"] == [], report["errors"]
    assert report["created"] == 12  # IR-11 and IR-12 added 8 Dec 2026
    assert all(row["enabled"] == 0 for row in R.listing(db))


# --- auditing a pack ------------------------------------------------------


def _bodies(*texts):
    return [R.parse(t, "x.yml") for t in texts]


def test_the_audit_finds_a_selector_no_connector_can_consume():
    text = GOOD.replace("""selectors:
  - generator: lookalike
    params: {max_per_domain: 100}""", """selectors:
  - generator: lookalike
  - generator: keyword""")
    findings = R.audit(_bodies(text), {"dns": {"domain"}})
    assert any(f["severity"] == "error" and "never run" in f["message"]
               for f in findings)


def test_the_audit_finds_an_acceptance_window_the_schedule_cannot_meet():
    text = GOOD.replace("schedule: daily", "schedule: weekly")
    text = text.replace("Every lookalike checked within 7 days.",
                        "Every lookalike checked within 2 hours.")
    findings = R.audit(_bodies(text), {"dns": {"domain"}})
    assert any("never meet its own acceptance" in f["message"] for f in findings)


def test_the_audit_warns_when_acceptance_names_no_window():
    text = GOOD.replace("acceptance: Every lookalike checked within 7 days.",
                        "acceptance: Everything is fine.")
    findings = R.audit(_bodies(text), {"dns": {"domain"}})
    assert any("names no time window" in f["message"] for f in findings)


def test_the_audit_flags_registration_age_without_a_certificate_fallback():
    with_age = GOOD.replace("connectors: [dns]",
                            "connectors: [dns]\nenrichment: [registration_age]")
    assert any("registration date is obtainable" in f["message"]
               for f in R.audit(_bodies(with_age), {"dns": {"domain"}}))

    with_cert = GOOD.replace("connectors: [dns]",
                             "connectors: [dns]\nenrichment: [registration_age, cert]")
    assert not any("registration date is obtainable" in f["message"]
                   for f in R.audit(_bodies(with_cert), {"dns": {"domain"}}))


def test_the_audit_notices_two_requirements_that_collect_identically():
    other = GOOD.replace("IR-TEST", "IR-OTHER")
    findings = R.audit(_bodies(GOOD, other), {"dns": {"domain"}})
    assert any("collect identically" in f["message"] for f in findings)


def test_the_shipped_pack_has_no_errors_or_warnings():
    from pathlib import Path
    from nepcti import connect

    folder = Path(__file__).resolve().parent.parent / "requirements" / "nepal-financial"
    report = R.audit_pack(folder, connect.accepts_map(),
                          asset_types={"brand", "domain", "product"})
    assert report["errors"] == []
    serious = [f for f in report["findings"] if f["severity"] != "info"]
    assert serious == [], serious
