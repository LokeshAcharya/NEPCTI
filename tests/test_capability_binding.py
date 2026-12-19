"""D1: a requirement's sources are bound by what they can answer.

`auto` used to resolve by selector **type**, so every connector that accepted
a domain was claimed by every requirement that named one. Measured on the
sample pack: 29 claimed bindings by type against 12 by declaration, with IR-01
dropping from eight sources to three.
"""
import json
from pathlib import Path

import pytest

from nepcti import assets as assets_module
from nepcti import capability, config as config_module, ingest
from nepcti import requirements as req
from nepcti import store
from nepcti.connect import base, registry

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads(
    (TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()
PACK = TOOL_ROOT / "requirements" / "nepal-financial"

COMPLETE = {
    "id": "IR-T1", "question": "q", "rationale": "r", "owner": "o",
    "priority": 1, "protects": ["customers"], "asset_scope": {"types": ["domain"]},
    "selectors": [{"generator": "lookalike"}], "schedule": "daily",
    "acceptance": "a", "outputs": ["queue"], "enrichment": [],
    "connectors": "auto",
}


@pytest.fixture(scope="module")
def db(tmp_path_factory):
    if not (RESEARCH / "misp_out").exists():
        pytest.skip("research data not found")
    tmp = tmp_path_factory.mktemp("d1")
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp / "t.db")
    payload["out_dir"] = str(tmp / "out")
    (tmp / "c.json").write_text(json.dumps(payload), encoding="utf-8")
    cfg = config_module.load(tmp / "c.json")
    conn = store.init_db(cfg.db_path)
    ingest.ingest_all(conn, cfg.research_dir)
    # The generators expand from declared assets, so without the sample pack
    # no selector is satisfied and every requirement binds nothing, which
    # would make this whole file pass for the wrong reason.
    assets_module.load_sample(conn, cfg.research_dir, actor="test")
    req.load_pack(conn, str(PACK), actor="test")
    yield conn
    conn.close()


# --- the vocabulary --------------------------------------------------------

def test_every_connector_declares_only_known_capabilities():
    """A typo in a connector would silently claim nothing."""
    for row in registry.describe_all():
        unknown = set(row["answers"]) - capability.NAMES
        assert not unknown, (row["id"], unknown)


def test_a_connector_that_claims_nothing_is_bound_by_nothing():
    """Silence is not a claim."""
    assert base.Connector.answers == frozenset()


def test_every_shipped_requirement_declares_what_it_needs(db):
    """A requirement with no `needs` falls back to type matching, which is the
    defect. The shipped pack must not rely on that."""
    for row in req.listing(db):
        body = req.body_of(row)
        assert body.get("needs"), f"{row['id']} declares no needs"
        assert not set(body["needs"]) - capability.NAMES, row["id"]


# --- the loader ------------------------------------------------------------

def test_an_unknown_capability_is_refused_not_ignored():
    """Ignoring a typo restores the old behaviour silently."""
    with pytest.raises(req.RequirementError) as caught:
        req.validate(dict(COMPLETE, needs=["dns_evidnce"]))
    assert "unknown capability" in str(caught.value)


def test_needs_survives_validation():
    assert req.validate(dict(COMPLETE, needs=["dns_evidence"]))["needs"] == \
        ["dns_evidence"]
    assert req.validate(COMPLETE)["needs"] == []


# --- the binding -----------------------------------------------------------

def test_a_connector_that_only_takes_the_selector_is_not_claimed(db):
    accepts, caps = req.installed_connectors(), req.installed_capabilities()
    row = [r for r in req.listing(db) if r["id"] == "IR-01"][0]

    by_type = req.coverage(db, row, accepts, capabilities=None)
    by_claim = req.coverage(db, row, accepts, capabilities=caps)

    assert len(by_claim["connectors"]) < len(by_type["connectors"])
    # `archive` only replays a recorded run, so claiming it answers a live
    # question is how October's data made November's matrix look healthy.
    assert "archive" in by_type["connectors"]
    assert "archive" not in by_claim["connectors"]
    # And the drop is stated, because a matrix that quietly reports fewer
    # sources is as hard to trust as one that flatters itself.
    assert any("claim none of" in reason for reason in by_claim["reasons"])


def test_the_whole_pack_claims_fewer_sources_than_the_type_match(db):
    accepts, caps = req.installed_connectors(), req.installed_capabilities()
    old = new = 0
    for row in req.listing(db):
        old += len(req.coverage(db, row, accepts, capabilities=None)["connectors"])
        new += len(req.coverage(db, row, accepts, capabilities=caps)["connectors"])
    assert new < old, (old, new)


def test_a_named_source_that_answers_half_the_question_is_partial(db):
    """The same overstatement from the other direction: an author can name a
    source that covers only part of what the requirement needs."""
    row = [r for r in req.listing(db) if r["id"] == "IR-02"][0]
    body = req.body_of(row)
    forged = dict(row)
    forged["enabled"] = 1          # a disabled requirement reports that first
    payload = dict(body)
    payload["connectors"] = ["dns"]
    payload["needs"] = ["dns_evidence", "credential_exposure"]
    forged["body"] = json.dumps(payload)

    detail = req.coverage(db, forged, req.installed_connectors(),
                          capabilities=req.installed_capabilities())
    assert detail["unmet_needs"] == ["credential_exposure"]
    assert any("claim none of" in reason for reason in detail["reasons"])
    assert detail["status"] == req.PARTIAL


def test_a_requirement_with_no_needs_says_its_coverage_is_overstated(db):
    row = [r for r in req.listing(db) if r["id"] == "IR-01"][0]
    forged = dict(row)
    payload = dict(req.body_of(row))
    payload["needs"] = []
    forged["body"] = json.dumps(payload)
    detail = req.coverage(db, forged, req.installed_connectors(),
                          capabilities=req.installed_capabilities())
    assert any("overstates coverage" in reason for reason in detail["reasons"])


def test_a_connector_with_a_typo_in_its_claim_fails_at_import():
    """The same refusal as the requirement loader's, and for the same reason:
    a typo that is merely ignored claims nothing, binds nothing, and leaves a
    requirement looking uncovered with no explanation anybody can act on."""
    with pytest.raises(ValueError) as caught:
        class Broken(base.Connector):
            id = "broken"
            answers = frozenset({"dns_evidnce"})
    assert "do not exist" in str(caught.value)


def test_a_correct_claim_is_accepted():
    class Fine(base.Connector):
        id = "fine"
        answers = frozenset({"dns_evidence"})
    assert Fine.answers == frozenset({"dns_evidence"})


# --- fixtures, which test the library as a library -------------------------

def test_every_shipped_requirement_has_two_fixtures(db):
    """One example it should reach and one it should not. Without them the
    pack is a set of declarations nobody has ever run."""
    for row in req.listing(db):
        fixtures = req.body_of(row).get("fixtures") or []
        assert len(fixtures) >= 2, row["id"]
        assert any(f["satisfies"] for f in fixtures), row["id"]
        assert any(not f["satisfies"] for f in fixtures), row["id"]


def test_every_fixture_in_the_shipped_pack_holds(db):
    """These caught three real misconfigurations on their first run: IR-05,
    IR-09 and IR-10 each had a `keyword` generator whose asset_scope excluded
    `product`, so they would have searched full legal names like "nabil bank
    ltd." against sources that match hostnames."""
    for row in req.listing(db):
        out = req.check_fixtures(db, row)
        if not out["ran"]:
            # A requirement whose assets are not declared cannot be evaluated,
            # which the coverage layer already reports as a gap.
            assert "not declared" in out["reason"], (row["id"], out["reason"])
            continue
        assert out["failures"] == [], (row["id"], out["failures"])


def test_a_fixture_that_lies_is_caught(db):
    """The check has to be able to fail, or it proves nothing."""
    row = [r for r in req.listing(db) if r["id"] == "IR-01"][0]
    body = dict(req.body_of(row))
    body["fixtures"] = [
        {"name": "a name nothing here reaches", "value": "unrelated.example",
         "type": "domain", "satisfies": True},
    ]
    forged = dict(row)
    forged["body"] = json.dumps(body)
    out = req.check_fixtures(db, forged)
    assert out["failures"], out


def test_a_fixture_needs_an_expectation():
    with pytest.raises(req.RequirementError):
        req.validate(dict(COMPLETE, fixtures=[{"value": "x.example"}]))


def test_the_scope_that_starves_a_generator_is_reported(db):
    """`keyword` consumes brand and product, and the brand keywords are
    product assets, so a scope without product searches legal names."""
    row = [r for r in req.listing(db) if r["id"] == "IR-06"][0]
    body = dict(req.body_of(row))
    body["asset_scope"] = {"types": ["brand"]}
    forged = dict(row)
    forged["body"] = json.dumps(body)
    detail = req.coverage(db, forged, req.installed_connectors(),
                          capabilities=req.installed_capabilities())
    assert any("asset_scope excludes" in reason for reason in detail["reasons"]), \
        detail["reasons"]


# --- scoping by asset id ---------------------------------------------------

def test_a_requirement_can_be_scoped_to_named_assets(db):
    """`types` alone cannot say "the nine critical domains": the whole
    register is one type. Measured on the sample pack, IR-01 plans 321,355
    selectors across the register and 18,512 scoped to two assets."""
    from nepcti import assets as assets_mod
    from nepcti import plan

    row = [r for r in req.listing(db) if r["id"] == "IR-01"][0]
    body = dict(req.body_of(row))

    def planned(scope_ids):
        payload = dict(body)
        payload["asset_scope"] = dict(body["asset_scope"])
        if scope_ids is not None:
            payload["asset_scope"]["ids"] = scope_ids
        forged = dict(row)
        forged["body"] = json.dumps(payload)
        forged["enabled"] = 1
        return plan.build(db, requirement_rows=[forged])

    two = [a["id"] for a in assets_mod.listing(db) if a["type"] == "domain"][:2]
    assert len(two) == 2
    wide = planned(None)
    narrow = planned(two)
    assert narrow["planned"] < wide["planned"] / 5, (wide["planned"],
                                                     narrow["planned"])


def test_an_id_in_the_scope_that_names_nothing_is_reported(db):
    """A requirement scoped to assets that do not exist collects nothing and
    looks exactly like a quiet week."""
    row = [r for r in req.listing(db) if r["id"] == "IR-01"][0]
    body = dict(req.body_of(row))
    body["asset_scope"] = dict(body["asset_scope"], ids=["NOSUCHASSET"])
    forged = dict(row)
    forged["body"] = json.dumps(body)
    detail = req.coverage(db, forged, req.installed_connectors(),
                          capabilities=req.installed_capabilities())
    assert any("not declared" in reason for reason in detail["reasons"]), \
        detail["reasons"]


def test_an_asset_id_that_is_not_an_id_is_refused():
    with pytest.raises(req.RequirementError):
        req.validate(dict(COMPLETE,
                          asset_scope={"types": ["domain"],
                                       "ids": ["../etc/passwd"]}))
