"""The query planner: what gets asked, of whom, and what is left out."""

import pytest

from nepcti import assets, expand, plan, requirements as R, store
from nepcti.connect import base, registry

USER = "analyst"

ONE = """
id: IR-ONE
question: Is someone preparing to impersonate us?
rationale: Testing.
owner: Someone
priority: 1
protects: [institution]
asset_scope: {types: [domain]}
selectors: [{generator: identity}]
connectors: [probe]
schedule: daily
acceptance: Checked within 24 hours.
outputs: [queue]
"""

TWO = ONE.replace("IR-ONE", "IR-TWO").replace(
    "Is someone preparing to impersonate us?", "Are we reachable at all?")


@registry.register
class ProbeConnector(base.Connector):
    """A connector the tests drive, so nothing here touches the network."""
    id = "probe"
    name = "Probe"
    kind = "feed"
    supports = frozenset({"domain"})
    produces = frozenset({"hostname"})
    rate = {"per_minute": 100, "per_day": 100000}

    answers = {}
    forced_health = base.UP
    raises = False

    def health(self):
        return base.Health(type(self).forced_health, "set by the test")

    def search(self, selector, window=None, budget=None):
        if type(self).raises:
            raise RuntimeError("this source exploded")
        hits = type(self).answers.get(selector.value)
        if hits:
            return base.Result(base.OK, [
                base.Observation(type="hostname", value=h, connector=self.id)
                for h in hits])
        return base.Result(base.EMPTY_VERIFIED)


@pytest.fixture(autouse=True)
def reset_probe():
    ProbeConnector.answers = {}
    ProbeConnector.forced_health = base.UP
    ProbeConnector.raises = False
    yield


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    assets.add(conn, "domain", "nabilbank.com", actor=USER)
    assets.add(conn, "domain", "esewa.com.np", actor=USER)
    yield conn
    conn.close()


def _load(conn, *texts):
    for text in texts:
        body = R.parse(text, "t.yml")
        R._store(conn, body, "test", "t.yml", USER)
        R.set_enabled(conn, body["id"], True, actor=USER)
    conn.commit()


# --- expansion ------------------------------------------------------------


def test_identity_expands_to_the_declared_domains(db):
    selectors = expand.expand(db, "identity", scope_types=["domain"])
    assert {s.value for s in selectors} == {"nabilbank.com", "esewa.com.np"}
    assert all(s.type == "domain" for s in selectors)


def test_a_generator_with_no_assets_produces_nothing(db):
    assert expand.expand(db, "package") == []


def test_lookalike_expansion_is_capped(db):
    selectors = expand.expand(db, "lookalike", {"max_per_domain": 10})
    per_asset = {}
    for selector in selectors:
        per_asset[selector.asset_id] = per_asset.get(selector.asset_id, 0) + 1
    assert all(count <= 10 for count in per_asset.values())


def test_a_requirement_cannot_raise_a_cap_above_the_tool_limit(db):
    selectors = expand.expand(db, "lookalike", {"max_per_domain": 10 ** 9})
    assert len(selectors) <= expand.CAPS["lookalike"] * 2


def test_expansion_does_not_repeat_a_selector(db):
    selectors = expand.expand(db, "lookalike", {"max_per_domain": 200})
    values = [s.value for s in selectors]
    assert len(values) == len(set(values))


# --- planning -------------------------------------------------------------


def test_two_requirements_wanting_the_same_query_issue_it_once(db):
    _load(db, ONE, TWO)
    result = plan.build(db, budget=100)
    assert len(result["queries"]) == 2, "two domains, one query each, not four"
    for query in result["queries"]:
        assert sorted(query.requirements) == ["IR-ONE", "IR-TWO"]


def test_the_institutions_own_names_are_planned_before_generated_ones(db):
    text = ONE.replace("selectors: [{generator: identity}]",
                       "selectors: [{generator: lookalike}, {generator: identity}]")
    _load(db, text)
    result = plan.build(db, budget=20)
    assert result["queries"][0].selector.generator == "identity", (
        "a trimmed budget must spend itself on the real domains first"
    )


def test_what_cannot_be_planned_is_reported_not_dropped(db):
    text = ONE.replace("selectors: [{generator: identity}]",
                       "selectors: [{generator: package}]")
    text = text.replace("asset_scope: {types: [domain]}", "asset_scope: {types: [app]}")
    _load(db, text)
    result = plan.build(db, budget=10)
    assert result["queries"] == []
    assert any("produced nothing" in line for line in result["skipped"])


def test_a_budget_trims_and_says_how_much(db):
    text = ONE.replace("selectors: [{generator: identity}]",
                       "selectors: [{generator: lookalike}]")
    _load(db, text)
    result = plan.build(db, budget=5)
    assert len(result["queries"]) == 5
    assert result["trimmed"] > 0


def test_the_budget_can_come_from_each_connectors_own_rate(db):
    allowance = plan.budget_for({"probe"}, minutes=10)
    assert allowance["probe"] == 1000


def test_a_disabled_requirement_is_not_planned(db):
    _load(db, ONE)
    R.set_enabled(db, "IR-ONE", False, actor=USER)
    assert plan.build(db, budget=10)["queries"] == []


# --- execution ------------------------------------------------------------


def test_a_run_logs_every_query_with_one_of_the_five_outcomes(db):
    _load(db, ONE)
    ProbeConnector.answers = {"nabilbank.com": ["a.nabilbank.com"]}
    report = plan.execute(db, plan.build(db, budget=10), actor=USER)
    rows = db.execute("SELECT status, selector_value FROM query_log").fetchall()
    assert len(rows) == 2
    assert {r["status"] for r in rows} <= set(base.STATUSES)
    assert report["observations"] == 1


def test_a_query_records_every_requirement_that_wanted_it(db):
    _load(db, ONE, TWO)
    plan.execute(db, plan.build(db, budget=10), actor=USER)
    row = db.execute("SELECT requirement_ids FROM query_log LIMIT 1").fetchone()
    assert set(row["requirement_ids"].split(",")) == {"IR-ONE", "IR-TWO"}


def test_an_empty_from_an_unhealthy_source_is_downgraded(db):
    _load(db, ONE)
    ProbeConnector.forced_health = base.DOWN
    plan.execute(db, plan.build(db, budget=10), actor=USER)
    statuses = {r["status"] for r in db.execute("SELECT status FROM query_log")}
    assert statuses == {base.EMPTY_UNVERIFIED}, (
        "a source that cannot prove it is answering must not report a real zero"
    )


def test_a_connector_that_raises_fails_its_queries_and_not_the_run(db):
    _load(db, ONE)
    ProbeConnector.raises = True
    report = plan.execute(db, plan.build(db, budget=10), actor=USER)
    assert report["status"] == "failed"
    assert report["issued"] == 2
    assert report["by_status"][base.FAILED] == 2


def test_a_run_where_nothing_was_conclusive_does_not_mark_requirements_as_run(db):
    _load(db, ONE)
    ProbeConnector.raises = True
    plan.execute(db, plan.build(db, budget=10), actor=USER)
    assert R.get(db, "IR-ONE")["last_run_at"] is None, (
        "a checkpoint must advance only past work that succeeded"
    )


def test_a_successful_run_marks_the_requirement_as_run(db):
    _load(db, ONE)
    plan.execute(db, plan.build(db, budget=10), actor=USER)
    assert R.get(db, "IR-ONE")["last_run_at"]


def test_a_conclusive_answer_is_not_asked_again_inside_the_window(db):
    _load(db, ONE)
    plan.execute(db, plan.build(db, budget=10), actor=USER)
    again = plan.build(db, budget=10)
    assert again["queries"] == []
    assert again["reused"] == 2


def test_an_unverified_empty_is_asked_again(db):
    _load(db, ONE)
    ProbeConnector.forced_health = base.DOWN
    plan.execute(db, plan.build(db, budget=10), actor=USER)
    ProbeConnector.forced_health = base.UP
    again = plan.build(db, budget=10)
    assert len(again["queries"]) == 2, (
        "not knowing is not an answer, so it must not be cached as one"
    )


def test_the_run_record_carries_health_and_a_status_breakdown(db):
    _load(db, ONE)
    report = plan.execute(db, plan.build(db, budget=10), actor=USER)
    row = db.execute("SELECT * FROM collection_runs WHERE id = ?", (report["run_id"],)).fetchone()
    assert row["status"] in ("ok", "partial", "failed", "empty")
    assert "by_status" in row["detail"] and "health" in row["detail"]
    assert row["finished_at"]


def test_due_lists_only_enabled_requirements_that_need_running(db):
    _load(db, ONE)
    assert [r["id"] for r in plan.due(db)] == ["IR-ONE"]
    plan.execute(db, plan.build(db, budget=10), actor=USER)
    assert plan.due(db) == []
