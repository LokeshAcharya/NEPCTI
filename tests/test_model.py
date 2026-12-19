"""Model tests.

Two of these matter more than the rest: that a score can never produce a block,
and that no model file is ever unpickled. The others check the arithmetic.
"""

import json
import math
import sys
from pathlib import Path

import pytest

from nepcti import config as config_module, ingest, model, policy, rules, store

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()

CYRILLIC_A = chr(0x0430)


def toy_model(threshold=0.5, base_rate=0.5) -> model.Model:
    """A model that scores on one feature, so the arithmetic is checkable."""
    names = list(model.NUMERIC_FEATURES)
    coef = [0.0] * len(names)
    coef[names.index("n_hyphens")] = 4.0
    return model.Model(
        numeric_names=names,
        numeric_mean=[0.0] * len(names),
        numeric_scale=[1.0] * len(names),
        numeric_coef=coef,
        ngram_coef={"kyc": 3.0},
        intercept=-2.0,
        base_rate=base_rate,
        train_base_rate=0.5,
        threshold=threshold,
    )


@pytest.fixture
def reference():
    return model.Reference.from_hosts(
        ["amazon.com", "paypal.com", "microsoft.com", "nabilbank.com"],
        lures=("kyc", "login", "verify"),
    )


@pytest.fixture
def db(tmp_path):
    if not (RESEARCH / "misp_out").exists():
        pytest.skip(f"research data not found at {RESEARCH}")
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp_path / "nepcti.db")
    payload["out_dir"] = str(tmp_path / "out")
    config_path = tmp_path / "nepcti.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")
    cfg = config_module.load(config_path)
    conn = store.init_db(cfg.db_path)
    ingest.ingest_all(conn, cfg.research_dir)
    return cfg, conn


# --- a score can never block ------------------------------------------------

def test_the_model_action_is_capped_at_alert():
    for written in ("block", "alert", "monitor", "allow"):
        capped = model.capped_action(written)
        assert capped != "block"
    assert model.capped_action("block") == model.MAX_MODEL_ACTION
    assert model.capped_action("monitor") == "monitor"


def test_no_policy_file_can_set_the_model_to_block():
    """Checked against the shipped policy as well as against the cap."""
    data = json.loads((TOOL_ROOT / "config" / "policy.json").read_text(encoding="utf-8"))
    for name, profile in data["asset_classes"].items():
        written = profile["rules"].get(model.MODEL_RULE)
        assert written != "block", name
        assert model.capped_action(written or "monitor") != "block"


def test_a_certain_score_still_only_alerts(db, monkeypatch):
    """Even a policy edited to block, and a score of 1.0, cannot block."""
    cfg, conn = db
    context = rules.Context(conn, cfg=cfg)
    certain = toy_model(threshold=0.0)
    certain.intercept = 50.0
    context.model = certain
    context.model_reference = model.Reference.from_db(conn)

    pol = policy.load()
    monkeypatch.setattr(
        pol, "action_for",
        lambda asset, rule: "block" if rule == model.MODEL_RULE
        else policy.Policy.action_for(pol, asset, rule),
    )
    verdict = rules.evaluate(conn, "a-name-no-rule-knows.example", "corporate",
                             context=context, pol=pol)
    assert verdict.model_score == 1.0
    assert model.MODEL_RULE in verdict.rule_ids()
    assert verdict.action == "alert"


def test_the_model_reason_says_it_is_a_score_not_a_verdict(db):
    cfg, conn = db
    context = rules.Context(conn, cfg=cfg)
    context.model = toy_model(threshold=0.0)
    context.model_reference = model.Reference.from_db(conn)
    verdict = rules.evaluate(conn, "a-b-c-d-e.example", "corporate", context=context)
    reason = next(f.reason for f in verdict.findings if f.rule_id == model.MODEL_RULE)
    assert "not a verdict" in reason
    assert "only ever raise an alert" in reason


def test_an_official_domain_is_never_scored(db):
    """A protected domain short-circuits before the model is consulted."""
    cfg, conn = db
    context = rules.Context(conn, cfg=cfg)
    context.model = toy_model(threshold=0.0)
    context.model_reference = model.Reference.from_db(conn)
    verdict = rules.evaluate(conn, "nabilbank.com", "corporate", context=context)
    assert verdict.model_score is None
    assert model.MODEL_RULE not in verdict.rule_ids()


# --- no pickle --------------------------------------------------------------

def test_the_model_module_never_imports_pickle():
    """Loading a pickle runs what is inside it, which would make a model file
    an arbitrary code execution path into a security tool."""
    source = (TOOL_ROOT / "nepcti" / "model.py").read_text(encoding="utf-8")
    for forbidden in ("import pickle", "pickle.load", "joblib", "cloudpickle",
                      "marshal.load", "dill"):
        assert forbidden not in source


def test_a_model_file_is_plain_readable_numbers(tmp_path):
    path = tmp_path / "model.json"
    path.write_text(toy_model().to_json(), encoding="utf-8")
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["format"] == "nepcti-model-1"
    assert isinstance(payload["ngram_coef"]["kyc"], float)
    assert all(isinstance(v, float) for v in payload["numeric_coef"])


def test_a_file_that_is_not_a_model_is_refused():
    with pytest.raises(ValueError):
        model.Model.from_json(json.dumps({"format": "something-else"}))
    with pytest.raises(json.JSONDecodeError):
        model.Model.from_json("not json at all")


def test_load_returns_none_rather_than_raising_on_a_damaged_file(db):
    cfg, _ = db
    path = model.model_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    for content in ("", "{}", "not json", json.dumps({"format": "evil"})):
        path.write_text(content, encoding="utf-8")
        assert model.load(cfg) is None
    path.unlink()


def test_scoring_works_with_scikit_learn_unavailable(monkeypatch, reference):
    """Inference must not need the training stack."""
    for name in list(sys.modules):
        if name.startswith(("sklearn", "scipy")):
            monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setitem(sys.modules, "sklearn", None)
    trained = model.Model.from_json(toy_model().to_json())
    assert 0.0 <= trained.score("a-b-c.example", reference) <= 1.0


# --- the arithmetic ---------------------------------------------------------

def test_a_json_round_trip_keeps_every_score(reference):
    original = toy_model()
    copy = model.Model.from_json(original.to_json())
    for host in ("a-b-c.example", "kyc-update.example", "plain.example"):
        assert original.score(host, reference) == pytest.approx(
            copy.score(host, reference)
        )


def test_the_base_rate_shift_lowers_a_score(reference):
    balanced = toy_model(base_rate=0.5)
    realistic = toy_model(base_rate=0.01)
    host = "a-b-c-d.example"
    assert realistic.score(host, reference) < balanced.score(host, reference)
    assert balanced.prior_shift == pytest.approx(0.0)
    assert realistic.prior_shift == pytest.approx(math.log(0.01 / 0.99))


def test_a_score_stays_in_range_for_absurd_inputs(reference):
    trained = toy_model()
    trained.intercept = 10_000.0
    assert trained.score("a-b-c.example", reference) == pytest.approx(1.0)
    trained.intercept = -10_000.0
    assert trained.score("a-b-c.example", reference) == pytest.approx(0.0)


def test_an_invalid_hostname_scores_zero(reference):
    trained = toy_model()
    for host in ("evil.com\ninjected", "", "no-dot", "../etc/passwd"):
        assert trained.score(host, reference) == 0.0


def test_explain_names_what_pushed_the_score_up(reference):
    trained = toy_model(threshold=0.0)
    drivers = trained.explain("a-b-c-kyc.example", reference)
    assert drivers
    assert any("hyphen" in d or "kyc" in d for d in drivers)


# --- features ---------------------------------------------------------------

def test_the_owner_index_finds_a_near_name_without_comparing_all(reference):
    index = model.OwnerIndex(["amazon", "paypal", "microsoft", "nabilbank"])
    assert index.nearest("amazon") == 0
    assert index.nearest("amazom") == 1
    assert index.nearest("paypa1") == 1
    assert index.nearest("completelyunrelated") == model.EDIT_CAP + 1


def test_the_index_agrees_with_measuring_everything():
    owners = ["amazon", "paypal", "nabilbank", "khalti", "esewa", "connectips"]
    index = model.OwnerIndex(owners)
    for probe in ("amazom", "paypa1", "nabilbnk", "connectipss", "zzzzzzzz",
                  "esewa", "khalt"):
        brute = min(
            (model._bounded_distance(probe, owner, model.EDIT_CAP)
             for owner in owners),
            default=model.EDIT_CAP + 1,
        )
        assert index.nearest(probe) == min(brute, model.EDIT_CAP + 1), probe


def test_a_lookalike_in_a_subdomain_is_measured(reference):
    """In amazom.yunmdzf.xyz the owner label is meaningless; the brand is the
    subdomain, so every part has to be measured."""
    assert model.numeric_features("amazom.yunmdzf.xyz", reference)["edit_distance"] == 1


def test_a_lookalike_in_a_hyphen_token_is_measured(reference):
    assert model.numeric_features("amazon-secure.example", reference)["edit_distance"] == 0


def test_the_public_suffix_is_not_measured_as_a_brand():
    """petrcennan.shop matched at one edit on the token "shop", which says
    nothing about the name."""
    reference = model.Reference.from_hosts(["shops.com", "amazon.com"])
    assert model.numeric_features("petrcennan.shop", reference)["edit_distance"] \
        > model.EDIT_CAP


def test_a_name_that_imitates_nothing_has_no_near_reference(reference):
    assert model.numeric_features("petrcennan.shop", reference)["edit_distance"] \
        == model.EDIT_CAP + 1


def test_features_are_finite_for_every_odd_input(reference):
    for host in ("a.b", "x" * 200 + ".com", "1234.5678.com",
                 "n" + CYRILLIC_A + "bilbank.com", "xn--80ak6aa92e.com",
                 "----.com", "9.9.9.9"):
        values = model.numeric_features(host, reference)
        assert set(values) == set(model.NUMERIC_FEATURES)
        for name, value in values.items():
            assert isinstance(value, float), name
            assert math.isfinite(value), name


def test_ngrams_mark_the_start_and_end_of_a_name():
    grams = model.ngrams("ab")
    assert " ab" in grams
    assert "ab " in grams


# --- the reference set ------------------------------------------------------

def test_the_inference_reference_comes_from_the_protected_brands(db):
    cfg, conn = db
    reference = model.Reference.from_db(conn)
    assert "nabilbank" in reference.owners
    assert "connectips" in reference.owners
    assert "kyc" in reference.lures
    assert reference.nearest_owner("nabilbnk") == 1


def test_a_nepali_brand_is_far_from_a_global_reference_and_close_to_its_own(db):
    """This is the transfer the thesis measures: the brands only enter at
    scoring time, so a model trained globally has never seen them."""
    cfg, conn = db
    global_reference = model.Reference.from_hosts(
        ["amazon.com", "paypal.com", "microsoft.com", "google.com"]
    )
    own_reference = model.Reference.from_db(conn)
    assert model.numeric_features(
        "laxmisunrise-nid-sample.vercel.app", global_reference
    )["edit_distance"] > model.EDIT_CAP
    assert model.numeric_features(
        "laxmisunrise-nid-sample.vercel.app", own_reference
    )["edit_distance"] == 0


# --- the threshold ----------------------------------------------------------

def test_the_threshold_keeps_benign_names_under_the_budget(reference):
    trained = toy_model()
    benign = [f"plain{i}.example" for i in range(1000)]
    threshold, detail = model.choose_threshold(
        trained, reference, ["nabilbank.com"], benign, budget=0.001
    )
    over = sum(1 for host in benign if trained.score(host, reference) >= threshold)
    assert over <= max(1, int(len(benign) * 0.001) + 1)
    assert detail["official_above_threshold"] == 0
    assert detail["budget_met"] is True


def test_the_threshold_survives_having_no_benign_sample(reference):
    threshold, detail = model.choose_threshold(toy_model(), reference, [], [])
    assert 0.0 < threshold < 1.0
    assert "no benign sample" in detail["note"]


# --- the trained model that ships -------------------------------------------

def test_the_trained_model_scores_no_official_domain_over_its_threshold(db):
    """The safety property the threshold exists for."""
    cfg, conn = db
    trained = model.load(config_module.load())
    if trained is None:
        pytest.skip("no model trained yet; run nepcti train")
    reference = model.Reference.from_db(conn)
    over = [
        row["domain"] for row in conn.execute("SELECT domain FROM official_domains")
        if trained.score(row["domain"], reference) >= trained.threshold
    ]
    assert over == []


def test_the_threshold_is_calibrated_on_stream_like_names(reference):
    """Popular global domains are a poor stand-in for a candidate stream.

    A candidate set is mostly parked lookalikes and unrelated foreign sites,
    which score far higher than a top-ranked site does, so a budget measured
    only on popular names produces a threshold that is too low for the stream
    it will meet.
    """
    trained = toy_model()
    quiet = [f"plain{i}.example" for i in range(500)]
    noisy = [f"some-long-hyphenated-{i}-name.example" for i in range(500)]

    quiet_only, _ = model.choose_threshold(trained, reference, [], quiet, budget=0.001)
    with_stream, detail = model.choose_threshold(
        trained, reference, [], quiet + noisy, budget=0.001
    )
    assert with_stream >= quiet_only
    assert detail["benign_sample"] == 1000

    # The function reports what it achieved rather than what was asked for.
    # This toy model saturates, so every noisy name ties at the top of the
    # range and no threshold can separate them; the detail has to say so.
    assert "achieved_rate" in detail
    assert detail["budget_met"] is False
    assert detail["flagged_in_calibration"] == 500
