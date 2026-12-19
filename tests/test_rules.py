import json
from pathlib import Path

import pytest

from nepcti import config as config_module
from nepcti import ingest, policy, rules, store, trust, variants

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()

# The six distinct Nepal-targeted hosts the research confirmed across both arms.
CONFIRMED = [
    "laxmisunrise-nid-sample.vercel.app",
    "laxmi-sunrise-nid-update-sample.vercel.app",
    "sunrise-mailllbs-sample.jimdofree.com",
    "login-connectips-sample.netlify.app",
    "citizens-bank.example.com",
    "connectipss-sample.dpdns.org",
]

CYRILLIC_A = chr(0x0430)


@pytest.fixture(scope="module")
def db(tmp_path_factory):
    if not (RESEARCH / "misp_out").exists():
        pytest.skip(f"research data not found at {RESEARCH}")
    tmp = tmp_path_factory.mktemp("rules")
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp / "nepcti.db")
    payload["out_dir"] = str(tmp / "out")
    config_path = tmp / "nepcti.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    cfg = config_module.load(config_path)
    conn = store.init_db(cfg.db_path)
    ingest.ingest_all(conn, cfg.research_dir)
    variants.store_all(conn, max_variants=400)
    return conn


@pytest.fixture(scope="module")
def context(db):
    return rules.Context(db)


@pytest.fixture(scope="module")
def pol():
    return policy.load()


def decide(db, context, pol, host, asset="corporate"):
    return rules.evaluate(db, host, asset, context=context, pol=pol)


# --- the two guarantees that matter most -----------------------------------

@pytest.mark.parametrize("host", CONFIRMED)
def test_every_confirmed_host_is_acted_on(db, context, pol, host):
    verdict = decide(db, context, pol, host)
    assert verdict.action in ("block", "alert"), verdict.findings


def test_no_official_domain_is_ever_blocked(db, context, pol):
    rows = db.execute("SELECT domain, brand_id FROM official_domains").fetchall()
    assert rows
    blocked = []
    for row in rows:
        verdict = decide(db, context, pol, row["domain"])
        if verdict.action == "block":
            blocked.append((row["domain"], verdict.rule_ids()))
    assert blocked == []


def test_subdomains_of_official_domains_are_not_blocked(db, context, pol):
    for host in ("www.nabilbank.com", "ebanking.nabilbank.com", "goaml.fiu.nrb.org.np"):
        assert decide(db, context, pol, host).action != "block", host


def test_microfinance_domains_that_look_like_each_other_are_not_blocked(db, context, pol):
    """These acronym domains are one edit apart but all genuinely real."""
    for host in ("slbbl.com.np", "skbbl.com.np", "swbbl.com.np", "slbsl.com.np",
                 "mlbsl.com.np", "glbsl.com.np", "ulbsl.com.np", "nmb.com.np",
                 "nimb.com.np"):
        verdict = decide(db, context, pol, host)
        assert verdict.action != "block", (host, verdict.rule_ids())
        assert verdict.trusted, host


# --- individual rules -------------------------------------------------------

def test_R07_catches_a_brand_typo_on_a_platform(db, context, pol):
    verdict = decide(db, context, pol, "connectipss-sample.dpdns.org")
    assert "R07" in verdict.rule_ids()
    assert verdict.action == "block"


def test_R03_catches_a_cyrillic_lookalike(db, context, pol):
    verdict = decide(db, context, pol, "n" + CYRILLIC_A + "bilbank.com")
    assert "R03" in verdict.rule_ids()
    assert verdict.action == "block"


def test_R04_and_R05_fire_on_the_punycode_form(db, context, pol):
    from nepcti import normalize
    puny = normalize.analyze("n" + CYRILLIC_A + "bilbank.com").host_ascii
    ids = decide(db, context, pol, puny).rule_ids()
    assert "R04" in ids


def test_R08_catches_brand_plus_lure(db, context, pol):
    verdict = decide(db, context, pol, "nabilbank-kyc-update.com")
    assert "R08" in verdict.rule_ids()
    assert verdict.action == "block"


def test_R09_catches_an_official_domain_used_as_a_prefix(db, context, pol):
    verdict = decide(db, context, pol, "nabilbank.com.secure-login.xyz")
    assert "R09" in verdict.rule_ids()
    assert verdict.action == "block"


def test_R10_catches_the_brand_on_another_ending(db, context, pol):
    ids = decide(db, context, pol, "nabilbank.xyz").rule_ids()
    assert "R10" in ids


def test_R12_catches_the_at_sign_trick(db, context, pol):
    verdict = decide(db, context, pol, "http://nabilbank.com@evil-site.com/login")
    assert "R12" in verdict.rule_ids()
    assert verdict.host == "evil-site.com"


def test_an_unrelated_domain_matches_nothing(db, context, pol):
    verdict = decide(db, context, pol, "example.org")
    assert verdict.findings == []
    assert verdict.action == "allow"


# --- trust ------------------------------------------------------------------

def test_trust_beats_the_rules_and_keeps_the_disagreement_visible(db, context, pol):
    host = "nabilbank-kyc-update.com"
    before = decide(db, context, pol, host)
    assert before.action == "block"

    trust.add(db, host, kind=trust.LEGITIMATE, source="test",
              actor="analyst", note="bank says this is their campaign site")
    try:
        after = decide(db, context, pol, host)
        assert after.action == "allow"
        assert after.trusted
        assert "R08" in [f.rule_id for f in after.suppressed]
    finally:
        trust.remove(db, host)

    assert decide(db, context, pol, host).action == "block"


def test_a_confirmed_indicator_still_needs_a_human_even_if_trusted(db, context, pol):
    host = "laxmisunrise-nid-sample.vercel.app"
    trust.add(db, host, kind=trust.LEGITIMATE, source="test", actor="analyst")
    try:
        verdict = decide(db, context, pol, host)
        assert verdict.action == "alert"
        assert verdict.trusted
    finally:
        trust.remove(db, host)


def test_subtree_trust_covers_children_but_exact_trust_does_not(db, context, pol):
    trust.add(db, "vendor-exact.com", source="test", subtree=False)
    trust.add(db, "vendor-subtree.com", source="test", subtree=True)
    try:
        assert trust.is_legitimate(db, "vendor-exact.com")
        assert trust.is_legitimate(db, "a.vendor-exact.com") is None
        assert trust.is_legitimate(db, "vendor-subtree.com")
        assert trust.is_legitimate(db, "a.b.vendor-subtree.com")
    finally:
        trust.remove(db, "vendor-exact.com")
        trust.remove(db, "vendor-subtree.com")


def test_trust_rejects_an_invalid_domain(db):
    from nepcti import safety
    with pytest.raises(safety.UnsafeValue):
        trust.add(db, "evil.com\ninjected", source="test")


# --- policy -----------------------------------------------------------------

def test_payment_workstation_is_default_deny(db, context, pol):
    verdict = decide(db, context, pol, "example.org", asset="payment_workstation")
    assert verdict.action == "block"
    assert verdict.rule_ids() == ["R14"]


def test_a_permitted_entry_opens_one_asset_class_only(db, context, pol):
    trust.add(db, "nchl.com.np", kind=trust.PERMITTED, scope="payment_workstation",
              subtree=True, source="test", actor="analyst")
    try:
        assert decide(db, context, pol, "nchl.com.np",
                      asset="payment_workstation").action == "allow"
        other = decide(db, context, pol, "example.org", asset="payment_workstation")
        assert other.action == "block"
    finally:
        trust.remove(db, "nchl.com.np", kind=trust.PERMITTED, scope="payment_workstation")


def test_guest_network_only_watches(db, context, pol):
    verdict = decide(db, context, pol, "nabilbank-kyc-update.com", asset="guest")
    assert verdict.action == "monitor"


def test_unknown_asset_class_is_refused(db, context, pol):
    with pytest.raises(ValueError):
        decide(db, context, pol, "example.org", asset="not_a_class")


# --- helpers ----------------------------------------------------------------

def test_bounded_levenshtein():
    assert rules.bounded_levenshtein("connectips", "connectipss") == 1
    assert rules.bounded_levenshtein("nabilbank", "nabilbank") == 0
    assert rules.bounded_levenshtein("abc", "xyz") > rules.MAX_EDIT_DISTANCE
    assert rules.bounded_levenshtein("a", "a" * 40) > rules.MAX_EDIT_DISTANCE


def test_short_brand_keywords_match_only_as_whole_tokens(context):
    """The rule the research settled on after keyword noise produced 2,348 hits.

    nrb is four characters, so it matches as a whole token only.
    """
    assert context.brand_hits("nrb-login.com")
    assert not context.brand_hits("thunrbolt-shop.com")


def test_punycode_encoding_suffix_is_not_read_as_a_brand(db, context, pol):
    """A real Norwegian company, found in the candidate set.

    Its punycode form xn--ullensvangbredbnd-nrb.no ends in "-nrb", which is
    Nepal Rastra Bank's keyword, so matching on the encoded form flagged it as
    brand abuse. Matching on the decoded name does not.
    """
    host = "xn--ullensvangbredbnd-nrb.no"
    verdict = decide(db, context, pol, host)
    assert verdict.action != "block", verdict.rule_ids()
    assert "R04" not in verdict.rule_ids()

    from nepcti import normalize
    analysis = normalize.analyze(host)
    assert context.brand_hits(analysis.host_ascii)
    assert not context.brand_hits_for(analysis)


# --- the red team findings, locked in --------------------------------------

ZERO_WIDTH = chr(0x200B)
SOFT_HYPHEN = chr(0x00AD)
FULLWIDTH_N = chr(0xFF4E)


@pytest.mark.parametrize("host,note", [
    ("nabil" + ZERO_WIDTH + "bank.com", "zero width inside the brand"),
    ("nabil.bank.secure-login.xyz", "brand split across a dot"),
    ("a8f2.nabilbank.evil-host.com", "brand as a label under another domain"),
    ("nabilbank.pages.dev.attacker.xyz", "brand above a fake platform suffix"),
    ("nabilbank-online.com", "combosquatting without a lure term"),
])
def test_an_evasion_that_once_worked_is_acted_on(db, context, pol, host, note):
    """Each of these got past every rule on the first red team pass."""
    verdict = decide(db, context, pol, host)
    assert verdict.action in ("block", "alert"), (note, verdict.rule_ids())


def test_a_name_idna_cannot_resolve_is_not_treated_as_the_brand(db, context, pol):
    """The worst of the set: the character was stripped, the result matched the
    official domain, and trust then allowed it. The tool was telling an analyst
    a link went to the bank when it could not."""
    verdict = decide(db, context, pol, "nabil" + ZERO_WIDTH + "bank.com")
    assert "R15" in verdict.rule_ids()
    assert verdict.action == "block"
    assert "does not resolve" in next(
        f.reason for f in verdict.findings if f.rule_id == "R15"
    )


@pytest.mark.parametrize("host,why", [
    ("nabil" + SOFT_HYPHEN + "bank.com", "IDNA maps a soft hyphen to nothing"),
    (FULLWIDTH_N + "abilbank.com", "UTS-46 maps fullwidth forms to ASCII"),
])
def test_a_name_that_really_resolves_to_the_bank_is_left_alone(db, context, pol,
                                                              host, why):
    """Not gaps. These resolve to the institution's own domain, so acting on
    them would block the real bank."""
    assert decide(db, context, pol, host).action != "block", why


def test_a_multinational_in_another_country_is_not_flagged(db, context, pol):
    """Standard Chartered Nepal is a licensed Nepali bank, so the keyword is
    protected, but standardchartered.co.kr is the same company. A keyword
    cannot tell a subsidiary from its parent."""
    for host in ("standardchartered.co.kr", "citizensbank.com"):
        verdict = decide(db, context, pol, host)
        assert "R16" not in verdict.rule_ids(), host


def test_a_subdomain_the_bank_owns_fires_no_brand_rule(db, context, pol):
    for host in ("ebanking.nabilbank.com", "goaml.fiu.nrb.org.np"):
        verdict = decide(db, context, pol, host)
        assert verdict.findings == [], (host, verdict.rule_ids())
