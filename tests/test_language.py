"""Language signals. The point of most of these is what the scan must not do."""

import json
from pathlib import Path

import pytest

from nepcti import config as config_module, ingest, language, store

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()

PASS_AUTH = "mx.bank.com.np; spf=pass; dkim=pass; dmarc=pass"

LURE = (
    "Your account has been blocked due to unusual activity. Complete your KYC "
    "immediately, within 24 hours, or it will be permanently closed. Confirm "
    "your PIN and share the code sent by SMS. Do not inform anyone. Call this "
    "number. As per directive of Nepal Rastra Bank."
)

ORDINARY = (
    "Dear Mr Acharya, your statement for Kartik is ready in the customer "
    "portal. The branch is open from ten until three. Thank you for banking "
    "with us."
)


@pytest.fixture(scope="module")
def db(tmp_path_factory):
    if not (RESEARCH / "misp_out").exists():
        pytest.skip(f"research data not found at {RESEARCH}")
    tmp = tmp_path_factory.mktemp("language")
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp / "nepcti.db")
    payload["out_dir"] = str(tmp / "out")
    config_path = tmp / "nepcti.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")
    cfg = config_module.load(config_path)
    conn = store.init_db(cfg.db_path)
    ingest.ingest_all(conn, cfg.research_dir)
    return conn


def build(subject, body) -> bytes:
    return "\r\n".join([
        "From: Someone <someone@example.org>",
        f"Subject: {subject}",
        f"Authentication-Results: {PASS_AUTH}",
        "Content-Type: text/plain; charset=utf-8",
        "",
        body,
        "",
    ]).encode()


# --- what it must not do ----------------------------------------------------

def test_no_family_is_about_grammar_or_spelling():
    """That signal has stopped working: AI writes clean corporate prose, so bad
    English indicates a low-effort campaign and good English indicates nothing."""
    names = " ".join(language.ALL_FAMILIES).lower()
    for word in ("grammar", "spelling", "typo", "misspell", "broken english",
                 "poor english"):
        assert word not in names
    source = (TOOL_ROOT / "nepcti" / "language.py").read_text(encoding="utf-8")
    assert "No grammar or spelling check" in source


def test_the_action_is_capped_at_alert():
    for written in ("block", "alert", "monitor", "allow"):
        assert language.capped_action(written) != "block"
    assert language.capped_action("block") == language.MAX_LANGUAGE_ACTION


def test_the_shipped_policy_sets_it_to_monitor_everywhere():
    data = json.loads((TOOL_ROOT / "config" / "policy.json").read_text(encoding="utf-8"))
    for name, profile in data["asset_classes"].items():
        assert profile["rules"][language.LANGUAGE_RULE] == "monitor", name


def test_the_score_is_a_count_and_not_a_probability():
    found = language.scan(LURE)
    value = language.score(found)
    assert isinstance(value, int)
    assert value == len(found)


# --- what it does ------------------------------------------------------------

def test_a_realistic_lure_fires_several_families():
    found = language.scan(LURE)
    assert "urgency and deadlines" in found
    assert "threat to the account" in found
    assert "asking for credentials" in found
    assert "asking for a one-time code" in found
    assert "know your customer and verification" in found
    assert "borrowed authority" in found
    assert "moving to another channel" in found
    assert "pressure to keep quiet" in found


def test_an_ordinary_bank_message_fires_nothing():
    assert language.scan(ORDINARY) == {}
    assert language.summarise({}) == ""


def test_a_payment_redirection_is_its_own_family():
    found = language.scan(
        "Please note our change of bank details. Remit to the new account "
        "number on the revised invoice."
    )
    assert "changing where money goes" in found


def test_a_phrase_split_across_a_line_break_still_matches():
    found = language.scan("your account has been\r\n   blocked today")
    assert "threat to the account" in found


def test_control_characters_do_not_hide_a_phrase():
    found = language.scan("account has been\x00 blocked")
    assert "threat to the account" in found


def test_short_phrases_do_not_match_inside_ordinary_words():
    for text in ("the photo was cropped", "a dialect of Nepali",
                 "chitosan is a polymer", "the paisley pattern"):
        found = language.scan(text)
        assert "asking for a one-time code" not in found
        assert "romanised nepali wording" not in found


def test_scanning_is_bounded_and_never_raises():
    for text in ("x" * 500_000, "", None, "\x00" * 100, "urgent " * 50_000):
        assert isinstance(language.scan(text), dict)


# --- the Nepali provision ---------------------------------------------------

def test_romanised_nepali_is_reported_as_a_provision_not_a_finding():
    """Nothing in this research observed a Nepali-language lure, and the report
    has to say so rather than let a reader infer one."""
    found = language.scan("Turant tapaiko bank khata bandh hunchha")
    assert "romanised nepali wording" in found
    sentence = language.summarise(found)
    assert "never observed" in sentence
    assert "provision rather than a known pattern" in sentence


def test_the_nepali_families_are_kept_separate_in_the_source():
    assert set(language.NEPALI_FAMILIES) & set(language.ALL_FAMILIES)
    assert not set(language.NEPALI_FAMILIES) & set(language.FAMILIES)


# --- in a whole message -----------------------------------------------------

@pytest.mark.parametrize("text,phrase", [
    ("chitosan is a polymer", "chito"),
    ("the photo was cropped", "otp"),
    ("a kyoto restaurant", "kyc"),
    ("the bandhani fabric", "bandh"),
    ("rakamakafi village", "rakam"),
    ("paisley and aajanta", "paisa"),
])
def test_a_word_is_never_matched_inside_a_longer_word(text, phrase):
    """Length was the wrong test: a short word and a long word are both words,
    and "chito" was matching "chitosan"."""
    found = language.scan(text)
    assert phrase not in [p for matches in found.values() for p in matches], found


@pytest.mark.parametrize("text", [
    "Your account has been blocked.",
    "(urgent) please read",
    "KYC: complete it today",
    "share the code, please",
])
def test_punctuation_around_a_phrase_does_not_hide_it(text):
    assert language.scan(text)
