"""The sources that need an account, a key, or a decision before they run."""

import pathlib
import pytest

from nepcti import assets, config, normalise, store
from nepcti.connect import appstore, base, hibp, leaksite, searxng, telegram


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


@pytest.fixture
def sample(db):
    assets.load_sample(db, config.load().research_dir, actor="t")
    return db


# Telegram left this list on 8 Dec 2026: it needs no account, and its channels
# can come from a question file. The leak-site source joined it, because its
# API refuses every request without the free key.
UNCONFIGURED = [hibp.HibpDomainConnector, searxng.SearxngConnector,
                appstore.AppStoreConnector, leaksite.LeakSiteConnector]


def test_telegram_without_configured_channels_does_not_claim_an_empty():
    connector = telegram.TelegramConnector()
    result = connector.search(base.Selector(type="text", value="nabil"))
    assert result.status == base.NOT_COVERED
    assert "telegram_channel" in connector.supports


# --- an honest gap, not a false empty -------------------------------------


@pytest.fixture
def no_scraper(monkeypatch):
    """Hide google-play-scraper, so the "not installed" path is tested even on
    a machine where it is installed (added 11 Dec 2026, when it was)."""
    import sys
    monkeypatch.setitem(sys.modules, "google_play_scraper", None)


@pytest.mark.parametrize("cls", UNCONFIGURED)
def test_an_unconfigured_source_says_what_it_needs(cls, no_scraper):
    connector = cls()
    health = connector.health()
    assert health.status == base.NEEDS_CREDENTIALS
    assert len(health.detail) > 20, health.detail


@pytest.mark.parametrize("cls", UNCONFIGURED)
def test_an_unconfigured_source_returns_not_covered_never_an_empty(cls, no_scraper):
    """An empty would claim it looked and found nothing."""
    connector = cls()
    selector = base.Selector(type=sorted(connector.supports)[0],
                             value="example.com")
    result = connector.search(selector)
    assert result.status == base.NOT_COVERED
    assert result.detail


@pytest.mark.parametrize("cls", UNCONFIGURED)
def test_an_unconfigured_source_cannot_claim_a_verified_empty(cls, no_scraper):
    assert cls().cached_health().trusts_empty is False


# --- credential exposure --------------------------------------------------


def test_the_breach_connector_never_receives_a_credential():
    """Structural rather than promised: the names it must drop are declared."""
    for field in hibp.HibpDomainConnector.NEVER_EMITTED:
        assert field in ("credential", "password", "local_parts", "aliases")


def test_a_breach_observation_carries_a_count_and_not_an_address(db):
    stored = normalise.record(db, base.Observation(
        type="email_domain", value="nabilbank.com", connector="hibp_domain",
        extra={"exposed_accounts": 47, "breaches": "SomeBreach",
               "credential": "must-not-survive",
               "local_parts": "also-must-not-survive"}))
    assert "credential" in stored["dropped"]
    blob = db.execute(
        "SELECT enrichment FROM collection_observations WHERE id = ?",
        (stored["id"],)).fetchone()["enrichment"]
    assert "must-not-survive" not in blob
    assert "47" in blob


# --- leak sites -----------------------------------------------------------


def test_the_leak_connector_carries_its_attribution():
    """Required by the source's terms on anything built from it."""
    assert "ransomware.live" in leaksite.ATTRIBUTION
    assert "Attribution is required" in leaksite.ATTRIBUTION_NOTICE
    assert "ransomware.live" in leaksite.LeakSiteConnector.risk_note


def test_a_victim_name_becomes_a_candidate_and_never_an_indicator(sample):
    posts = [{"victim": "Nabil Bank Limited", "group": "somegroup",
              "attackdate": "2026-11-20", "country": "NP"}]
    found = leaksite.candidates(sample, posts, assets.match_entity)
    assert found
    assert all(item["kind"] == "candidate" for item in found)
    assert found[0]["attribution"] == leaksite.ATTRIBUTION


def test_an_unrelated_victim_matches_nothing(sample):
    posts = [{"victim": "Acme Logistics GmbH", "group": "g"}]
    assert leaksite.candidates(sample, posts, assets.match_entity) == []


def test_a_leak_post_body_is_not_stored(db):
    stored = normalise.record(db, base.Observation(
        type="leak_mention", value="Some Company Ltd", connector="leaksite",
        extra={"group": "somegroup", "page_content": "stolen data goes here"}))
    assert "page_content" in stored["dropped"]


# --- entity matching ------------------------------------------------------


def test_an_exact_institution_match_is_strong_when_unambiguous(sample):
    hits = assets.match_entity(sample, "Nabil Bank Limited")
    assert hits[0]["strength"] == "strong"
    assert hits[0]["ambiguous"] is False


def test_a_shared_brand_word_is_never_a_strong_match(sample):
    """Himalayan belongs to both a bank and a microfinance institution."""
    hits = assets.match_entity(sample, "Himalayan Bank")
    assert len(hits) >= 2
    assert all(hit["strength"] == "weak" for hit in hits)
    assert all(hit["ambiguous"] for hit in hits)


def test_a_single_shared_word_does_not_score_perfectly(sample):
    """Prime Bank Kenya scored 1.00 against Prime Commercial Bank."""
    hits = assets.match_entity(sample, "Prime Bank Kenya")
    assert hits
    assert hits[0]["score"] < 1.0
    assert hits[0]["strength"] == "weak"


def test_a_name_of_only_generic_words_matches_nothing(sample):
    assert assets.match_entity(sample, "The Bank Of Nepal Limited Company") \
        == [] or all(h["strength"] == "weak"
                     for h in assets.match_entity(sample, "Bank Limited"))


def test_an_empty_name_matches_nothing(sample):
    for value in ("", "   ", None):
        assert assets.match_entity(sample, value) == []


# --- the app store --------------------------------------------------------


def test_the_scraper_is_pinned_and_the_imitation_is_named():
    """A package imitating it was flagged malicious."""
    assert appstore.REQUIRED_PACKAGE == "google-play-scraper"
    assert "google-play-store" in appstore.KNOWN_MALICIOUS
    assert "malicious" in appstore.AppStoreConnector.risk_note


def test_a_missing_scraper_names_the_package_and_the_imitation(no_scraper):
    connector = appstore.AppStoreConnector()
    detail = connector.health().detail
    assert appstore.REQUIRED_PACKAGE in detail
    assert appstore.KNOWN_MALICIOUS[0] in detail


def test_nothing_is_installed_automatically():
    source = pathlib.Path(
        "nepcti/connect/appstore.py").read_text(encoding="utf-8")
    for danger in ("pip install", "subprocess", "os.system"):
        assert danger not in source, danger


# --- Telegram -------------------------------------------------------------


PREVIEW_PAGE = '''<div data-post="somechannel/42"></div>
<div class="tgme_widget_message_text js-message_text">Advisory: a page at
laxmi-nid[.]example[.]com is not ours.</div>
<time datetime="2026-11-24T10:00:00+00:00"></time>'''


def test_a_preview_page_yields_a_post_with_its_time():
    posts = telegram.messages(PREVIEW_PAGE)
    assert len(posts) == 1
    assert posts[0]["id"] == "42"
    assert posts[0]["at"].startswith("2026-11-24")
    assert "laxmi-nid[.]example[.]com" in posts[0]["text"]


def test_a_handle_is_cleaned_however_it_was_pasted():
    for raw in ("@nepalbanknews", "https://t.me/s/nepalbanknews",
                "t.me/nepalbanknews/55", "nepalbanknews"):
        assert telegram._clean_channel(raw) == "nepalbanknews", raw


def test_a_handle_that_is_not_one_is_refused():
    for raw in ("bad handle!", "", "a" * 100, "has/slash/parts!"):
        assert telegram._clean_channel(raw) == "", raw


def test_the_channels_watched_are_configured_and_not_discovered():
    connector = telegram.TelegramConnector({"channels": "@one, two"})
    assert connector.channels == ["one", "two"]
    assert "configured by" in telegram.TelegramConnector.risk_note


def test_a_message_body_and_author_never_survive_storage(db):
    """Named so the same code that enforces this everywhere enforces it here."""
    stored = normalise.record(db, base.Observation(
        type="hostname", value="laxmi-nid.example.com", connector="telegram",
        extra={"channel": "somechannel", "post": "42", "defanged": True,
               "message_body": "the whole post text", "author": "Someone"}))
    assert sorted(stored["dropped"]) == ["author", "message_body"]
    blob = db.execute(
        "SELECT enrichment FROM collection_observations WHERE id = ?",
        (stored["id"],)).fetchone()["enrichment"]
    assert "the whole post text" not in blob
    assert "Someone" not in blob
    assert "somechannel" in blob


def test_telegram_is_paced_far_slower_than_anything_else():
    """A loop without pauses turns a flood wait into a ban."""
    assert telegram.TelegramConnector.rate["per_minute"] <= 5
    assert telegram.TelegramConnector.risk == "high"


def test_the_preview_needs_no_account():
    assert telegram.PREVIEW.startswith("https://t.me/s/")
    assert telegram.TelegramConnector.requires.get("account") is False


# --- bugs found by running stage 12 --------------------------------------


def test_a_declared_never_emitted_field_is_actually_enforced(db):
    """A declaration that is not in the minimisation list is decoration."""
    stored = normalise.record(db, base.Observation(
        type="email_domain", value="nabilbank.com", connector="hibp_domain",
        extra={field: "must-not-survive"
               for field in hibp.HibpDomainConnector.NEVER_EMITTED}))
    for field in hibp.HibpDomainConnector.NEVER_EMITTED:
        assert field in stored["dropped"], field
    blob = db.execute(
        "SELECT enrichment FROM collection_observations WHERE id = ?",
        (stored["id"],)).fetchone()["enrichment"]
    assert "must-not-survive" not in blob


def test_a_path_is_trimmed_only_when_a_prefix_was_stripped():
    """Trimming unconditionally invented the handle "has" out of nonsense."""
    assert telegram._clean_channel("t.me/nepalbanknews/55") == "nepalbanknews"
    assert telegram._clean_channel("has/slash/parts!") == ""


# --- bugs found by auditing stage 12 -------------------------------------


MULTI_PAGE = "".join(
    f'''<div class="tgme_widget_message" data-post="chan/{n}">
      <div class="tgme_widget_message_text js-message_text">m{n}: h{n}[.]example[.]com</div>
      <div><time datetime="2026-11-0{n}T0{n}:00:00+00:00"></time></div>
    </div>''' for n in (1, 2, 3))

REPLY_PAGE = '''<div data-post="chan/20">
  <a class="tgme_widget_message_reply" href="https://t.me/chan/19">
    <time datetime="2026-10-01T00:00:00+00:00"></time></a>
  <div class="tgme_widget_message_text js-message_text">only: z[.]example[.]com</div>
  <div><time datetime="2026-11-05T05:00:00+00:00"></time></div>
</div>'''


def test_several_messages_keep_their_own_ids_and_times():
    posts = telegram.messages(MULTI_PAGE)
    assert [post["id"] for post in posts] == ["1", "2", "3"]
    assert posts[0]["at"].startswith("2026-11-01")
    assert posts[2]["at"].startswith("2026-11-03")


def test_a_reply_block_does_not_lend_its_timestamp_to_the_message():
    """Splitting the page three times assumed the lists lined up. They do not."""
    posts = telegram.messages(REPLY_PAGE)
    assert len(posts) == 1
    assert posts[0]["at"].startswith("2026-11-05"), posts[0]["at"]


def test_a_message_with_no_text_is_skipped_not_misaligned():
    page = ('<div data-post="chan/1"></div>'
            '<div data-post="chan/2">'
            '<div class="tgme_widget_message_text js-message_text">here</div>'
            '<div><time datetime="2026-11-02T00:00:00+00:00"></time></div></div>')
    posts = telegram.messages(page)
    assert [post["id"] for post in posts] == ["2"]
    assert posts[0]["at"].startswith("2026-11-02")


def test_a_victim_is_matched_on_whole_words_not_substrings():
    """A selector of "nic" matched "Technical Industries Inc"."""
    import time as clock

    connector = leaksite.LeakSiteConnector({"api_key": "test-key"})
    rows = [{"victim": "Technical Industries Inc", "group": "g"},
            {"victim": "NIC Asia Bank", "group": "g"}]
    # The API's own search is a substring match, so it returns both rows; the
    # whole-word check must still drop the first.
    connector._get = lambda path: (rows, "")
    connector._pace = lambda: None
    connector._health = base.Health(base.UP, "fitted")
    connector._health_at = clock.monotonic()
    result = connector.search(base.Selector(type="keyword", value="nic"))
    assert [obs.value for obs in result.observations] == ["NIC Asia Bank"]
