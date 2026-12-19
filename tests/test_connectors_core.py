"""The four connectors that port the research arm into the new framework."""

import pathlib
import pytest

from nepcti import config, store
from nepcti.connect import archive, base, nrd, openphish, urlscan


# The real research run is not published, so without it the same checks run on
# tests/fixtures/sample_research, which is made up (see its make_samples.py).
REAL = pathlib.Path(config.load().research_dir)
IS_REAL = (REAL / "automated_arm_out" / "candidates_enriched.csv").is_file()
DATASET = REAL if IS_REAL else (
    pathlib.Path(__file__).parent / "fixtures" / "sample_research")
EXPECTED = {
    "candidates": "578", "labelled": 191, "keyword": "laxmisunrise",
    "host": "laxmisunrise-nid-sample.vercel.app", "first_seen": "2026-10-12",
    "labels": {"phishing": 3, "brand_abuse": 6, "suspicious": 2,
               "phishing_other_target": 1},
    "verified_empty": 175, "urlscan_ok": 196,
} if IS_REAL else {
    "candidates": "6", "labelled": 5, "keyword": "samplebank",
    "host": "samplebank-kyc.example", "first_seen": "2026-01-05",
    "labels": {"phishing": 1, "brand_abuse": 1, "suspicious": 1},
    "verified_empty": 1, "urlscan_ok": 3,
}


@pytest.fixture
def replay():
    return archive.ArchiveConnector({"research_dir": DATASET})


# --- the archive: the replay that keeps the evaluation honest ------------


def test_the_research_run_is_readable_as_a_source(replay):
    health = replay.health()
    assert health.status == base.UP
    assert health.detail.startswith(EXPECTED["candidates"] + " candidates")


def test_the_labels_come_from_the_sheet_that_holds_them(replay):
    """candidates_enriched.csv has a label column and all 578 are blank."""
    labels = replay.labels()
    assert len(labels) == EXPECTED["labelled"]
    counts = {}
    for entry in labels.values():
        counts[entry["label"]] = counts.get(entry["label"], 0) + 1
    for label, number in EXPECTED["labels"].items():
        assert counts[label] == number, label


def test_a_replayed_candidate_carries_its_label(replay):
    result = replay.search(base.Selector(type="keyword", value=EXPECTED["keyword"]))
    assert result.status == base.OK
    assert result.observations[0].value == EXPECTED["host"]
    assert result.observations[0].extra["label"] == "phishing"


def test_a_replay_keeps_the_original_date_not_todays(replay):
    """A replay stamping everything with now would reset time to detection."""
    result = replay.search(base.Selector(type="keyword", value=EXPECTED["keyword"]))
    assert result.observations[0].first_seen.startswith(EXPECTED["first_seen"])


def test_the_original_query_outcomes_are_reported_not_flattened(replay):
    """The run had 175 verified empties and one outright failure."""
    tally = replay.statuses()
    assert "crtsh_api" in tally
    assert tally["crtsh_api"].get("ok_zero_canary_verif") == EXPECTED["verified_empty"]
    assert any("error" in status for status in tally["crtsh_api"])
    assert tally["urlscan"]["ok"] == EXPECTED["urlscan_ok"]


def test_a_keyword_matches_on_a_label_boundary_not_a_substring(replay):
    result = replay.search(base.Selector(type="keyword", value="sewa"))
    hosts = [obs.value for obs in result.observations]
    assert "esewa99.example.com" not in hosts, hosts


def test_a_selector_nothing_matches_is_a_verified_empty(replay):
    """A file on disk cannot be overloaded, so its emptiness is real."""
    result = replay.search(base.Selector(type="keyword",
                                         value="nothinglikethis"))
    assert result.status == base.EMPTY_VERIFIED


def test_the_replay_needs_no_network():
    assert archive.ArchiveConnector.requires.get("network") is False


def test_a_query_string_in_a_replayed_url_is_dropped(db=None):
    """21 of the 578 collected URLs kept one, which the thesis reports."""
    assert archive._query_of("https://a.example.com/x?token=secret") == \
        "token=secret"
    assert archive._query_of("https://a.example.com/x") == ""


def test_a_missing_dataset_is_not_covered_rather_than_empty(tmp_path):
    connector = archive.ArchiveConnector({"research_dir": str(tmp_path)})
    assert connector.health().status == base.NEEDS_CREDENTIALS
    result = connector.search(base.Selector(type="keyword", value="esewa"))
    assert result.status == base.NOT_COVERED


# --- newly registered domains -------------------------------------------


def test_a_np_selector_is_told_the_feed_cannot_cover_it():
    """A silence here would read as safety to a Nepali institution."""
    connector = nrd.NrdConnector({"feed_url": "https://example.invalid/feed"})
    result = connector.search(base.Selector(type="domain",
                                            value="nabilbank.com.np"))
    assert result.status == base.NOT_COVERED
    assert "gTLD" in result.detail


def test_other_south_asian_cctlds_are_also_uncovered():
    connector = nrd.NrdConnector({"feed_url": "https://example.invalid/feed"})
    for suffix in ("pk", "bd", "lk"):
        result = connector.search(base.Selector(type="domain",
                                                value=f"a.example.{suffix}"))
        assert result.status == base.NOT_COVERED, suffix


def test_an_unconfigured_feed_says_so_for_a_gtld():
    connector = nrd.NrdConnector()
    assert connector.health().status == base.NEEDS_CREDENTIALS
    result = connector.search(base.Selector(type="domain",
                                            value="nabilbank.com"))
    assert result.status == base.NOT_COVERED


def test_a_plain_daily_list_is_parsed_and_validated():
    raw = b"good.example.com\n# a comment\n\nbad name\nalso-good.example.net\n"
    assert nrd.parse_feed(raw) == ["good.example.com", "also-good.example.net"]


def test_a_zipped_daily_list_is_parsed(tmp_path):
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("domain-names.txt", "a.example.com\nb.example.com\n")
    assert nrd.parse_feed(buffer.getvalue()) == ["a.example.com",
                                                 "b.example.com"]


def test_a_feed_line_with_a_hidden_character_is_refused_not_cleaned():
    assert nrd.parse_feed(b"\x07evil.example.com\ngood.example.com\n") == \
        ["good.example.com"]


def test_a_keyword_matches_whole_labels_at_feed_scale():
    """Substrings over 196 keywords produced 2,348 raw candidates once."""
    assert nrd._matches("nabil-login.example.com", "nabil", "keyword") is True
    assert nrd._matches("unnabilable.example.com", "nabil", "keyword") is False


def test_a_local_file_can_stand_in_for_the_feed(tmp_path):
    path = tmp_path / "today.txt"
    path.write_text("nabil-kyc.example.com\n" + "\n".join(
        f"filler{i}.example.com" for i in range(1500)))
    connector = nrd.NrdConnector({"local_file": str(path)})
    assert connector.health().status == base.UP
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    assert [obs.value for obs in result.observations] == \
        ["nabil-kyc.example.com"]


def test_a_suspiciously_small_list_is_not_believed(tmp_path):
    """Tens of thousands of names are registered every day."""
    path = tmp_path / "today.txt"
    path.write_text("a.example.com\nb.example.com\n")
    connector = nrd.NrdConnector({"local_file": str(path)})
    health = connector.health()
    assert health.status == base.DOWN
    assert "too few to be a real day" in health.detail


def test_a_name_from_the_feed_is_dated_today(tmp_path):
    import datetime as dt

    path = tmp_path / "today.txt"
    path.write_text("nabil-kyc.example.com\n" + "\n".join(
        f"filler{i}.example.com" for i in range(1500)))
    connector = nrd.NrdConnector({"local_file": str(path)})
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    assert result.observations[0].first_seen.startswith(today)
    assert result.observations[0].extra["registration_source"] == "nrd"


# --- OpenPhish, kept for the negative result ----------------------------


def test_hostnames_are_taken_out_of_a_url_list():
    raw = (b"https://a.example.com/login?token=secret\n"
           b"http://user@b.example.net:8080/x\n# comment\n")
    assert sorted(openphish.parse_feed(raw)) == ["a.example.com",
                                                 "b.example.net"]


def test_a_query_string_never_survives_the_feed_parse():
    parsed = openphish.parse_feed(b"https://a.example.com/x?victim=someone\n")
    assert "someone" not in str(parsed)


def test_a_feed_entry_with_a_hidden_character_is_refused():
    assert openphish.parse_feed(b"https://\x07evil.example.com/x\n") == {}


def test_a_keyword_matches_whole_labels():
    assert openphish._matches("nabil-login.example.com", "nabil",
                              "keyword") is True
    assert openphish._matches("unnabilable.example.com", "nabil",
                              "keyword") is False


# --- urlscan -------------------------------------------------------------


def test_a_keyword_search_uses_a_trailing_wildcard_without_a_key():
    """The free tier refuses leading wildcards outright, with an http 403."""
    connector = urlscan.UrlscanConnector()
    query = connector._query_for(base.Selector(type="keyword",
                                               value="laxmisunrise"))
    assert query.startswith("page.domain:laxmisunrise*")
    assert "*laxmisunrise" not in query.split(":", 1)[1][:1]


def test_a_key_restores_the_wider_search_the_research_used():
    connector = urlscan.UrlscanConnector({"api_key": "x"})
    query = connector._query_for(base.Selector(type="keyword",
                                               value="laxmisunrise"))
    assert query.startswith("task.url:*laxmisunrise*")


def test_a_domain_search_is_exact_and_needs_no_wildcard():
    connector = urlscan.UrlscanConnector()
    assert connector._query_for(
        base.Selector(type="domain", value="esewa.com.np")) == \
        "page.domain:esewa.com.np"


def test_nothing_is_ever_submitted_to_urlscan():
    source = pathlib.Path(
        "nepcti/connect/urlscan.py").read_text(encoding="utf-8")
    assert "api/v1/scan" not in source
    assert "nothing is ever submitted" in urlscan.UrlscanConnector.risk_note


def test_a_keyword_search_that_finds_nothing_is_not_a_clean_zero():
    """It answered, but it was asked less than the research asked."""
    connector = urlscan.UrlscanConnector()
    connector._fetch = lambda query, offset_after="": ([], "")
    connector._health = base.Health(base.UP, "fitted")
    import time as clock
    connector._health_at = clock.monotonic()
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    assert result.status == base.EMPTY_UNVERIFIED
    assert "leading wildcards" in result.detail


def test_a_domain_search_that_finds_nothing_is_a_clean_zero():
    import time as clock

    connector = urlscan.UrlscanConnector()
    connector._fetch = lambda query, offset_after="": ([], "")
    connector._health = base.Health(base.UP, "fitted")
    connector._health_at = clock.monotonic()
    result = connector.search(base.Selector(type="domain",
                                            value="a.example.com"))
    assert result.status == base.EMPTY_VERIFIED


# --- two commands at once, which is how an operator actually works -------


def test_a_fresh_database_uses_a_journal_that_allows_a_concurrent_reader(tmp_path):
    conn = store.init_db(tmp_path / "f.db")
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    conn.close()
    assert mode == "wal"


def test_a_connection_waits_for_a_writer_rather_than_failing(tmp_path):
    """A collection run holds the database for minutes. The console, or a
    second command, must not die with "database is locked"."""
    path = tmp_path / "busy.db"
    holder = store.init_db(path)
    assert holder.execute("PRAGMA busy_timeout").fetchone()[0] >= 5000

    second = store.connect(path)
    assert second.execute("PRAGMA busy_timeout").fetchone()[0] >= 5000
    holder.close()
    second.close()


def test_a_second_command_can_write_while_a_first_holds_the_database(tmp_path):
    from nepcti import normalise
    from nepcti.connect import base

    path = tmp_path / "shared.db"
    first = store.init_db(path)
    normalise.record(first, base.Observation(
        type="hostname", value="a.example.com", connector="one"))
    first.commit()

    second = store.connect(path)
    normalise.record(second, base.Observation(
        type="hostname", value="b.example.com", connector="two"))
    second.commit()

    rows = {row["canonical"] for row in first.execute(
        "SELECT canonical FROM collection_observations")}
    first.close()
    second.close()
    assert rows == {"a.example.com", "b.example.com"}
