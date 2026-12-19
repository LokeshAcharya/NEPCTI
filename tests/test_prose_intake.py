"""The analyst-assisted path: what a person brings in from a closed platform.

Facebook, Instagram, WhatsApp and TikTok refuse automated collection, and a
credential for them belongs to a person rather than to a tool. So an analyst
looks with their own eyes and hands over what they saw. These tests hold the
three properties that makes that honest: no credential is read, no date is
invented, and the page body is not stored.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nepcti import store as engine_store
from nepcti.prose import intake, source
from nepcti.prose import store as prose_store
from nepcti.prose.gate import Gate

ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "prose_assets.json")


@pytest.fixture
def gate():
    return Gate(ASSETS)


@pytest.fixture
def prose_conn(tmp_path):
    conn = engine_store.init_db(str(tmp_path / "t.db"))
    prose_store.init_schema(conn)
    yield conn
    conn.close()


def test_a_saved_page_gives_its_text_without_its_code(tmp_path):
    page = tmp_path / "post.html"
    page.write_text(
        "<html><head><title>ignored</title>"
        "<script>var token='secret'</script></head>"
        "<body><p>Nabil Bank KYC update</p>"
        "<a href='http://nabil-kyc.example/login'>verify</a>"
        "<style>p{color:red}</style></body></html>")
    read = intake.read_file(str(page))
    assert read["outcome"] == source.OK
    assert "Nabil Bank KYC update" in read["text"]
    assert "http://nabil-kyc.example/login" in read["text"], "a link target is evidence"
    assert "secret" not in read["text"], "script contents are code, not text"
    assert "color:red" not in read["text"]


def test_a_har_never_reads_a_request_header(tmp_path):
    """A HAR recorded while signed in carries the analyst's own session
    cookie and bearer token. The safe way not to store a credential is not to
    read it, so request headers are not parsed at all."""
    har = {"log": {"entries": [{
        "request": {"headers": [
            {"name": "Cookie", "value": "sessionid=ANALYST-SESSION-SECRET"},
            {"name": "Authorization", "value": "Bearer ANALYST-TOKEN-SECRET"}]},
        "response": {"content": {"mimeType": "application/json",
                                 "text": '{"post": "visit nabil-kyc.example"}'}},
    }]}}
    path = tmp_path / "session.har"
    path.write_text(json.dumps(har))
    read = intake.read_file(str(path))
    assert read["outcome"] == source.OK
    assert "nabil-kyc.example" in read["text"]
    assert "ANALYST-SESSION-SECRET" not in read["text"]
    assert "ANALYST-TOKEN-SECRET" not in read["text"]


def test_a_har_skips_bodies_that_are_not_text(tmp_path):
    har = {"log": {"entries": [
        {"response": {"content": {"mimeType": "image/jpeg", "text": "JPEGBYTES"}}},
        {"response": {"content": {"mimeType": "application/json",
                                  "text": '{"a": "kyc.example"}'}}},
    ]}}
    path = tmp_path / "s.har"
    path.write_text(json.dumps(har))
    read = intake.read_file(str(path))
    assert "kyc.example" in read["text"] and "JPEGBYTES" not in read["text"]
    assert "1 skipped" in read["detail"], read["detail"]


def test_a_file_type_this_tool_does_not_read_says_so(tmp_path):
    path = tmp_path / "video.mp4"
    path.write_bytes(b"\x00\x01binary")
    read = intake.read_file(str(path))
    assert read["outcome"] == source.NOT_COVERED
    assert ".mp4" in read["detail"]


def test_a_page_with_no_readable_text_is_a_verified_empty(tmp_path):
    path = tmp_path / "empty.html"
    path.write_text("<html><body><script>only()</script></body></html>")
    read = intake.read_file(str(path))
    assert read["outcome"] == source.EMPTY_VERIFIED, read
    assert read["sha256"]


def test_a_missing_file_is_a_failure(tmp_path):
    assert intake.read_file(str(tmp_path / "nope.html"))["outcome"] == source.FAILED


def test_the_analyst_has_to_name_the_platform(prose_conn, tmp_path, gate):
    path = tmp_path / "p.html"
    path.write_text("<p>nabil-kyc.example</p>")
    result = intake.submit(prose_conn, str(path), "", gate)
    assert result["outcome"] == source.FAILED
    assert "which platform" in result["detail"]


def test_a_submission_runs_the_ordinary_pipeline_and_records_its_hash(
        prose_conn, tmp_path, gate):
    path = tmp_path / "fb.html"
    path.write_text("<body><p>Nabil Bank KYC verify at "
                    "nabil-kyc-verify.example now</p></body>")
    result = intake.submit(prose_conn, str(path), "Facebook", gate)
    assert result["outcome"] == source.OK
    assert result["analysis"], "the handed-over text goes through the pipeline"
    rows = intake.history(prose_conn)
    assert len(rows) == 1
    assert rows[0]["platform"] == "facebook"
    assert len(rows[0]["sha256"]) == 64
    assert rows[0]["path"] == "fb.html", "the basename, not the analyst's filesystem"


def test_the_page_body_is_not_stored(prose_conn, tmp_path, gate):
    """It would put somebody's name, photograph or phone number into a table
    with no column for it and no retention rule covering it."""
    secret = "Ram Bahadur 9801234567 lives in Lalitpur"
    path = tmp_path / "timeline.html"
    path.write_text(f"<body><p>{secret}</p><p>kyc-nabil.example</p></body>")
    intake.submit(prose_conn, str(path), "facebook", gate)
    columns = [row[1] for row in prose_conn.execute("PRAGMA table_info(prose_intake)")]
    assert "text" not in columns and "body" not in columns
    dump = "".join(str(dict(r)) for r in prose_conn.execute("SELECT * FROM prose_intake"))
    assert "9801234567" not in dump and "Ram Bahadur" not in dump


def test_an_undated_submission_stays_undated(prose_conn, tmp_path, gate):
    """A saved page proves an analyst saw something, which is a different fact
    from when it was published. Nothing here guesses the second one."""
    path = tmp_path / "x.html"
    path.write_text("<p>kyc.example</p>")
    result = intake.submit(prose_conn, str(path), "instagram", gate)
    assert result["dated"] is False and result["published_at"] == ""
    assert intake.history(prose_conn)[0]["published_at"] is None


def test_a_date_the_analyst_states_is_kept(prose_conn, tmp_path, gate):
    path = tmp_path / "y.html"
    path.write_text("<p>kyc.example</p>")
    result = intake.submit(prose_conn, str(path), "tiktok", gate,
                           published_at="2026-11-28T10:00:00+00:00",
                           note="seen in a customer complaint")
    assert result["dated"] is True
    row = intake.history(prose_conn)[0]
    assert row["published_at"] == "2026-11-28T10:00:00+00:00"
    assert row["note"] == "seen in a customer complaint"


def test_the_same_file_submitted_twice_is_one_row(prose_conn, tmp_path, gate):
    path = tmp_path / "z.html"
    path.write_text("<p>kyc.example</p>")
    intake.submit(prose_conn, str(path), "facebook", gate)
    intake.submit(prose_conn, str(path), "facebook", gate)
    assert len(intake.history(prose_conn)) == 1


def test_an_enormous_file_is_refused_rather_than_read(tmp_path, monkeypatch):
    monkeypatch.setattr(intake, "MAX_BYTES", 512)
    path = tmp_path / "huge.html"
    path.write_text("<p>" + "x" * 2000 + "</p>")
    read = intake.read_file(str(path))
    assert read["outcome"] == source.FAILED and "over the" in read["detail"]


def test_extracted_text_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(intake, "MAX_TEXT", 100)
    path = tmp_path / "long.html"
    path.write_text("<body>" + "<p>kyc.example is a long line</p>" * 200 + "</body>")
    assert len(intake.read_file(str(path))["text"]) <= 100


def test_a_resubmitted_file_does_not_corroborate_itself(prose_conn, tmp_path, gate):
    """An analyst re-sending the same file would otherwise look like a second
    independent sighting, which is the one thing corroboration must not mean."""
    path = tmp_path / "again.html"
    path.write_text("<p>Nabil Bank KYC at kyc-nabil-verify.example</p>")
    first = intake.submit(prose_conn, str(path), "facebook", gate)
    second = intake.submit(prose_conn, str(path), "facebook", gate)
    assert first["already_seen"] is False and second["already_seen"] is True
    assert second["item_id"] == first["item_id"]
    assert second["analysis"] is None, "nothing is reprocessed"
    items = prose_conn.execute(
        "SELECT count(*) FROM prose_items WHERE source LIKE 'analyst_%'").fetchone()[0]
    assert items == 1


def test_a_saved_page_has_no_source_clock(prose_conn, tmp_path, gate):
    """The platform never told us when it noticed anything, and the file's own
    timestamp is the analyst's filesystem. So that clock stays empty rather
    than being filled with something that looks like it."""
    path = tmp_path / "clock.html"
    path.write_text("<p>kyc-clock.example</p>")
    result = intake.submit(prose_conn, str(path), "whatsapp", gate)
    row = prose_conn.execute(
        "SELECT source_seen_at, ingested_at, published_at FROM prose_items"
        " WHERE id = ?", (result["item_id"],)).fetchone()
    assert row["source_seen_at"] is None
    assert row["ingested_at"], "our own clock is always known"
    assert row["published_at"] is None


def test_an_analyst_handover_is_graded_for_the_right_reason():
    """The grade was already F, by falling through to "source not known to
    this tool". That reason is wrong: the source is known, and it is the post's
    author who is not. Reliability grades who the information came from, so it
    stays at F, and what the analyst's work changes is credibility."""
    from nepcti.prose import claims

    graded = claims.grade("analyst_facebook", has_indicator=True,
                          strength="strong")
    assert graded["reliability"] == "F"
    assert "vouch for having seen it" in graded["source_reason"]
    assert "not known to this tool" not in graded["source_reason"]
    # The ladder still works: a specific indicator earns credibility that a
    # vague mention does not, whoever handed it over. A lower number is more
    # credible on this scale, so the specific claim must sit below the vague
    # one rather than above it.
    vague = claims.grade("analyst_facebook", has_indicator=False,
                         strength="none")
    assert graded["credibility"] < vague["credibility"], (graded, vague)


def test_a_base64_har_body_is_decoded_before_it_is_read(tmp_path):
    """Both Chrome and Firefox set `content.encoding` to base64 for some
    response bodies. Measured before this branch existed: the body was read as
    literal base64, so the hostname inside it was lost and the base64 string
    itself was handed to the extractor as if it were prose."""
    import base64

    payload = json.dumps({"post": "visit nabil-kyc.example now"})
    har = {"log": {"entries": [{"response": {"content": {
        "mimeType": "application/json", "encoding": "base64",
        "text": base64.b64encode(payload.encode()).decode()}}}]}}
    path = tmp_path / "encoded.har"
    path.write_text(json.dumps(har))
    read = intake.read_file(str(path))
    assert read["outcome"] == source.OK
    assert "nabil-kyc.example" in read["text"]
    assert "eyJwb3N0" not in read["text"], "the base64 itself must not survive"


def test_a_body_declared_base64_that_is_not_is_counted_not_guessed(tmp_path):
    har = {"log": {"entries": [{"response": {"content": {
        "mimeType": "application/json", "encoding": "base64",
        "text": "not!valid!base64!!"}}}]}}
    path = tmp_path / "broken.har"
    path.write_text(json.dumps(har))
    read = intake.read_file(str(path))
    assert read["text"] == ""
    assert "could not be decoded" in read["detail"]


def test_a_resubmission_reports_what_is_recorded_not_what_was_typed(
        prose_conn, tmp_path, gate):
    """The stored row keeps what was said the first time. Reporting the
    platform just typed would claim this hand-over changed something it did
    not."""
    path = tmp_path / "moved.html"
    path.write_text("<p>kyc-moved.example</p>")
    intake.submit(prose_conn, str(path), "facebook", gate,
                  published_at="2026-11-20T00:00:00+00:00")
    again = intake.submit(prose_conn, str(path), "instagram", gate)
    assert again["already_seen"] is True
    assert again["platform"] == "facebook", "the recorded platform, not the new one"
    assert "unchanged" in again["detail"]
    assert again["published_at"] == "2026-11-20T00:00:00+00:00"
    row = intake.history(prose_conn)[0]
    assert row["platform"] == "facebook"


# --- a picture of a QR code, 19 December 2026 -------------------------------

def _picture(name):
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", name)


def test_a_handed_over_qr_code_is_read():
    from nepcti.prose import qr
    if not qr.available():
        pytest.skip("no QR decoder is installed")
    read = intake.read_file(_picture("qr_lure.png"))
    assert read["outcome"] == "ok", read
    assert read["kind"] == "QR code"
    assert ".vercel.app/verify" in read["text"]


def test_a_picture_with_no_qr_code_says_so(tmp_path):
    from nepcti.prose import qr
    if not qr.available():
        pytest.skip("no QR decoder is installed")
    from PIL import Image
    path = tmp_path / "blank.png"
    Image.new("RGB", (80, 80), "white").save(path)
    read = intake.read_file(str(path))
    assert read["outcome"] == "empty_verified"
    assert "no QR code" in read["detail"]


def test_a_broken_picture_does_not_crash(tmp_path):
    path = tmp_path / "broken.png"
    path.write_bytes(b"\x89PNG not really")
    assert intake.read_file(str(path))["outcome"] != "ok"
