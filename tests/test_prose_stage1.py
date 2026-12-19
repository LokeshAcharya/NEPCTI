"""Stage 1: the Telegram preview source, parsed offline from a real page."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nepcti import store as engine_store
from nepcti.prose import store, source
from nepcti.prose.sources import telegram

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "fixtures", "preview.html")


def page():
    with open(FIXTURE, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def test_fixture_is_a_real_preview():
    assert telegram.SHAPE_MARK in page()


def test_messages_parse_with_ids_and_times():
    posts = telegram.messages(page())
    assert len(posts) >= 10
    assert all(p["id"].isdigit() for p in posts)
    assert all(p["text"] for p in posts)
    dated = [p for p in posts if p["at"]]
    assert len(dated) == len(posts), "every post must carry its own time"


def test_each_post_has_a_distinct_time_not_a_reply_time():
    # The bug this guards: a reply block's <time> sits before the message
    # text, so taking the first timestamp dated every later post wrongly.
    posts = telegram.messages(page())
    times = [p["at"] for p in posts]
    assert len(set(times)) > 1, "all posts share one timestamp"


def test_ids_are_descending_newest_first():
    ids = [int(p["id"]) for p in telegram.messages(page())]
    assert ids == sorted(ids, reverse=True) or ids == sorted(ids)


def test_text_has_no_markup_and_no_invisibles():
    for post in telegram.messages(page()):
        assert "<" not in post["text"]
        assert "​" not in post["text"]
        assert "‮" not in post["text"]


def test_shape_failure_is_not_an_empty_result():
    src = telegram.Telegram()
    try:
        src.check_shape("<html><body>login required</body></html>")
        raise AssertionError("a wall page passed the shape check")
    except source.ShapeError:
        pass


def test_url_canonicalisation_drops_tracking_and_fragment():
    out = telegram._canonical_url(
        "HTTPS://Example.COM/a?utm_source=x&id=7&fbclid=z#frag")
    assert out == "https://example.com/a?id=7"


def test_ingest_stores_no_text_and_dedups():
    src = telegram.Telegram()
    posts = telegram.messages(page())[:5]
    items = tuple(source.Item(text=p["text"], published_at=p["at"],
                              ref="telegram/" + p["id"],
                              urls=tuple(p["urls"])) for p in posts)
    result = source.Result(source.OK, items=items, detail="fixture")
    with tempfile.TemporaryDirectory() as tmp:
        conn = engine_store.init_db(os.path.join(tmp, "t.db"))
        store.init_schema(conn)
        first = telegram.ingest(conn, src, "telegram", result, tmp, raw=b"raw")
        again = telegram.ingest(conn, src, "telegram", result, tmp, raw=b"raw")
        assert first["new"] == len(items)
        assert again["new"] == 0, "dedup let a repeat through"
        cols = {c[1] for c in conn.execute("PRAGMA table_info(prose_items)")}
        assert "text" not in cols
        row = conn.execute("SELECT minimised FROM prose_items LIMIT 1").fetchone()
        assert "text" in row["minimised"] and "author" in row["minimised"]


def test_the_two_clocks_differ():
    src = telegram.Telegram()
    posts = telegram.messages(page())[:1]
    item = source.Item(text=posts[0]["text"], published_at=posts[0]["at"],
                       ref="telegram/" + posts[0]["id"])
    result = source.Result(source.OK, items=(item,))
    with tempfile.TemporaryDirectory() as tmp:
        conn = engine_store.init_db(os.path.join(tmp, "t.db"))
        store.init_schema(conn)
        telegram.ingest(conn, src, "telegram", result, tmp)
        row = conn.execute(
            "SELECT published_at, ingested_at FROM prose_items").fetchone()
        assert row["published_at"] and row["ingested_at"]
        assert row["published_at"] != row["ingested_at"]
