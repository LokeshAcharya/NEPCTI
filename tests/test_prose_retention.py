"""Retention and the content refusal, which are the two halves of D22 and D18."""
import datetime as dt
import json
import os
import tempfile

from nepcti import store as engine_store
from nepcti.prose import refuse, retain
from nepcti.prose import store as prose_store


def _db(folder):
    conn = engine_store.init_db(os.path.join(folder, "t.db"))
    prose_store.init_schema(conn)
    return conn


def _old(days):
    return (dt.datetime.now(dt.timezone.utc)
            - dt.timedelta(days=days)).isoformat(timespec="seconds")


def _item(conn, item_id, status, days_old, minimised=("text",)):
    conn.execute(
        "INSERT INTO prose_items (id, source, source_detail, ingested_at,"
        " content_hash, ref, status, minimised) VALUES (?,?,?,?,?,?,?,?)",
        (item_id, "telegram", "c", _old(days_old), "hash" + item_id,
         "ref" + item_id, status, json.dumps(list(minimised))))


# --- retention -------------------------------------------------------------

def test_a_raw_response_past_its_window_is_deleted_and_its_row_with_it():
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        row = prose_store.replay_put(conn, "telegram", "c", b"somebody's post",
                                     tmp)
        conn.execute("UPDATE prose_replay SET at = ? WHERE id = ?",
                     (_old(20), row["id"]))
        conn.commit()
        assert os.path.exists(row["path"])

        proposal = retain.plan(conn)
        assert proposal["replay_files"] == 1

        done = retain.sweep(conn)
        assert done["replay_files_removed"] == 1
        assert not os.path.exists(row["path"])
        assert conn.execute("SELECT COUNT(*) FROM prose_replay").fetchone()[0] == 0
        conn.close()


def test_a_raw_response_inside_its_window_is_kept():
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        row = prose_store.replay_put(conn, "telegram", "c", b"recent", tmp)
        done = retain.sweep(conn)
        assert done["replay_files_removed"] == 0
        assert os.path.exists(row["path"])
        conn.close()


def test_a_dropped_row_goes_sooner_than_one_that_produced_something():
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        _item(conn, "a", "dropped", 40)
        _item(conn, "b", "processed", 40)
        conn.commit()
        retain.sweep(conn)
        left = {r[0] for r in conn.execute("SELECT id FROM prose_items")}
        assert left == {"b"}, left
        conn.close()


def test_an_item_a_claim_points_at_is_kept_however_old():
    """The row is the provenance of the claim a person is reading."""
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        _item(conn, "c", "processed", 400)
        _item(conn, "d", "processed", 400)
        conn.execute(
            "INSERT INTO claims (id, item_id, claim_type, reliability,"
            " credibility, created_at) VALUES ('cl','c','access','D',4,?)",
            (_old(400),))
        conn.commit()
        retain.sweep(conn)
        left = {r[0] for r in conn.execute("SELECT id FROM prose_items")}
        assert left == {"c"}, left
        conn.close()


def test_the_plan_deletes_nothing():
    """A policy nobody can inspect before it runs is a policy nobody runs."""
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        _item(conn, "e", "dropped", 90)
        conn.commit()
        retain.plan(conn)
        assert conn.execute("SELECT COUNT(*) FROM prose_items").fetchone()[0] == 1
        conn.close()


# --- the content refusal ---------------------------------------------------

def test_ordinary_criminal_market_talk_is_not_refused():
    """That is the intelligence this tool exists to read."""
    for text in ("fresh cc fullz dumps for sale, nabil bank logs",
                 "nabil bank employee credentials for sale with 2fa bypass",
                 "ransomware affiliate wanted, 80 percent split",
                 "selling rdp access to a nepali bank"):
        assert refuse.check(text)["refused"] is False, text


def test_material_whose_possession_is_the_offence_is_refused():
    for text, category in (("cp menu here, also nabil bank data", "child_abuse"),
                           ("hitman service available", "violence_for_hire"),
                           ("kidney for sale, contact", "human_trafficking")):
        out = refuse.check(text)
        assert out["refused"] is True, text
        assert out["category"] == category, (text, out)


def test_a_phrase_split_across_a_line_break_is_still_refused():
    assert refuse.check("hitman\n   service available")["refused"] is True


def test_the_refusal_never_quotes_the_material():
    out = refuse.check("cp menu here")
    assert set(out) == {"refused", "category"}
    assert "cp menu" not in json.dumps(out)


def test_a_refused_post_stops_the_whole_page_being_stored():
    """The gate is no protection: a post naming an institution passes it."""
    from nepcti.prose import source
    from nepcti.prose.sources import telegram

    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        items = [
            source.Item(text="Nabil Bank KYC update", published_at=_old(1),
                        ref="telegram/1", urls=[]),
            source.Item(text="cp menu and nabil bank", published_at=_old(1),
                        ref="telegram/2", urls=[]),
        ]
        result = source.Result(outcome=source.OK, items=items, detail="", ms=1)
        out = telegram.ingest(conn, telegram.Telegram({}), "c", result, tmp,
                              raw=b"the whole page including the refused post")

        assert out["outcome"] == "refused_content", out
        assert out["new"] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM prose_items").fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM prose_replay").fetchone()[0] == 0, \
            "the raw page was stored and it carries the refused post"
        logged = conn.execute(
            "SELECT outcome, detail FROM prose_fetches").fetchone()
        assert logged["outcome"] == "refused_content"
        assert "child_abuse" in logged["detail"]
        assert "cp menu" not in logged["detail"], "the log quotes the material"
        conn.close()
