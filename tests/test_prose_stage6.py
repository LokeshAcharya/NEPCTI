"""Stage 6: the leak site, and the silence its predecessor failed in."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nepcti import store as engine_store
from nepcti.prose import pipeline, source, store
from nepcti.prose.resolve import Resolver
from nepcti.prose.sources.leaksite import LeakSite, first

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "prose_assets.json")

VALID = [{"victim": "Acme Ltd", "group": "lockbit",
          "attackdate": "2026-11-01", "discovered": "2026-11-04",
          "sector": "Manufacturing"}]


def _db(folder):
    conn = engine_store.init_db(os.path.join(folder, "t.db"))
    store.init_schema(conn)
    return conn


# --- it never pretends when it has no key ----------------------------------

def test_without_a_key_health_is_unknown_not_up_and_not_down():
    health = LeakSite().health()
    assert health.state == source.UNKNOWN
    assert "ransomware.live/my" in health.detail
    # Unknown is usable, so a run continues; its emptiness is just not
    # believed.
    assert health.usable


def test_without_a_key_a_fetch_is_not_covered_not_empty():
    result = LeakSite().fetch("NP")
    assert result.outcome == source.NOT_COVERED
    assert result.items == ()


def test_a_country_code_must_be_iso_alpha_2():
    site = LeakSite({"token": "x"})
    for bad in ("NPL", "n", "", "12", "../NP"):
        assert site.fetch(bad).outcome == source.FAILED, bad


# --- shape, which is the whole point of this connector ---------------------

def test_html_is_a_failure_not_an_empty_result():
    """The predecessor requested a path that answered 404 with 28 KB of HTML
    and the project's documents called the source working."""
    site = LeakSite()
    for body in (None, "<!DOCTYPE html><html>", 42):
        try:
            site.check_shape(body)
            raise AssertionError("accepted %r" % (body,))
        except source.ShapeError:
            pass


def test_an_object_without_a_list_is_a_failure_naming_its_keys():
    try:
        LeakSite().check_shape({"error": "nope", "code": 1})
        raise AssertionError("accepted an object with no list")
    except source.ShapeError as exc:
        assert "code" in str(exc) or "error" in str(exc)


def test_a_record_without_a_victim_name_is_a_failure():
    try:
        LeakSite().check_shape([{"group": "lockbit"}])
        raise AssertionError("accepted a record with no victim")
    except source.ShapeError as exc:
        assert "victim" in str(exc)


def test_a_wrapped_list_is_accepted():
    assert LeakSite().check_shape({"data": VALID}) == VALID
    assert LeakSite().check_shape(VALID) == VALID


def test_field_aliases_are_tried_in_documented_order():
    assert first({"victim": "A", "name": "B"}, ("victim", "name")) == "A"
    assert first({"name": "B"}, ("victim", "name")) == "B"
    assert first({"victim": "   "}, ("victim", "name")) == ""
    assert first({}, ("victim",)) == ""


# --- the fourth clock ------------------------------------------------------

def test_an_item_carries_the_attack_date_and_the_source_own_clock():
    item = LeakSite().to_item(VALID[0], "NP")
    assert item.published_at == "2026-11-01"
    assert item.source_seen_at == "2026-11-04"
    assert item.victim == "Acme Ltd"
    assert "lockbit" in item.ref


def test_the_items_table_holds_the_fourth_clock():
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        columns = {c[1] for c in conn.execute("PRAGMA table_info(prose_items)")}
        assert {"published_at", "source_seen_at", "ingested_at",
                "processed_at"} <= columns


# --- a victim name is a claim, never an indicator --------------------------

def test_a_resolved_victim_claims_only_the_resolved_institution():
    """The bug: the resolver returns up to three candidates for a reader, and
    all three became claims, so a name resolved to Laxmi Laghubitta still
    raised a claim against Laxmi Sunrise Bank."""
    resolver = Resolver(ASSETS)
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        cases = [("Laxmi Laghubitta Bittiya Sanstha Ltd.", {"MF13"}),
                 ("Laxmi Sunrise Bank Ltd.", {"CB10"}),
                 ("Nabil Bank Limited", {"CB03"})]
        for index, (name, expected) in enumerate(cases):
            item_id = "L%d" % index
            conn.execute(
                "INSERT INTO prose_items (id, source, source_detail, ingested_at,"
                " content_hash, ref, status) VALUES (?,?,?,?,?,?,'new')",
                (item_id, "leaksite", "NP", source.now(), "h%d" % index,
                 "ref%d" % index))
            out = pipeline.process_name(conn, item_id, "leaksite", name,
                                        resolver)
            got = {row["asset_id"] for row in out["claims"]}
            assert got == expected, "%s gave %s" % (name, got)


def test_an_ambiguous_victim_claims_every_tied_institution():
    resolver = Resolver(ASSETS)
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        conn.execute(
            "INSERT INTO prose_items (id, source, source_detail, ingested_at,"
            " content_hash, ref, status) VALUES ('A','leaksite','NP',?,"
            "'ha','refa','new')", (source.now(),))
        out = pipeline.process_name(conn, "A", "leaksite", "Himalayan",
                                    resolver)
        assert out["strength"] == "ambiguous"
        assert {row["asset_id"] for row in out["claims"]} >= {"CB06", "MF14"}
        assert all(row["ambiguous"] for row in out["claims"])


def test_a_victim_name_never_becomes_an_indicator():
    resolver = Resolver(ASSETS)
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        conn.execute(
            "INSERT INTO prose_items (id, source, source_detail, ingested_at,"
            " content_hash, ref, status) VALUES ('A','leaksite','NP',?,"
            "'ha','refa','new')", (source.now(),))
        pipeline.process_name(conn, "A", "leaksite",
                              "Nabil Bank Limited", resolver)
        assert conn.execute(
            "SELECT COUNT(*) FROM prose_leads").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0] >= 1


def test_an_unrelated_victim_is_dropped():
    resolver = Resolver(ASSETS)
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        conn.execute(
            "INSERT INTO prose_items (id, source, source_detail, ingested_at,"
            " content_hash, ref, status) VALUES ('A','leaksite','NP',?,"
            "'ha','refa','new')", (source.now(),))
        out = pipeline.process_name(conn, "A", "leaksite",
                                    "Acme Plastics Pvt Ltd", resolver)
        assert not out["relevant"]
        assert out["claims"] == []
        row = conn.execute(
            "SELECT status FROM prose_items WHERE id = 'A'").fetchone()
        assert row["status"] == "dropped"
