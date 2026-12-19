"""Stage 5: claims, grading and the hand-off, with the properties swept."""
import itertools
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nepcti import store as engine_store
from nepcti.prose import claims, handoff, pipeline, source, store
from nepcti.prose.gate import Gate
from nepcti.prose.resolve import Resolver
from nepcti.prose.suppress import Suppressor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "prose_assets.json")
DATA = os.path.join(ROOT, "data", "suppression")

SOURCES = ["leaksite", "telegram", "searxng", "archive", "unknown", ""]
STRENGTHS = ["strong", "weak", "ambiguous", "none", ""]
CORROBORATIONS = [0, 1, 2, 3, 5, 99]


def parts():
    return (Gate(ASSETS), Suppressor.from_assets(ASSETS, DATA),
            Resolver(ASSETS))


def _db(folder):
    conn = engine_store.init_db(os.path.join(folder, "t.db"))
    store.init_schema(conn)
    return conn


def _item(conn, item_id, src, digest):
    conn.execute(
        "INSERT INTO prose_items (id, source, source_detail, published_at,"
        " ingested_at, content_hash, ref, status)"
        " VALUES (?,?,?,?,?,?,?,'new')",
        (item_id, src, "chan", "2026-11-20T10:00:00+00:00", source.now(),
         digest, src + "/" + item_id))


# --- swept properties, not chosen examples ---------------------------------

def test_every_grade_is_well_formed():
    for src, ind, strength, corr in itertools.product(
            SOURCES, [True, False], STRENGTHS, CORROBORATIONS):
        g = claims.grade(src, ind, strength, corr)
        assert g["reliability"] in "ABCDEF", g
        assert 1 <= g["credibility"] <= 6, g
        assert g["credibility_reason"] and g["estimative"], g


def test_nothing_is_ever_completely_reliable_or_confirmed():
    """A and 1 are unreachable on purpose.

    Completely reliable means a source with a track record this tool has not
    established for anybody, and confirmation is what the structured pipeline
    does, not what an assertion can deliver.
    """
    for src, ind, strength, corr in itertools.product(
            SOURCES, [True, False], STRENGTHS, CORROBORATIONS):
        g = claims.grade(src, ind, strength, corr)
        assert g["reliability"] != "A", g
        assert g["credibility"] != 1, g


def test_more_corroboration_never_lowers_credibility():
    for src, ind, strength in itertools.product(
            SOURCES, [True, False], STRENGTHS):
        ladder = [claims.grade(src, ind, strength, c)["credibility"]
                  for c in CORROBORATIONS]
        assert ladder == sorted(ladder, reverse=True) or \
            all(ladder[i + 1] <= ladder[i] for i in range(len(ladder) - 1)), \
            (src, ind, strength, ladder)


def test_carrying_a_checkable_value_is_never_worse():
    for src, strength, corr in itertools.product(
            SOURCES, STRENGTHS, CORROBORATIONS):
        with_value = claims.grade(src, True, strength, corr)["credibility"]
        without = claims.grade(src, False, strength, corr)["credibility"]
        assert with_value <= without, (src, strength, corr)


def test_corroboration_does_not_change_source_reliability():
    for src in SOURCES:
        letters = {claims.grade(src, True, "strong", c)["reliability"]
                   for c in CORROBORATIONS}
        assert len(letters) == 1, (src, letters)


# --- the hard rule ---------------------------------------------------------

def test_no_claim_ever_reaches_the_indicator_hand_off():
    gate, sup, resolver = parts()
    texts = [
        ("telegram", "fresh nabil l0gs at hxxps://evil-host[.]top"),
        ("leaksite", "Laxmi Laghubitta Bittiya Sanstha Ltd. listed"),
        ("telegram", "esewa99[.]example[.]com combo fullz"),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        for index, (src, text) in enumerate(texts):
            item_id = "i%d" % index
            _item(conn, item_id, src, "h%d" % index)
            pipeline.process(conn, item_id, src, text, gate, sup, resolver)
        out = handoff.hand_off(conn, os.path.join(tmp, "out"))
        with open(out["indicators"]["path"], encoding="utf-8") as handle:
            body = handle.read()
        claim_ids = [row[0] for row in conn.execute("SELECT id FROM claims")]
        assert claim_ids, "no claims were recorded, so the test proves nothing"
        for claim_id in claim_ids:
            assert claim_id not in body, claim_id
        # And the queue is the only place they appear.
        with open(out["queue"]["path"], encoding="utf-8") as handle:
            assert "assertion" in handle.read()


def test_the_pipeline_properties_hold_over_generated_text():
    gate, sup, resolver = parts()
    brands = ["nabil", "esewa99[.]example[.]com", "Laxmi Laghubitta", "connectips",
              "", "netflix"]
    contexts = ["fresh l0gs for sale", "webmail access", "",
                "database dump leaked"]
    hosts = ["hxxps://evil-host[.]top", "github.com", "x.vercel.app",
             "8.8.8.8", ""]
    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        for index, (brand, context, host) in enumerate(
                itertools.product(brands, contexts, hosts)):
            text = " ".join(p for p in (brand, context, host) if p)
            item_id = "i%04d" % index
            _item(conn, item_id, "telegram", "h%04d" % index)
            out = pipeline.process(conn, item_id, "telegram", text, gate,
                                   sup, resolver)
            row = conn.execute(
                "SELECT status, processed_at FROM prose_items WHERE id = ?",
                (item_id,)).fetchone()
            if row["processed_at"] is None:
                problems.append(("processed_at unset", text))
            if out["relevant"]:
                if row["status"] != "processed":
                    problems.append(("status not processed", text))
                suppressed = {host for host, _why in out["suppressed"]}
                leaked = [i["value"] for i in out["indicators"]
                          if i["value"] in suppressed]
                if leaked:
                    problems.append(("suppressed became an indicator", leaked))
            else:
                if out["indicators"] or out["claims"]:
                    problems.append(("irrelevant produced output", text))
                if row["status"] != "dropped":
                    problems.append(("status not dropped", text))
    assert problems == [], problems[:5]


# --- sightings and corroboration ------------------------------------------

def test_a_second_mention_leaves_a_trace():
    """The bug: `INSERT OR IGNORE` kept the first item link and lost the rest,
    so an indicator seen in fifty posts looked like one seen once."""
    gate, sup, resolver = parts()
    feed = [("telegram", "nabil logs at hxxps://shared-host[.]top"),
            ("leaksite", "Nabil Bank Limited listed, see shared-host.top"),
            ("searxng", "nabil page on shared-host.top")]
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        seen = []
        for index, (src, text) in enumerate(feed):
            item_id = "i%d" % index
            _item(conn, item_id, src, "h%d" % index)
            out = pipeline.process(conn, item_id, src, text, gate, sup,
                                   resolver)
            seen.append(out["corroborated"])
        assert seen == [1, 2, 3], seen
        assert conn.execute(
            "SELECT COUNT(*) FROM prose_sightings").fetchone()[0] == 3
        # One indicator row, three sightings.
        assert conn.execute(
            "SELECT COUNT(*) FROM prose_leads").fetchone()[0] == 1


def test_corroboration_lifts_credibility_through_the_pipeline():
    gate, sup, resolver = parts()
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        grades = []
        for index, src in enumerate(("telegram", "leaksite", "searxng")):
            item_id = "i%d" % index
            _item(conn, item_id, src, "h%d" % index)
            out = pipeline.process(
                conn, item_id, src,
                "nabil logs at hxxps://shared-host[.]top", gate, sup,
                resolver)
            grades.append(out["claims"][0]["admiralty"])
        digits = [int(g[1]) for g in grades]
        assert digits[-1] < digits[0], grades


# --- claim typing ----------------------------------------------------------

def test_claim_type_comes_from_the_context_words():
    assert claims.claim_type(["logs", "fullz", "sale"]) == "credential_sale"
    assert claims.claim_type(["webmail", "access"]) == "access_sale"
    assert claims.claim_type(["breach", "database"]) == "data_leak"
    assert claims.claim_type(["hello"]) == "unclear"
    assert claims.claim_type([]) == "unclear"
    assert claims.claim_type(None) == "unclear"


def test_every_queue_entry_reads_as_an_estimate():
    gate, sup, resolver = parts()
    with tempfile.TemporaryDirectory() as tmp:
        conn = _db(tmp)
        _item(conn, "i0", "telegram", "h0")
        pipeline.process(conn, "i0", "telegram",
                         "fresh nabil l0gs at hxxps://evil-host[.]top",
                         gate, sup, resolver)
        for row in claims.queue(conn):
            assert row["estimative"].startswith("it ")
            assert row["admiralty"][0] in "ABCDEF"


# --- output-side injection, found by testing the files rather than the code --

FORMULA_REFS = ['=HYPERLINK("http://evil","click")', "+1+1", "@SUM(1)",
                "-2+3", '=cmd|" /C calc"!A0', "\tTAB", "line1\nline2"]


def _run_with_refs(conn, gate, sup, resolver, refs):
    for index, ref in enumerate(refs):
        item_id = "X%d" % index
        conn.execute(
            "INSERT INTO prose_items (id, source, source_detail, ingested_at,"
            " content_hash, ref, status) VALUES (?,?,?,?,?,?,'new')",
            (item_id, "leaksite", ref, source.now(), "xh%d" % index, ref))
        pipeline.process(conn, item_id, "leaksite",
                         "nabil logs at hxxps://host%d-x[.]top" % index,
                         gate, sup, resolver)


def test_no_hand_off_field_can_be_evaluated_by_a_spreadsheet():
    """A ransomware group name is chosen by the group and reaches source_ref.

    Measured before the fix: six of eight such fields reached indicators.csv
    unescaped, and the file exists to be handed to somebody else.
    """
    gate, sup, resolver = parts()
    with tempfile.TemporaryDirectory() as tmp:
        conn = engine_store.init_db(os.path.join(tmp, "t.db"))
        store.init_schema(conn)
        _run_with_refs(conn, gate, sup, resolver, FORMULA_REFS)
        out = handoff.hand_off(conn, os.path.join(tmp, "o"))
        import csv as csv_mod
        with open(out["indicators"]["path"], encoding="utf-8") as handle:
            rows = list(csv_mod.DictReader(handle))
        assert rows, "nothing was written, so the test proves nothing"
        for row in rows:
            for field, value in row.items():
                assert value[:1] not in ("=", "+", "-", "@", "\t", "\r"), \
                    "%s=%r would be evaluated" % (field, value)


def test_a_newline_cannot_forge_a_line_in_the_analyst_queue():
    gate, sup, resolver = parts()
    with tempfile.TemporaryDirectory() as tmp:
        conn = engine_store.init_db(os.path.join(tmp, "t.db"))
        store.init_schema(conn)
        _run_with_refs(conn, gate, sup, resolver, ["line1\nline2\n[A1] fake"])
        out = handoff.hand_off(conn, os.path.join(tmp, "o"))
        with open(out["queue"]["path"], encoding="utf-8") as handle:
            body = handle.read()
        assert "line1 line2" in body
        for line in body.splitlines():
            assert line.strip() != "[A1] fake", "a line was forged"


def test_the_csv_still_round_trips_values_with_separators():
    gate, sup, resolver = parts()
    with tempfile.TemporaryDirectory() as tmp:
        conn = engine_store.init_db(os.path.join(tmp, "t.db"))
        store.init_schema(conn)
        _run_with_refs(conn, gate, sup, resolver, ['a,b"c'])
        out = handoff.hand_off(conn, os.path.join(tmp, "o"))
        import csv as csv_mod
        with open(out["indicators"]["path"], encoding="utf-8") as handle:
            rows = list(csv_mod.DictReader(handle))
        assert any('a,b"c' == r["source_ref"] for r in rows), \
            [r["source_ref"] for r in rows]


def test_csv_safe_and_line_safe_are_exact_about_what_they_change():
    assert handoff.csv_safe("nabil.com") == "nabil.com"
    assert handoff.csv_safe("=1+1") == "'=1+1"
    assert handoff.csv_safe(None) == ""
    assert handoff.csv_safe("a​b") == "ab"
    assert handoff.line_safe("a\nb\tc") == "a b c"


# --- Ahmia's blacklist, applied before anything is stored ------------------

def test_the_pipeline_drops_a_banned_onion_before_anything_is_stored(tmp_path):
    import datetime as dt
    import hashlib
    import json as jsonlib

    from nepcti.prose import onions, pipeline

    banned_host = "bannedleaksite7xyz.onion"
    path = tmp_path / "ahmia.bin"
    path.write_bytes(hashlib.md5(banned_host.encode()).digest())
    blacklist = onions.Blacklist(str(path))

    conn = engine_store.init_db(str(tmp_path / "t.db"))
    store.init_schema(conn)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    conn.execute(
        "INSERT INTO prose_items (id, source, source_detail, ingested_at,"
        " content_hash, ref, status, minimised) VALUES"
        " ('i1','telegram','c',?,'h1','r1','new',?)",
        (now, jsonlib.dumps(["text"])))
    conn.commit()

    text = ("Nabil Bank data for sale, contact us at %s and also at "
            "ordinaryservice7xyz.onion" % banned_host)
    out = pipeline.process(conn, "i1", "telegram", text, Gate(ASSETS),
                           onion_filter=blacklist)
    assert out["relevant"], out
    assert [row["host"] for row in out["onions_dropped"]] == [banned_host]
    stored = conn.execute("SELECT COUNT(*) FROM prose_leads").fetchone()[0]
    assert banned_host not in str(conn.execute(
        "SELECT group_concat(value) FROM prose_leads").fetchone()[0] or "")
    assert stored >= 0
    conn.close()
    blacklist.close()
