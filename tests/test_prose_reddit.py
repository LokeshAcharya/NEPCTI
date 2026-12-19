"""Reddit through two archives, and the suppression the live run forced.

Reddit's own endpoints refuse scripted access (403, 404, 429 measured with a
browser user agent), so the archives are the route. Their roles are the
opposite of what an external guide recommended, which is why they were
measured: the near-live one cannot search across all of Reddit, and the global
one runs about seven weeks behind.
"""
import json
import os
import urllib.error

import pytest

from nepcti import store as engine_store
from nepcti.prose import pipeline, source, suppress
from nepcti.prose import store as prose_store
from nepcti.prose.gate import Gate
from nepcti.prose.sources import reddit

ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "prose_assets.json")
DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "data", "suppression")


def _answer(monkeypatch, payload=None, error=None):
    def fake(url, timeout):
        if error is not None:
            raise error
        return payload, source.OK, ""
    monkeypatch.setattr(reddit, "_get", fake)


def _post(ident="abc", title="Nabil Bank KYC update", sub="Nepal", when=1_790_000_000):
    return {"id": ident, "title": title, "subreddit": sub,
            "created_utc": when, "selftext": "", "url": "https://example.com/x"}


# --- the roles, which are the measured ones --------------------------------

def test_the_live_archive_refuses_a_search_with_no_scope():
    """`query` without a subreddit or an author answers 400, so a global brand
    sweep is not available here however much one is wanted."""
    result = reddit.ArcticShift({}).fetch("")
    assert result.outcome == source.NOT_COVERED
    assert "global brand sweep" in result.detail


def test_a_refused_term_is_a_failure_and_never_an_empty_result(monkeypatch):
    """`nepal`, `bank` and `khata` each answer 422 deterministically. Reading
    that as "no mentions" would record the absence of exactly the words this
    project cares about most."""
    def fake(url, timeout):
        raise AssertionError("should not be reached")
    monkeypatch.setattr(
        reddit.urllib.request, "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(
            urllib.error.HTTPError(url="u", code=422, msg="m", hdrs=None, fp=None)))
    body, outcome, detail = reddit._get(f"{reddit.ARCTIC}/api/posts/search?x=1", 5.0)
    assert body is None
    assert outcome == source.FAILED
    assert "422" in detail


def test_a_rate_limit_is_its_own_outcome(monkeypatch):
    monkeypatch.setattr(
        reddit.urllib.request, "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(
            urllib.error.HTTPError(url="u", code=429, msg="m", hdrs=None, fp=None)))
    _body, outcome, _detail = reddit._get(
        f"{reddit.PULLPUSH}/reddit/search/submission/?q=x", 5.0)
    assert outcome == source.RATE_LIMITED


def test_a_host_this_source_does_not_own_is_refused():
    body, outcome, detail = reddit._get("https://evil.example/api", 5.0)
    assert body is None and outcome == source.FAILED
    assert "does not own" in detail


def test_the_live_archive_stops_at_the_checkpoint(monkeypatch):
    rows = [_post("new1", when=1_790_000_200), _post("old1", when=1_790_000_000)]
    _answer(monkeypatch, {"data": rows})
    import datetime as dt
    marker = dt.datetime.fromtimestamp(
        1_790_000_100, dt.timezone.utc).isoformat(timespec="seconds")
    result = reddit.ArcticShift({}).fetch("Nepal", marker=marker)
    assert result.outcome == source.OK
    assert [item.ref for item in result.items] == ["reddit/Nepal/new1"]


def test_the_global_archive_declares_its_staleness(monkeypatch):
    _answer(monkeypatch, {"data": [_post("g1")]})
    result = reddit.PullPush({}).fetch("esewa")
    assert result.outcome == source.OK
    assert "behind" in result.detail, result.detail
    assert reddit.PullPush.lag_days >= 30


def test_a_post_with_no_text_is_not_an_item(monkeypatch):
    _answer(monkeypatch, {"data": [{"id": "x", "subreddit": "Nepal",
                                    "created_utc": 1_790_000_000}]})
    result = reddit.ArcticShift({}).fetch("Nepal")
    assert result.items == []


# --- the suppression the live run forced -----------------------------------

@pytest.fixture
def suppressor():
    if not os.path.exists(os.path.join(DATA, "tranco.bin")):
        pytest.skip("suppression data not fetched")
    return suppress.Suppressor.from_assets(ASSETS, DATA)


def test_a_cdn_subdomain_is_suppressed_and_a_lookalike_is_not(suppressor):
    """A live run put `i.redd.it`, Reddit's own image host, in front of an
    analyst. The rule that removes it must not touch a host on a shared
    platform, which is where five of six confirmed indicators live."""
    assert suppressor.judge("i.redd.it")["suppressed"] is True
    assert suppressor.judge("preview.redd.it")["suppressed"] is True
    for confirmed in ("laxmisunrise-nid-sample.vercel.app",
                      "laxmi-sunrise-nid-update-sample.vercel.app",
                      "sunrise-mailllbs-sample.jimdofree.com",
                      "login-connectips-sample.netlify.app",
                      "connectipss-sample.dpdns.org",
                      "citizens-bank.example.com"):
        assert suppressor.judge(confirmed)["suppressed"] is False, confirmed


def test_the_rule_does_not_apply_without_a_register(monkeypatch):
    """With no brand words loaded the rule cannot be applied safely, so it is
    not applied: nothing is suppressed on a guess."""
    if not os.path.exists(os.path.join(DATA, "tranco.bin")):
        pytest.skip("suppression data not fetched")
    blind = suppress.Suppressor(DATA)
    assert blind.judge("i.redd.it")["suppressed"] is False


def test_our_own_domain_is_not_a_lead(tmp_path, suppressor):
    """A post naming the regulator's own site is a post about the regulator,
    not a lookalike of it."""
    conn = engine_store.init_db(tmp_path / "t.db")
    prose_store.init_schema(conn)
    conn.execute(
        "INSERT INTO prose_items (id, source, source_detail, ingested_at,"
        " content_hash, ref, status, minimised) VALUES"
        " ('i1','reddit_live','Nepal','2026-11-30T00:00:00+00:00','h1','r1',"
        "'new',?)", (json.dumps(["text"]),))
    conn.commit()

    out = pipeline.process(
        conn, "i1", "reddit_live",
        "Check the rate on www.nrb.org.np and also nabil-verify-xyz.top",
        Gate(ASSETS), suppressor=suppressor)
    assert out["relevant"]
    leads = {row["value"] for row in out["indicators"]}
    assert "www.nrb.org.np" not in leads, leads
    assert "www.nrb.org.np" in out["our_own"]
    # The lookalike is still a lead, which is the point.
    assert any("nabil-verify-xyz" in value for value in leads), leads
    conn.close()
