"""The question-file collectors added on 8 December 2026: channels, RansomLook, onion."""

import pytest

from nepcti import requirements as R
from nepcti.connect import base, onion, ransomlook, textposts

BRANDS = {"nabil": ["CB03"], "laxmi": ["CB10", "MF13"]}


def test_a_channels_selector_is_validated_and_expanded():
    body = R.validate({
        "id": "IR-99", "question": "q?", "rationale": "r", "owner": "o",
        "priority": 2, "protects": ["customers"], "schedule": "daily",
        "acceptance": "a", "outputs": ["queue"],
        "selectors": [{"generator": "channels",
                       "params": {"reddit": ["Nepal"], "telegram": ["chan_1"],
                                  "onion": ["x" * 56 + ".onion"]}}]})
    params = body["selectors"][0]["params"]
    assert R.channel_types(params) == {"subreddit", "telegram_channel", "onion"}


def test_a_channels_selector_refuses_an_unknown_platform():
    with pytest.raises(R.RequirementError):
        R._clean_channels({"facebook": ["x"]}, "t")


def test_a_channels_selector_refuses_a_name_that_is_not_one():
    with pytest.raises(R.RequirementError):
        R._clean_channels({"reddit": ["bad name; drop table"]}, "t")


def test_only_posts_naming_a_brand_are_kept_and_never_their_text():
    posts = [("nabil customers: verify at nabil-kyc-update.online now", "r/1", "2026-12-01"),
             ("an unrelated post about cricket", "r/2", "2026-12-01"),
             ("NEPSE closed at 12.88 on 4th-dec-2026", "r/3", "")]
    found, refused, relevant = textposts.observations("reddit", "Nepal", posts, BRANDS)
    assert relevant == 1
    kinds = sorted((o.type, o.value) for o in found)
    assert ("text_post", "r/1") in kinds
    assert ("hostname", "nabil-kyc-update.online") in kinds
    assert all(o.value != "12.88" for o in found)
    for o in found:
        assert "message_body" in o.extra  # named so minimisation drops it


def test_a_shared_brand_word_is_marked_ambiguous():
    found, _, _ = textposts.observations(
        "reddit", "Nepal", [("laxmi offer here", "r/9", "")], BRANDS)
    assert found[0].extra["ambiguous"] is True


def test_the_onion_collector_is_off_until_enabled():
    connector = onion.OnionConnector()
    assert connector.configured() is False
    assert connector.health().status == base.NEEDS_CREDENTIALS
    result = connector.search(base.Selector(type="onion", value="x" * 56 + ".onion"))
    assert result.status == base.NOT_COVERED


def test_the_onion_collector_refuses_what_is_not_a_v3_onion():
    connector = onion.OnionConnector({"enabled": True})
    for value in ("example.com", "abc.onion", "http://127.0.0.1/"):
        assert connector.search(base.Selector(type="onion", value=value)).status \
            == base.FAILED


def test_the_onion_depth_and_delay_cannot_be_raised_past_the_plan():
    connector = onion.OnionConnector({"enabled": True, "max_depth": 9, "delay": 0})
    assert connector.max_depth == 3
    assert connector.delay >= onion.MIN_DELAY


def test_page_text_drops_scripts_and_styles():
    text = onion.page_text("<style>x{}</style><p>Nabil &amp; co</p><script>evil()</script>")
    assert text == "Nabil & co"


class _Banned:
    ready = True  # a property on the real Blacklist, not a method

    def banned(self, host):
        return True


def test_a_blacklisted_onion_is_never_contacted(monkeypatch):
    connector = onion.OnionConnector({"enabled": True})
    monkeypatch.setattr(connector, "_blacklist", lambda: _Banned())
    monkeypatch.setattr(connector, "_get", lambda url: pytest.fail("contacted"))
    result = connector.search(base.Selector(type="onion", value="x" * 56 + ".onion"))
    assert result.status == base.NOT_COVERED
    assert "blacklist" in result.detail


def test_ransomlook_keeps_the_listing_and_not_the_description(monkeypatch):
    connector = ransomlook.RansomLookConnector()
    connector._recent = [
        {"post_title": "Nabil Bank", "description": "stolen files of nabil",
         "group_name": "grp", "discovered": "2026-12-05 10:00:00"},
        {"post_title": "Technical Industries Inc", "description": "",
         "group_name": "grp", "discovered": "2026-12-05"}]
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    assert result.status == base.OK
    assert [o.value for o in result.observations] == ["Nabil Bank"]
    assert result.observations[0].extra["page_content"] == ""
    none = connector.search(base.Selector(type="keyword", value="sanima"))
    assert none.status == base.EMPTY_VERIFIED


def test_the_real_blacklist_is_read_as_a_property(tmp_path):
    from nepcti.prose import onions
    path = tmp_path / "ahmia.bin"
    path.write_bytes(onions.digest("x" * 56 + ".onion"))
    connector = onion.OnionConnector({"enabled": True, "blacklist": str(path)})
    listing = connector._blacklist()
    assert listing is not None
    assert listing.banned("x" * 56 + ".onion")


def test_onionsearch_keeps_only_results_naming_the_brand(monkeypatch):
    from nepcti.connect import onionsearch
    page = ('<div class="result-block"><div class="title"><a href="#">TOP MARKET cards</a></div>'
            '<div class="link">http://' + "a" * 56 + '.onion/</div><div class="desc">gift cards</div></div>'
            '<div class="result-block"><div class="title"><a href="#">Nabil Bank customer data for sale</a></div>'
            '<div class="link">http://' + "b" * 56 + '.onion/t/1</div><div class="desc">fresh dump</div></div>'
            '<div class="result-block"><div class="title"><a href="#">Nabil on BBC</a></div>'
            '<div class="link">http://bbcnews' + "c" * 49 + '.onion/</div><div class="desc">x</div></div>')
    connector = onionsearch.OnionSearchConnector()
    monkeypatch.setattr(connector, "_search", lambda term: (page, ""))
    monkeypatch.setattr(connector, "_blacklist", lambda: None)
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    assert [o.value for o in result.observations] == ["http://" + "b" * 56 + ".onion/t/1"]


def test_a_gated_forum_is_reported_as_a_gap_not_an_empty(monkeypatch):
    connector = onion.OnionConnector({"enabled": True})
    monkeypatch.setattr(connector, "_blacklist", lambda: None)
    page = b"<html><body>dread Access Queue You have been placed in a queue</body></html>"
    monkeypatch.setattr(connector, "_get", lambda url: (200, {"content-type": "text/html"}, page))
    result = connector.search(base.Selector(type="onion", value="x" * 56 + ".onion"))
    assert result.status == base.EMPTY_UNVERIFIED
    assert "person with a browser" in result.detail


def test_a_plan_takes_turns_across_connectors():
    from nepcti import plan
    q = lambda c, v: plan.Query(c, base.Selector(type="keyword", value=v), "IR-1", 1)
    order = plan._interleave([q("crtsh", "a"), q("crtsh", "b"), q("crtsh", "c"),
                              q("dns", "x"), q("reddit", "y")])
    assert [x.connector for x in order] == ["crtsh", "dns", "reddit", "crtsh", "crtsh"]


def test_a_run_stops_at_its_deadline(tmp_path):
    from nepcti import plan, store
    conn = store.init_db(tmp_path / "t.db")
    built = {"queries": [plan.Query("nosuch", base.Selector(type="keyword", value=str(i)), "IR-1", 1)
                         for i in range(5)],
             "planned": 5, "trimmed": 0, "reused": 0, "skipped": [], "requirements": ["IR-1"]}
    report = plan.execute(conn, built, actor="t", deadline_seconds=-1)
    assert report["issued"] == 0
    conn.close()


def test_an_official_domain_never_enters_the_queue(tmp_path):
    from nepcti import normalise, store, enrich
    conn = store.init_db(tmp_path / "t.db")
    conn.execute("INSERT INTO official_domains (domain, brand_id, registrable) VALUES ('esewa.com.np', 'PS01', 'esewa.com.np')")
    for host in ("esewa.com.np", "mail.esewa.com.np", "esewa-login.com"):
        normalise.record(conn, base.Observation(type="hostname", value=host, connector="urlscan"))
    conn.commit()
    queued = {item["host"] for item in enrich.queue(conn, limit=50)}
    assert queued == {"esewa-login.com"}
    conn.close()


def test_the_leaksite_key_is_sent_with_the_exact_header_name(monkeypatch):
    import http.client
    from nepcti.connect import leaksite
    sent = {}

    class FakeConn:
        def __init__(self, host, timeout=None): pass
        def putrequest(self, method, path): sent["path"] = path
        def putheader(self, name, value): sent[name] = value
        def endheaders(self): pass
        def getresponse(self):
            class R:
                status = 200
                def read(self, n): return b'{"results": [{"victim": "Nabil Bank", "group": "x", "website": "nabilbank.com"}]}'
            return R()
        def close(self): pass

    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConn)
    connector = leaksite.LeakSiteConnector({"api_key": "k"})
    monkeypatch.setattr(connector, "_pace", lambda: None)
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    assert sent.get("X-API-KEY") == "k"
    assert sent["path"] == "/victims/search?q=nabil"
    assert [o.value for o in result.observations] == ["Nabil Bank"]


def test_the_model_ranks_collected_names_and_orders_the_queue(tmp_path, monkeypatch):
    from nepcti import normalise, store, enrich, rank, model as model_module
    conn = store.init_db(tmp_path / "t.db")
    for host in ("plain-shop.com", "secure-login-verify-bank.top"):
        normalise.record(conn, base.Observation(type="hostname", value=host, connector="urlscan"))
    conn.commit()

    class Fake:
        threshold = 0.5
        def score(self, host, ref):
            return 0.9 if "login" in host else 0.1
    monkeypatch.setattr(model_module, "load", lambda cfg: Fake())
    monkeypatch.setattr(model_module.Reference, "from_db", classmethod(lambda cls, c: None))
    result = rank.rank(conn, cfg=None)
    assert result["ran"] and result["scored"] == 2 and result["over"] == 1
    order = [item["host"] for item in enrich.queue(conn, limit=10)]
    assert order[0] == "secure-login-verify-bank.top"
    assert enrich.queue(conn, limit=10)[0]["model_score"] == 0.9
    conn.close()
