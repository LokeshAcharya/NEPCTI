"""Reputation: geolocation, and the curated feed this project's zero rests on.

The feed check carries more weight than anything else here, because it is the
instrument behind a **negative** claim. Every test below exists to stop that
zero being produced by a broken lookup rather than by the data.
"""
import hashlib
import json
import urllib.error
import uuid

from nepcti import reputation


class _Response:
    def __init__(self, payload):
        self._raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def read(self, _size=None):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _index(tmp_path, values):
    """An index built the way the real one is, from values we choose."""
    lines = []
    for value in values:
        digest = hashlib.md5(value.encode()).hexdigest()
        lines.append(f"{digest},{uuid.uuid4()}")
    raw = ("\n".join(lines) + "\n").encode()
    original = reputation._fetch
    reputation._fetch = lambda *a, **k: raw
    try:
        built = reputation.build_circl(str(tmp_path))
    finally:
        reputation._fetch = original
    return built, reputation.CirclIndex(built["path"])


# --- the feed index --------------------------------------------------------

def test_a_value_in_the_feed_is_found_and_names_its_event(tmp_path):
    built, index = _index(tmp_path, ["evil.example", "203.0.113.5"])
    try:
        assert built["records"] == 2 and built["malformed"] == 0
        event = index.seen("evil.example")
        assert len(event) == 32, event
    finally:
        index.close()


def test_a_value_not_in_the_feed_is_absent(tmp_path):
    _built, index = _index(tmp_path, ["evil.example"])
    try:
        assert index.seen("laxmisunrise-nid-sample.vercel.app") == ""
    finally:
        index.close()


def test_a_host_the_feed_recorded_as_a_url_is_still_found(tmp_path):
    """A feed records a host sometimes bare and sometimes as a URL. Trying one
    spelling would produce a flattering zero."""
    _built, index = _index(tmp_path, ["http://evil.example"])
    try:
        assert index.seen("evil.example") != ""
    finally:
        index.close()


def test_an_absent_index_answers_nothing_rather_than_absent(tmp_path):
    """The difference that matters most in this module: an unloaded index
    would make the project's negative claim for free."""
    index = reputation.CirclIndex(str(tmp_path / "never-built.bin"))
    assert index.ready is False
    assert index.seen("anything.example") == ""


def test_the_measurement_refuses_to_run_without_an_index(tmp_path):
    index = reputation.CirclIndex(str(tmp_path / "missing.bin"))
    found = reputation.check_ours(None, index)
    assert found["ran"] is False
    assert "would not be evidence" in found["reason"]


def test_a_truncated_index_is_not_loaded(tmp_path):
    """A file whose length is not a whole number of records is corrupt, and
    searching it would compare the wrong bytes."""
    _built, index = _index(tmp_path, ["a.example", "b.example"])
    index.close()
    path = tmp_path / "circl.bin"
    path.write_bytes(path.read_bytes()[:-7])
    assert reputation.CirclIndex(str(path)).ready is False


def test_malformed_lines_are_counted_rather_than_silently_dropped(tmp_path):
    raw = b"not-a-digest,not-a-uuid\n" + (
        hashlib.md5(b"ok.example").hexdigest() + "," + uuid.uuid4().hex + "\n").encode()
    original = reputation._fetch
    reputation._fetch = lambda *a, **k: raw
    try:
        built = reputation.build_circl(str(tmp_path))
    finally:
        reputation._fetch = original
    assert built["records"] == 1 and built["malformed"] == 1


def test_the_search_finds_every_value_it_stored(tmp_path):
    """A binary search with an off-by-one finds most values and misses some,
    which would look like a partially clean result rather than a bug."""
    values = [f"host{n}.example" for n in range(500)]
    _built, index = _index(tmp_path, values)
    try:
        missed = [value for value in values if not index.seen(value)]
        assert missed == [], missed[:5]
    finally:
        index.close()


def test_the_feed_is_only_fetched_from_circl():
    original = reputation.CIRCL_BASE
    reputation.CIRCL_BASE = "https://example.invalid/feed/"
    try:
        raised = False
        try:
            reputation.build_circl("/tmp/should-not-exist-nepcti")
        except ValueError:
            raised = True
        assert raised, "a host this module does not own was accepted"
    finally:
        reputation.CIRCL_BASE = original


# --- geolocation -----------------------------------------------------------

def test_an_address_gives_its_network(monkeypatch):
    monkeypatch.setattr(reputation.urllib.request, "urlopen",
                        lambda *a, **k: _Response({
                            "countryName": "United States", "cityName": "Atlanta",
                            "regionName": "Georgia", "asn": 63949,
                            "asnOrganization": "Akamai Technologies, Inc.",
                            "isProxy": False}))
    row = reputation.geolocate("45.79.222.138")
    assert row["outcome"] == "ok"
    assert row["asn"] == 63949
    assert row["organisation"] == "Akamai Technologies, Inc."


def test_the_moved_url_is_the_one_used():
    """The documented host answers 307. A redirect nobody follows looks like
    an outage, so the new one is what this module requests."""
    assert reputation.GEO_URL.startswith("https://free.freeipapi.com/api/v1/")
    assert reputation.GEO_OLD_URL != reputation.GEO_URL


def test_a_rate_limit_is_its_own_outcome(monkeypatch):
    def boom(*_a, **_k):
        raise urllib.error.HTTPError(url="u", code=429, msg="m", hdrs=None, fp=None)
    monkeypatch.setattr(reputation.urllib.request, "urlopen", boom)
    assert reputation.geolocate("1.1.1.1")["outcome"] == "rate_limited"


def test_an_html_body_is_a_failure_not_an_empty_answer(monkeypatch):
    monkeypatch.setattr(reputation.urllib.request, "urlopen",
                        lambda *a, **k: _Response(b"<html>blocked</html>"))
    row = reputation.geolocate("1.1.1.1")
    assert row["outcome"] == "failed" and "not JSON" in row["detail"]


def test_an_address_that_would_change_the_host_is_refused(monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("a request was made for an unexpected host")
    monkeypatch.setattr(reputation.urllib.request, "urlopen", boom)
    assert reputation.geolocate("")["outcome"] == "failed"


def test_the_keyed_sources_say_where_to_get_a_key():
    for name, note in reputation.KEYED_SOURCES.items():
        assert note and ("key" in note or "free" in note), name


def test_a_value_that_is_not_an_address_is_refused_before_any_request(monkeypatch):
    """`quote` does not escape a slash, so `../../etc/passwd` reached the path
    as a traversal: the host could not change, but an arbitrary endpoint on it
    was queried and whatever came back was parsed as a geolocation answer. The
    values passed here come out of the database."""
    def boom(*_a, **_k):
        raise AssertionError("a request was made for a value that is not an address")
    monkeypatch.setattr(reputation.urllib.request, "urlopen", boom)
    for probe in ("../../etc/passwd", "1.1.1.1/../../admin", "evil.com/x",
                  "not-an-ip", "", "1.1.1.1.1", "999.1.1.1"):
        row = reputation.geolocate(probe)
        assert row["outcome"] == "failed", probe


def test_both_address_families_are_accepted(monkeypatch):
    monkeypatch.setattr(reputation.urllib.request, "urlopen",
                        lambda *a, **k: _Response({"countryName": "X", "asn": 1}))
    # A trailing space is a paste, not an attack, so it is stripped and
    # accepted rather than refused.
    for address in ("45.79.222.138", "2a06:98c1:3120::3", " 1.1.1.1 "):
        assert reputation.geolocate(address)["outcome"] == "ok", address
