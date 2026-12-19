"""Discord as one enrichment step, which is all that is reachable.

Unauthenticated discovery and preview answer 404 and 401, a bot reads only
the servers an administrator added it to, and nobody adds a monitoring bot to
a server worth monitoring. Invite resolution needs no account at all, and the
guild id decodes to the server's creation moment with no further request.
"""
import json
import urllib.error


from nepcti.prose import discord, source


class _Response:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()

    def read(self, _size=None):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _answer(monkeypatch, payload):
    monkeypatch.setattr(discord.urllib.request, "urlopen",
                        lambda *a, **k: _Response(payload))


def _raise(monkeypatch, code):
    def boom(*_a, **_k):
        raise urllib.error.HTTPError(url="u", code=code, msg="m", hdrs=None,
                                     fp=None)
    monkeypatch.setattr(discord.urllib.request, "urlopen", boom)


# --- the snowflake, which is the point -------------------------------------

def test_a_guild_id_decodes_to_its_creation_moment():
    """No request and no trust in a field somebody else filled in. The value
    below is the one recorded when this capability was first tested."""
    assert discord.created_at("613425648685547541") == "2019-08-20T17:34:31+00:00"


def test_a_nonsense_id_decodes_to_nothing_rather_than_a_date():
    for value in ("", "not-a-number", "-1", None, "0"):
        assert discord.created_at(value) == ""


# --- finding the links -----------------------------------------------------

def test_both_link_shapes_and_nothing_else_are_recognised():
    found = discord.codes_in(
        "join https://discord.gg/abc-123 or discord.com/invite/Second "
        "but not example.com/invite/third")
    assert found == ["abc-123", "Second"]


def test_a_repeated_link_is_resolved_once():
    assert discord.codes_in("discord.gg/same and discord.gg/SAME") == ["same"]


# --- resolving -------------------------------------------------------------

def test_an_invite_returns_the_server_and_its_age(monkeypatch):
    _answer(monkeypatch, {
        "guild": {"id": "613425648685547541", "name": "Nabil Bank Support",
                  "description": "official help"},
        "approximate_member_count": 12, "approximate_presence_count": 3})
    row = discord.resolve("abc123")
    assert row["outcome"] == source.OK
    assert row["name"] == "Nabil Bank Support"
    assert row["created_at"] == "2019-08-20T17:34:31+00:00"
    assert row["members"] == 12 and row["online"] == 3


def test_an_invite_that_does_not_resolve_is_a_fact_not_a_failure(monkeypatch):
    """An expired invite is a different thing from one that never existed,
    and both are different from a broken source."""
    _raise(monkeypatch, 404)
    row = discord.resolve("gone")
    assert row["outcome"] == source.EMPTY_VERIFIED
    assert "expired or never existed" in row["detail"]


def test_a_rate_limit_is_its_own_outcome(monkeypatch):
    _raise(monkeypatch, 429)
    # Two characters at least: a one-character code is refused by the shape
    # check before any request, which is what this test first tripped over.
    assert discord.resolve("xy")["outcome"] == source.RATE_LIMITED


def test_a_code_shorter_than_two_characters_is_not_a_code():
    assert discord.resolve("x")["detail"] == "not an invite code"


def test_something_that_is_not_a_code_is_refused_before_a_request(monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("a request was made for a value that is not a code")
    monkeypatch.setattr(discord.urllib.request, "urlopen", boom)
    row = discord.resolve("../../etc/passwd")
    assert row["outcome"] == source.FAILED
    assert row["detail"] == "not an invite code"


def test_a_server_name_is_data_and_is_bounded(monkeypatch):
    """Written by whoever made the server, so it is never an instruction and
    never unbounded."""
    _answer(monkeypatch, {
        "guild": {"id": "613425648685547541", "name": "x" * 500,
                  "description": "y" * 2000},
        "approximate_member_count": 1})
    row = discord.resolve("abc")
    assert len(row["name"]) <= 200
    assert len(row["description"]) <= 400


def test_following_every_link_in_a_post_is_bounded(monkeypatch):
    """A message holding fifty invites is a spam list, and following all of
    them would let somebody else's post decide how many requests we send."""
    calls = []

    def counted(*_a, **_k):
        calls.append(1)
        return _Response({"guild": {"id": "613425648685547541", "name": "s"}})

    monkeypatch.setattr(discord.urllib.request, "urlopen", counted)
    text = " ".join(f"discord.gg/code{n}" for n in range(20))
    rows = discord.enrich_text(text)
    assert len(rows) == 3 and len(calls) == 3


def test_the_newest_server_is_reported_first(monkeypatch):
    payloads = {
        "old": {"guild": {"id": "613425648685547541", "name": "old"}},
        "new": {"guild": {"id": "1300000000000000000", "name": "new"}},
    }
    order = []

    def by_code(request, *_a, **_k):
        code = request.full_url.rsplit("/", 1)[1].split("?")[0]
        order.append(code)
        return _Response(payloads[code])

    monkeypatch.setattr(discord.urllib.request, "urlopen", by_code)
    rows = discord.enrich_text("discord.gg/old discord.gg/new")
    assert [row["name"] for row in rows] == ["new", "old"], rows
