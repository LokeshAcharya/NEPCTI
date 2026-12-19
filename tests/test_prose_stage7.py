"""Stage 7: QR codes in post images, and the picture that is never stored."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nepcti import store as engine_store
from nepcti.prose import collect, qr, source, store
from nepcti.prose.gate import Gate
from nepcti.prose.resolve import Resolver
from nepcti.prose.sources import telegram
from nepcti.prose.suppress import Suppressor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "prose_assets.json")
DATA = os.path.join(ROOT, "data", "suppression")
FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def parts():
    return (Gate(ASSETS), Suppressor.from_assets(ASSETS, DATA),
            Resolver(ASSETS))


class OnePost(source.Source):
    name = "telegram"

    def __init__(self, item):
        self.item = item

    def health(self):
        return source.Health(source.UP, "fixture")

    def fetch(self, target, marker=""):
        if marker:
            return source.Result(source.EMPTY_VERIFIED, detail="end")
        return source.Result(source.OK, items=(self.item,))

    def walk_back(self, target, start_marker="", pages=None):
        return [self.fetch(target, start_marker)]


def test_the_decoder_is_available_with_a_named_backend():
    assert qr.available()
    assert qr.backend() in ("libzbar", "pyzbar", "opencv")


def test_a_qr_code_decodes_to_its_payload():
    with open(os.path.join(FIX, "qr_lure.png"), "rb") as handle:
        out = qr.decode_image(handle.read())
    assert out == ["https://laxmisunrise-nid-sample.vercel.app/verify"]


def test_a_defanged_payload_decodes_and_is_still_read():
    with open(os.path.join(FIX, "qr_defanged.png"), "rb") as handle:
        out = qr.decode_image(handle.read())
    assert out == ["hxxps://esewa99[.]example[.]com/login"]


def test_rubbish_is_not_an_image():
    assert qr.decode_image(b"not a png") == []
    assert qr.decode_image(b"") == []


# --- parsing the post's own photo, not the channel avatar -----------------

def test_only_the_posts_own_photo_is_collected():
    """An earlier version read every `img src` in the message container and
    collected the channel avatar once per post: twenty posts each reported the
    same two images."""
    with open(os.path.join(FIX, "preview.html"), encoding="utf-8",
              errors="replace") as handle:
        posts = telegram.messages(handle.read())
    with_images = [p for p in posts if p["images"]]
    urls = [u for p in with_images for u in p["images"]]
    assert len(urls) == len(set(urls)), "the same image was attributed twice"
    assert 0 < len(with_images) < len(posts)


def test_an_image_host_outside_telegrams_cdns_is_refused():
    src = telegram.Telegram({"delay": 0.2})
    assert telegram.fetch_image(src, "https://evil.example/x.png") == b""
    assert telegram.fetch_image(src, "http://cdn1.telesco.pe/x.png") == b""
    assert telegram.fetch_image(src, "file:///etc/passwd") == b""


# --- the capability, end to end -------------------------------------------

def test_a_lure_that_hides_its_url_in_a_picture_is_still_caught(monkeypatch):
    gate, sup, resolver = parts()
    item = source.Item(text="scan to verify your account",
                       published_at="2026-11-20T10:00:00+00:00",
                       ref="chan/900",
                       images=("https://cdn1.telesco.pe/file/fake",))
    with open(os.path.join(FIX, "qr_lure.png"), "rb") as handle:
        payload = handle.read()
    monkeypatch.setattr(telegram, "fetch_image",
                        lambda src, url: payload)
    with tempfile.TemporaryDirectory() as tmp:
        conn = engine_store.init_db(os.path.join(tmp, "q.db"))
        store.init_schema(conn)
        out = collect.collect_channel(conn, OnePost(item), "chan", gate, sup,
                                      resolver, out_dir=tmp, images=True)
        # The text on its own says nothing about any institution.
        assert out["dropped"] == 1
        # The picture did.
        assert out["qr_payloads"] == 1 and out["qr_relevant"] == 1
        values = [r[0] for r in conn.execute("SELECT value FROM prose_leads")]
        assert values == ["laxmisunrise-nid-sample.vercel.app"]


def test_the_picture_is_never_stored():
    gate, sup, resolver = parts()
    item = source.Item(text="scan here", published_at=None, ref="chan/901",
                       images=("https://cdn1.telesco.pe/file/fake",))
    with open(os.path.join(FIX, "qr_lure.png"), "rb") as handle:
        payload = handle.read()
    real = telegram.fetch_image
    try:
        telegram.fetch_image = lambda src, url: payload
        with tempfile.TemporaryDirectory() as tmp:
            conn = engine_store.init_db(os.path.join(tmp, "q.db"))
            store.init_schema(conn)
            collect.collect_channel(conn, OnePost(item), "chan", gate, sup,
                                    resolver, out_dir=tmp, images=True)
            assert conn.execute(
                "SELECT COUNT(*) FROM prose_replay").fetchone()[0] == 0
            row = conn.execute(
                "SELECT minimised FROM prose_items LIMIT 1").fetchone()
            assert "image" in row["minimised"]
    finally:
        telegram.fetch_image = real


def test_images_are_opt_in():
    gate, sup, resolver = parts()
    item = source.Item(text="scan here", published_at=None, ref="chan/902",
                       images=("https://cdn1.telesco.pe/file/fake",))
    real = telegram.fetch_image
    calls = []
    try:
        telegram.fetch_image = lambda src, url: calls.append(url) or b""
        with tempfile.TemporaryDirectory() as tmp:
            conn = engine_store.init_db(os.path.join(tmp, "q.db"))
            store.init_schema(conn)
            collect.collect_channel(conn, OnePost(item), "chan", gate, sup,
                                    resolver, out_dir=tmp)
            assert calls == [], "an image was fetched without being asked for"
    finally:
        telegram.fetch_image = real


# --- the over-attribution bug the QR result exposed -----------------------

def test_a_shared_word_does_not_claim_a_second_institution():
    """`laxmisunrise-nid-sample.vercel.app` matched CB10 on `laxmisunrise`, which
    only CB10 claims, and MF13 on the bare stem `laxmi`, which both claim."""
    gate, _sup, _resolver = parts()
    verdict = gate.judge("laxmisunrise-nid-sample.vercel.app")
    assert set(verdict["assets"]) == {"CB10"}
    assert not verdict["ambiguous"]


def test_genuine_ambiguity_still_names_both():
    gate, _sup, _resolver = parts()
    for text in ("Laxmi customers please note", "Himalayan"):
        verdict = gate.judge(text)
        assert len(verdict["assets"]) > 1, text
        assert verdict["ambiguous"], text
