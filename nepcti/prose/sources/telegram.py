"""Telegram public channels, read through the login-free web preview.

`t.me/s/<channel>` is what a browser with no account is served. Verified 29
November 2026: twenty posts per page with stable ids and ISO timestamps, and
**`?before=<id>` pages backwards through history**, which the project's earlier
notes said was not possible. So history needs no account, no token and no
joining, and MTProto becomes an upgrade for per-message metadata and in-channel
search rather than a prerequisite.

The per-message parsing follows `nepcti/connect/telegram.py`, which paid for
one specific bug: a reply block carries a `<time>` of its own and sits *before*
the message text, so taking the first timestamp in a container dated every post
after a reply wrongly. The message's own time follows its text.

Nothing here is parsed with an HTML parser. The markup belongs to a page this
tool does not control, so every read is a bounded split.
"""
from __future__ import annotations

import html as html_mod
import http.client
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from ... import text as textmod
from .. import settings as conf
from .. import source, store

BASE = "https://t.me/s/"
ALLOWED_SCHEME = "https"
ALLOWED_HOST = "t.me"
# A channel name is an identifier, not a path. Telegram usernames are
# alphanumeric with underscores, so anything else is refused rather than
# escaped: there is no legitimate channel containing a slash, a dot or a
# percent sign, and allowing one would let a target walk out of the base URL.
TARGET_OK = re.compile(r"\A[A-Za-z0-9_]{3,64}\Z")
MAX_PAGE_BYTES = 2 * 1024 * 1024

ID_MARK = 'data-post="'
MESSAGE_MARK = 'class="tgme_widget_message_text'
TIME_MARK = '<time datetime="'

# A page that is a preview always carries at least one post container. A page
# that parses but has no container is a changed endpoint, a login wall or an
# error page, and that is a failure rather than an empty channel.
SHAPE_MARK = "tgme_widget_message"

URL_RE = re.compile(r'https?://[^\s"<>\']{4,300}')
# Telegram serves preview media from its own CDNs. A post controls what its
# `img src` points at, so the host is checked against this set before anything
# is fetched: otherwise a hostile post chooses what this tool connects to,
# which is the `file://` lesson from the page fetcher in another shape.
IMAGE_HOSTS = ("telesco.pe", "cdn-telegram.org", "telegram.org")
# Only the post's own photo wrapper. An earlier version also read every
# `<img src>` in the container and so collected the channel avatar once per
# post: twenty posts each reported the same two images, which would have
# fetched one avatar twenty times and attributed it to twenty different posts.
# The fixture had already said so, 3 photo backgrounds against 22 img tags.
IMAGE_RE = re.compile(
    r"tgme_widget_message_photo_wrap[^>]{0,400}?"
    r"background-image:url\(['\"]?(https://[^)'\"]{8,400})",
    re.IGNORECASE)
MAX_IMAGE_BYTES = 3 * 1024 * 1024
TAG_RE = re.compile(r"<[^>]{0,400}>")


class Telegram(source.Source):
    """Public Telegram channels read through their web preview, without an account."""
    name = "telegram"
    canary = "telegram"          # the official channel; posts regularly
    requires = {"network": True}

    def __init__(self, settings: dict | None = None):
        self.settings = settings or {}
        # Validated rather than coerced, because a typo in a config file is
        # the normal case and a bare ValueError from a constructor names
        # neither the setting nor the file.
        self.timeout = conf.number(self.settings, "timeout", 20.0, 1.0, 120.0)
        # Far slower than anything else here. Telegram publishes no limits for
        # the preview, so the pacing is chosen to be unremarkable rather than
        # to be fast, and a floor is enforced: `delay: -1` was accepted and
        # silently removed the pacing altogether.
        self.delay = conf.number(self.settings, "delay", 1.5, 0.2, 60.0)
        self.page_limit = conf.whole(self.settings, "page_limit", 5, 1, 200)
        self._last = 0.0

    # --- transport ---------------------------------------------------------

    def _get(self, url: str) -> tuple:
        return self._get_raw(url, MAX_PAGE_BYTES)

    def _get_raw(self, url: str, cap: int) -> tuple:
        # Checked immediately before the open, not where the URL was built.
        # `fetch` is public, so a later caller could hand this a `file://`
        # URL and read the filesystem through a function whose name says it
        # talks to the network.
        parts = urllib.parse.urlsplit(url)
        allowed_hosts = (ALLOWED_HOST,) + IMAGE_HOSTS
        if parts.scheme != ALLOWED_SCHEME or not any(
                parts.hostname == h or (parts.hostname or "").endswith("." + h)
                for h in allowed_hosts):
            return b"", "refused scheme or host", 0
        gap = self.delay - (time.monotonic() - self._last)
        if gap > 0:
            time.sleep(gap)
        # noqa on the open below, not on the rule: the scheme and host were
        # checked at the top of this function and `test_bug12_*` proves the
        # refusal. A static analyser cannot see a guard it did not evaluate,
        # so the audit it asks for is recorded here rather than silenced in
        # configuration, where it would also cover code that has no guard.
        request = urllib.request.Request(   # noqa: S310
            url, headers={"User-Agent": "chatter/0.1 (research)",
                          "Accept-Language": "en"})
        started = time.monotonic()
        try:
            with urllib.request.urlopen(          # noqa: S310
                    request, timeout=self.timeout) as response:
                raw = response.read(cap)
            return raw, "", int((time.monotonic() - started) * 1000)
        except urllib.error.HTTPError as exc:
            return b"", "http %d" % exc.code, int((time.monotonic() - started) * 1000)
        except (urllib.error.URLError, http.client.HTTPException, OSError,
                socket.timeout, ssl.SSLError, ValueError) as exc:
            # Named rather than broad. These are what a network fetch really
            # raises. Catching `Exception` here would also catch a TypeError
            # in this file and report a bug in my own code as a dead host.
            return b"", type(exc).__name__, int((time.monotonic() - started) * 1000)
        finally:
            self._last = time.monotonic()

    # --- contract ----------------------------------------------------------

    def health(self) -> source.Health:
        """Ask the canary. An empty answer from a channel known to post is a
        broken source, not a quiet channel."""
        raw, err, _ = self._get(BASE + self.canary)
        if err:
            return source.Health(source.DOWN, err)
        page = raw.decode("utf-8", "replace")
        try:
            self.check_shape(page)
        except source.ShapeError as exc:
            return source.Health(source.DOWN, str(exc))
        found = len(messages(page))
        if found == 0:
            return source.Health(source.DOWN, "canary returned no posts")
        return source.Health(source.UP, "canary returned %d posts" % found)

    def check_shape(self, page) -> None:
        """Raise ShapeError if the page has no post container, which means the preview format changed."""
        if SHAPE_MARK not in page:
            raise source.ShapeError(
                "no post container in %d bytes: endpoint changed, or a wall"
                % len(page))

    def fetch(self, target: str, marker: str = "") -> source.Result:
        """One page of a channel. `marker` pages backwards when supplied."""
        if not TARGET_OK.match(target or ""):
            return source.Result(source.FAILED,
                                 detail="refused channel name")
        if marker and not marker.isdigit():
            return source.Result(source.FAILED, detail="refused marker")
        url = BASE + target + (("?before=" + marker) if marker else "")
        raw, err, ms = self._get(url)
        if err:
            if "http 429" in err:
                return source.Result(source.RATE_LIMITED, detail=err, ms=ms)
            return source.Result(source.FAILED, detail=err, ms=ms)
        page = raw.decode("utf-8", "replace")
        try:
            self.check_shape(page)
        except source.ShapeError as exc:
            return source.Result(source.FAILED, detail=str(exc), ms=ms)
        posts = messages(page)
        if not posts:
            # The shape was right, so the source is working and this really is
            # the end of the channel's history.
            return source.Result(source.EMPTY_VERIFIED,
                                 detail="no posts on this page", ms=ms)
        items = tuple(
            source.Item(text=p["text"], published_at=p["at"] or None,
                        ref="%s/%s" % (target, p["id"]),
                        urls=tuple(p["urls"]),
                        images=tuple(p["images"]))
            for p in posts)
        return source.Result(source.OK, items=items, raw=raw,
                             detail="%d posts" % len(items), ms=ms)

    # --- paging ------------------------------------------------------------

    def walk_back(self, target: str, start_marker: str = "",
                  pages: int | None = None) -> list:
        """Page backwards through history, newest page first.

        The base page is the newest, so `?after=` has nothing to return and is
        not used. Verified: `?before=<lowest id seen>` yields the twenty posts
        before it.
        """
        limit = self.page_limit if pages is None else pages
        marker, out = start_marker, []
        for _ in range(max(1, limit)):
            result = self.fetch(target, marker)
            out.append(result)
            if result.outcome != source.OK:
                break
            ids = [int(i.ref.rsplit("/", 1)[1]) for i in result.items
                   if i.ref.rsplit("/", 1)[1].isdigit()]
            if not ids:
                break
            marker = str(min(ids))
            if min(ids) <= 1:
                break
        return out


# --- parsing ---------------------------------------------------------------

def messages(page: str, limit: int = 60) -> list:
    """Posts on a preview page: id, time, plain text and links.

    Parsed per message rather than by splitting the page three times and
    assuming the lists line up. They do not, because of the reply block.
    """
    out = []
    for chunk in page.split(ID_MARK)[1:][:limit]:
        post_id = chunk.split('"', 1)[0].split("/")[-1]
        if not post_id.isdigit():
            continue
        body = _between(chunk, MESSAGE_MARK, "</div>")
        plain = _plain(body)
        if not plain:
            continue
        out.append({
            "id": post_id[:32],
            "at": _message_time(chunk)[:40],
            "text": plain,
            "urls": _urls(body),
            "images": _images(chunk),
        })
    return out


def _between(chunk: str, start: str, end: str) -> str:
    if start not in chunk:
        return ""
    tail = chunk.split(start, 1)[1]
    tail = tail.split(">", 1)[1] if ">" in tail else ""
    return tail.split(end, 1)[0]


def _message_time(chunk: str) -> str:
    """The message's own time, which follows its text, not a reply's."""
    after = chunk.split(MESSAGE_MARK, 1)[1] if MESSAGE_MARK in chunk else chunk
    if TIME_MARK in after:
        return after.split(TIME_MARK, 1)[1].split('"', 1)[0]
    if TIME_MARK in chunk:
        return chunk.split(TIME_MARK, 1)[1].split('"', 1)[0]
    return ""


def _plain(body: str) -> str:
    """Markup to readable text, then reduced to what a reader can see."""
    broken = body.replace("<br/>", "\n").replace("<br>", "\n")
    stripped = TAG_RE.sub(" ", broken)
    return textmod.for_prompt(html_mod.unescape(stripped), budget=8000)


def _images(chunk: str) -> tuple:
    """Image URLs in one post, restricted to Telegram's own CDNs."""
    found, seen = [], set()
    for url in IMAGE_RE.findall(chunk)[:20]:
        if not url or url in seen:
            continue
        host = url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if not any(host == h or host.endswith("." + h) for h in IMAGE_HOSTS):
            continue
        seen.add(url)
        found.append(url)
    return tuple(found[:6])


def _urls(body: str) -> list:
    found, seen = [], set()
    for match in URL_RE.findall(html_mod.unescape(body))[:50]:
        clean = match.rstrip(').,"\'')
        if clean not in seen:
            seen.add(clean)
            found.append(clean)
    return found


def fetch_image(src, url: str) -> bytes:
    """One image, bounded, from a Telegram CDN only. Never stored.

    Returns the bytes for immediate decoding. The caller discards them: the
    minimisation rule forbids keeping a picture, and it does not forbid
    reading one and keeping the URL a QR code was hiding.
    """
    host = url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    if not url.startswith("https://") or not any(
            host == h or host.endswith("." + h) for h in IMAGE_HOSTS):
        return b""
    raw, err, _ms = src._get_raw(url, MAX_IMAGE_BYTES)
    return b"" if err else raw


# --- ingestion -------------------------------------------------------------

def ingest(conn, src: Telegram, target: str, result: source.Result,
           out_dir: str, raw: bytes = b"") -> dict:
    """Record what a fetch produced. Text is never stored.

    `items` holds hashes, clocks and a reference. The message body lives in
    the replay store for the window of the run and nowhere else, which is what
    lets a finding be reproduced without holding other people's conversations
    in the database.
    """
    import hashlib
    import json

    from .. import refuse

    # Before anything is written. The relevance gate is no protection here: a
    # post advertising material that must not be held would pass it, because
    # the institution's name is in the post. So the refusal runs first, the
    # item is counted and not stored, and the raw page is not stored either
    # when it carries such a post, because the page contains it.
    refused = []
    for item in result.items:
        verdict = refuse.check(item.text or "")
        if verdict["refused"]:
            refused.append(verdict["category"])
    if refused:
        for category in sorted(set(refused)):
            refuse.record(conn, src.name, target, category)
        return {"seen": len(result.items), "new": 0,
                "outcome": "refused_content", "refused": len(refused)}

    if raw:
        store.replay_put(conn, src.name, target, raw, out_dir)

    new = 0
    for item in result.items:
        content = item.content_hash()
        url_hash = (hashlib.sha256(
            "\n".join(sorted(_canonical_url(u) for u in item.urls))
            .encode("utf-8")).hexdigest() if item.urls else None)
        row = conn.execute("SELECT 1 FROM prose_items WHERE content_hash = ?",
                           (content,)).fetchone()
        if row:
            continue
        conn.execute(
            "INSERT INTO prose_items (id, source, source_detail, published_at,"
            " ingested_at, processed_at, content_hash, url_hash, ref, status,"
            " minimised) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (content[:32], src.name, target, item.published_at,
             source.now(), None, content, url_hash, item.ref, "new",
             json.dumps(["text", "author"])))
        new += 1

    store.record_fetch(conn, src.name, target, result.outcome, result.detail,
                       len(result.items), new, result.ms)
    return {"seen": len(result.items), "new": new, "outcome": result.outcome}


def _canonical_url(url: str) -> str:
    """Lower the host, drop tracking parameters and the fragment."""
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.lower()[:300]
    drop = {"utm_source", "utm_medium", "utm_campaign", "utm_term",
            "utm_content", "fbclid", "gclid", "ref", "igshid"}
    query = urlencode([(k, v) for k, v in parse_qsl(parts.query)
                       if k.lower() not in drop])
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(),
                       parts.path, query, ""))[:300]
