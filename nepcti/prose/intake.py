"""What a person brings in by hand, from a platform that permits nothing.

Facebook, Instagram, WhatsApp and TikTok are where a Nepali bank's customers
actually are, and all four refuse automated collection: the terms forbid it,
the endpoints need a credential, and a credential belongs to a person rather
than to a tool. A small team's honest answer is not to automate them. It is
for an analyst to look with their own eyes, in their own browser, under their
own account, and hand the tool what they saw.

That keeps three things straight that an automated collector confuses. The
**decision to look** stays with a person, so nothing is collected that nobody
chose to collect. **No terms are accepted** by this tool and **no credential is
held** by it. And the **provenance is honest**: a saved page is evidence that
an analyst saw something, not evidence of when it was published, so the post's
date is something the analyst states or something this tool leaves empty. It
never guesses.

What it accepts, and what it refuses to read even when present:

- a **saved page** (`.html`), with scripts, styles and comments dropped before
  the text is read, and no subresource ever fetched;
- a **paste** (`.txt`, `.md`);
- a **recorded session** (`.har`), from which **only response bodies of text
  content types** are read. A HAR carries the analyst's own cookies and
  `Authorization` headers, which is why request headers are not parsed at all.
  The code to read them is absent rather than disabled.

What survives afterwards is what the rest of the pipeline keeps: claims,
indicators and leads. The page body is **not stored**, because storing it would
put somebody's name, photograph or phone number in a database that has no
column for it and no retention rule covering it. The file's SHA-256 is stored,
so the analyst can prove later which file produced a finding.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import html.parser
import json
import os

from . import pipeline
from . import source as source_mod

TEXT_SUFFIXES = {".txt", ".md", ".text"}
HTML_SUFFIXES = {".html", ".htm"}
HAR_SUFFIXES = {".har"}
JSON_SUFFIXES = {".json"}

# Anything whose text is not the point, and whose contents are code.
SKIP_TAGS = {"script", "style", "noscript", "template", "svg", "head"}

# A saved page from a social platform is routinely a few megabytes of markup.
MAX_BYTES = 24 * 1024 * 1024
# What one hand-over may contribute, so a single enormous file cannot flood the
# analyst queue with one person's timeline.
MAX_TEXT = 200_000

TEXT_CONTENT = ("application/json", "text/plain", "text/html",
                "application/javascript", "text/javascript")


class _Text(html.parser.HTMLParser):
    """Visible text only, with the code dropped."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        """Skip script and style blocks and keep link targets."""
        if tag in SKIP_TAGS:
            self._skip += 1
            return
        # A saved page keeps the link targets, and a phishing page's own links
        # are worth more than its prose.
        if self._skip == 0 and tag == "a":
            for name, value in attrs:
                if name == "href" and value:
                    self.parts.append(value)

    def handle_endtag(self, tag):
        """Leave a skipped block."""
        if tag in SKIP_TAGS and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        """Keep visible text."""
        if self._skip == 0 and data.strip():
            self.parts.append(data.strip())

    def text(self) -> str:
        """Return the collected text, one part per line."""
        return "\n".join(self.parts)


def text_from_html(raw: bytes) -> str:
    """Return the visible text and link targets of a saved HTML page."""
    parser = _Text()
    try:
        parser.feed(raw.decode("utf-8", errors="replace"))
    except (AssertionError, ValueError, RecursionError):
        # Named rather than broad, because this arm's rule is that a handler
        # must not turn a parse failure into an ordinary empty answer. These
        # three are what HTMLParser actually raises on a saved social page:
        # an internal assertion on malformed markup, a bad numeric character
        # reference, and deep nesting. Whatever was parsed before the break is
        # still worth reading, and anything else propagates.
        pass
    return parser.text()[:MAX_TEXT]


def text_from_har(raw: bytes) -> tuple:
    """Response bodies only, and only the textual ones.

    Request headers are never parsed. A HAR recorded while signed in carries
    the analyst's session cookie and bearer token, and the safe way to not
    store a credential is to not read it.
    """
    try:
        body = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return "", "the file is not valid HAR"
    entries = (body.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        return "", "the file has no HAR entries"
    parts, skipped, undecodable = [], 0, 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        response = entry.get("response")
        if not isinstance(response, dict):
            continue
        content = response.get("content")
        if not isinstance(content, dict):
            continue
        mime = str(content.get("mimeType") or "").split(";")[0].strip().lower()
        if not mime.startswith(TEXT_CONTENT):
            skipped += 1
            continue
        text = content.get("text")
        if not isinstance(text, str) or not text.strip():
            continue
        # The HAR format carries an `encoding` field, and both Chrome and
        # Firefox set it to base64 for some response bodies. Measured before
        # this branch existed: a base64 JSON body was read as literal base64,
        # so the hostname inside it was lost and the base64 string itself was
        # handed to the extractor as if it were prose.
        if str(content.get("encoding") or "").strip().lower() == "base64":
            try:
                text = base64.b64decode(text, validate=True).decode(
                    "utf-8", errors="replace")
            except (binascii.Error, ValueError):
                undecodable += 1
                continue
        parts.append(text if mime != "text/html" else text_from_html(text.encode()))
    joined = "\n".join(parts)[:MAX_TEXT]
    detail = f"{len(parts)} textual responses read, {skipped} skipped"
    if undecodable:
        detail += f", {undecodable} declared base64 and could not be decoded"
    return joined, detail


IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg"}


def read_file(path: str) -> dict:
    """Read one handed-over file into text, with no network of any kind."""
    if not os.path.exists(path):
        return {"outcome": source_mod.FAILED, "detail": "no such file"}
    size = os.path.getsize(path)
    if size == 0:
        return {"outcome": source_mod.FAILED, "detail": "the file is empty"}
    if size > MAX_BYTES:
        return {"outcome": source_mod.FAILED,
                "detail": f"the file is {size:,} bytes, over the {MAX_BYTES:,} limit"}
    with open(path, "rb") as handle:
        raw = handle.read(MAX_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    suffix = os.path.splitext(path)[1].lower()
    detail = ""
    if suffix in HTML_SUFFIXES:
        text, kind = text_from_html(raw), "saved page"
    elif suffix in HAR_SUFFIXES:
        text, detail = text_from_har(raw)
        kind = "recorded session"
    elif suffix in TEXT_SUFFIXES:
        text, kind = raw.decode("utf-8", errors="replace")[:MAX_TEXT], "paste"
    elif suffix in JSON_SUFFIXES:
        text = html.unescape(raw.decode("utf-8", errors="replace"))[:MAX_TEXT]
        kind = "export"
    elif suffix in IMAGE_SUFFIXES:
        # Only a QR code is read from a picture; its words are not.
        from . import qr
        if not qr.available():
            return {"outcome": source_mod.NOT_COVERED,
                    "detail": "reading a QR code needs Pillow and pyzbar:"
                              " pip install pillow pyzbar"}
        text = "\n".join(str(code) for code in qr.decode_image(raw))[:MAX_TEXT]
        kind = "QR code"
        detail = "" if text else "no QR code was found in the picture"
    else:
        return {"outcome": source_mod.NOT_COVERED,
                "detail": f"this tool does not read {suffix or 'files with no suffix'}"}
    if not text.strip():
        # Not a failure: a page can genuinely carry no readable text, and that
        # is a different statement from a file that could not be read.
        return {"outcome": source_mod.EMPTY_VERIFIED, "kind": kind,
                "sha256": digest, "bytes": size, "text": "",
                "detail": detail or "the file holds no readable text"}
    return {"outcome": source_mod.OK, "kind": kind, "sha256": digest,
            "bytes": size, "text": text, "detail": detail}


def submit(conn, path: str, platform: str, gate, published_at: str = "",
           note: str = "", suppressor=None, resolver=None, onion_filter=None,
           invites: bool = False) -> dict:
    """Run one handed-over file through the ordinary pipeline.

    `platform` is what the analyst says it came from, and `published_at` is
    what the analyst says the post was dated. Neither is inferred: a saved page
    proves an analyst saw something, and nothing more than that.
    """
    platform = (platform or "").strip().lower()
    if not platform:
        return {"outcome": source_mod.FAILED,
                "detail": "the analyst has to say which platform this came from,"
                          " because nothing here can tell"}
    read = read_file(path)
    if read["outcome"] != source_mod.OK:
        return read
    source_name = f"analyst_{platform}"[:60]
    digest = read["sha256"]
    item_id = f"intake:{digest[:16]}"

    # The same file handed over twice is the same observation, not a second
    # sighting. Without this an analyst re-sending a file would corroborate
    # their own evidence, which is the one thing corroboration must not mean.
    seen = conn.execute("SELECT id FROM prose_items WHERE content_hash = ?",
                        (digest,)).fetchone()
    if seen:
        # The stored row keeps what was said the first time, so reporting the
        # platform just typed would claim this hand-over changed something it
        # did not. If the analyst now names a different platform, say so
        # rather than quietly keeping either one.
        first = conn.execute(
            "SELECT platform, published_at FROM prose_intake WHERE sha256 = ?",
            (digest,)).fetchone()
        recorded = (first["platform"] if first else platform) or platform
        detail = ("this exact file was handed over before, so it was recorded"
                  " once and not counted twice")
        if recorded != platform:
            detail += (f"; it is recorded against {recorded} rather than"
                       f" {platform}, which is unchanged")
        return {"outcome": source_mod.OK, "item_id": seen["id"],
                "sha256": digest, "kind": read["kind"], "platform": recorded,
                "already_seen": True, "analysis": None,
                "published_at": (first["published_at"] if first else "") or "",
                "dated": bool(first and first["published_at"]),
                "detail": detail}

    conn.execute(
        "INSERT INTO prose_items (id, source, source_detail, published_at,"
        " source_seen_at, ingested_at, content_hash, ref, status, minimised)"
        " VALUES (?,?,?,?,?,?,?,?,'new',?)",
        # `source_seen_at` stays null on purpose. A saved page has no source
        # clock: the platform never told us when it noticed anything, and the
        # file's own timestamp is the analyst's filesystem.
        (item_id, source_name, platform, published_at or None, None,
         source_mod.now(), digest, os.path.basename(path),
         json.dumps(["contents", "author"])))

    analysed = pipeline.process(conn, item_id, source_name, read["text"], gate,
                                suppressor, resolver, onion_filter,
                                invites=invites)
    conn.execute(
        "INSERT OR REPLACE INTO prose_intake (item_id, sha256, path, platform,"
        " kind, bytes, published_at, note, ingested_at, processed_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (item_id, digest, os.path.basename(path), platform,
         read["kind"], read["bytes"], published_at or None, note[:300] or None,
         source_mod.now(), source_mod.now()))
    conn.commit()
    return {"outcome": source_mod.OK, "item_id": item_id,
            "sha256": digest, "kind": read["kind"], "already_seen": False,
            "platform": platform, "detail": read["detail"],
            "published_at": published_at or "",
            "dated": bool(published_at), "analysis": analysed}


def history(conn, limit: int = 50) -> list:
    """Return the most recent hand-overs, newest first."""
    return [dict(row) for row in conn.execute(
        "SELECT * FROM prose_intake ORDER BY ingested_at DESC LIMIT ?",
        (limit,))]
