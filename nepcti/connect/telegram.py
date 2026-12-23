"""Public Telegram channels, read through the login-free web preview.

The arrangement was decided before any code: a dedicated account not linked to
anything else, used for demonstration only, and a bank deploying this tool
supplies its own. Nothing ships with the tool and nothing is shared.

This reads `t.me/s/<channel>`, which is the preview a browser gets with no
account at all, so the demonstration needs no credentials and carries no terms
exposure. The MTProto path adds history and search and brings the account
question with it; it is left for an operator who wants it and is not what ships
enabled.

Rate limits are not published and differ per account. Telethon's own
documentation puts the flood wait for history requests at roughly thirty
seconds per ten requests, and community reports say looping without pauses
escalates a flood wait into a ban. So the pacing here is deliberately slower
than anything else in the tool.

What is stored is the indicators the text yields and a reference to the channel
and post. **Never the message body and never an author.** Those are named in
the never-stored list, so the minimisation is enforced by the same code that
enforces it everywhere else rather than by this module remembering to.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request

from .. import safety, text as text_module
from . import base, textposts
from .registry import register

PREVIEW = "https://t.me/s/"


@register
class TelegramConnector(base.Connector):
    """Reads the public web preview of Telegram channels and extracts hostnames from posts."""
    id = "telegram"
    name = "Public Telegram channels (web preview)"
    kind = "chat"
    # `telegram_channel` is a channel named in a question file; `text` is the
    # older path that reads the channels set in the config.
    supports = frozenset({"text", "telegram_channel"})
    produces = frozenset({"text_post", "hostname"})
    # prose, which is a lead and never a verdict
    answers = frozenset({"text_mentions"})
    # Nothing is required: the preview needs no account, and the channels can
    # come from a question file rather than the config.
    requires = {"network": True, "account": False}
    risk = "high"
    risk_note = ("reads public channels only, through the login-free preview; "
                 "no account is used, nothing is posted, no message body or "
                 "author is stored, and the channels watched are configured by "
                 "the operator rather than discovered by this tool")
    # Far slower than anything else here. The limits are unpublished and a
    # loop without pauses turns a flood wait into a ban.
    rate = {"per_minute": 4, "per_day": 400}
    can_verify_empty = True

    def __init__(self, settings=None):
        super().__init__(settings)
        self.timeout = float(self.settings.get("timeout", 25.0))
        raw = self.settings.get("channels") or []
        if isinstance(raw, str):
            raw = [part.strip() for part in raw.split(",") if part.strip()]
        self.channels = [_clean_channel(name) for name in raw]
        self.channels = [name for name in self.channels if name]

    # A public channel that always has posts, so health can be checked before
    # any channel is configured.
    CANARY = "telegram"

    def configured(self) -> bool:
        """Return True when always, because the web preview needs no account."""
        return True

    def _fetch(self, channel: str):
        url = PREVIEW + urllib.parse.quote(channel, safe="")
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                     "Accept": "text/html"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return None, "rate limited"
            if exc.code == 404:
                return None, "no such public channel"
            return None, f"http {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return None, str(exc)[:120]
        return raw.decode("utf-8", errors="replace"), ""

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        started = time.monotonic()
        page, error = self._fetch(self.channels[0] if self.channels else self.CANARY)
        elapsed = int((time.monotonic() - started) * 1000)
        if page is None:
            return base.Health(base.DOWN, error, latency_ms=elapsed)
        if "tgme_widget_message" not in page:
            return base.Health(
                base.DOWN,
                "the preview carried no messages, so either the channel is "
                "private or the page's shape has changed",
                latency_ms=elapsed)
        return base.Health(base.UP, "the preview returned messages",
                           latency_ms=elapsed)

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        if not self.accepts(selector.type):
            return base.Result(base.FAILED,
                               detail=f"telegram does not take {selector.type}")
        if selector.type == "telegram_channel":
            return self._read_channel(selector)
        if not self.channels:
            return base.Result(
                base.NOT_COVERED,
                detail="no channels are configured, so no chat source is "
                       "being read")

        found, errors, read = [], [], 0
        for channel in self.channels[:10]:
            self._pace()
            page, error = self._fetch(channel)
            if page is None:
                errors.append(f"{channel}: {error}")
                continue
            read += 1
            for post in messages(page):
                extracted = text_module.extract(post["text"])
                if not (extracted["hosts"] or extracted["email_domains"]):
                    continue
                for host in extracted["hosts"]:
                    found.append(base.Observation(
                        type="hostname",
                        value=host,
                        connector=self.id,
                        selector=selector.value,
                        first_seen=post["at"],
                        source_ref=f"t.me/{channel}/{post['id']}"[:200],
                        # A name passed around in a channel is a candidate. It
                        # is also often defanged, which is itself evidence.
                        confidence=0.5,
                        extra={
                            "channel": channel,
                            "post": post["id"],
                            "defanged": extracted["defanged"],
                            "tricks": "; ".join(extracted["tricks"])[:300],
                            # Named so minimise drops them. The body and the
                            # author are never stored.
                            "message_body": post["text"],
                            "author": post.get("author", ""),
                        },
                    ))
            if len(found) >= 200:
                break

        if errors and not read:
            return base.Result(base.FAILED, detail="; ".join(errors)[:300])
        if not found:
            health = self.cached_health()
            if health.trusts_empty:
                return base.Result(
                    base.EMPTY_VERIFIED,
                    detail=f"{read} channels read, nothing extractable")
            return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail)
        return base.Result(base.OK, found,
                           detail=f"{read} channels read")


    def _read_channel(self, selector) -> base.Result:
        """One channel named in a question file, kept only where it names us."""
        channel = _clean_channel(selector.value)
        if not channel:
            return base.Result(base.FAILED, detail="not a channel name")
        self._pace()
        page, error = self._fetch(channel)
        if page is None:
            status = base.RATE_LIMITED if error == "rate limited" else base.FAILED
            return base.Result(status, detail=f"{channel}: {error}")
        posts = [(post["text"], f"t.me/{channel}/{post['id']}", post["at"])
                 for post in messages(page)]
        found, refused, relevant = textposts.observations(
            self.id, selector.value, posts, textposts.brand_words(self.settings),
            confidence=0.5)
        detail = (f"t.me/{channel}: {len(posts)} posts read, {relevant} name an "
                  f"institution" + (f", {refused} refused" if refused else ""))
        if found:
            return base.Result(base.OK, found, detail=detail)
        if not posts:
            return base.Result(base.EMPTY_UNVERIFIED,
                               detail=f"{channel}: the preview carried no posts")
        return base.Result(base.EMPTY_VERIFIED, detail=detail)

def _clean_channel(name) -> str:
    """A channel handle, with whatever decoration the operator pasted removed.

    A path is trimmed only when a known prefix was actually stripped. Trimming
    unconditionally turned "has/slash/parts!" into the handle "has", inventing
    a channel out of something that was not one.
    """
    value = safety.remove_control(str(name or "")).strip()
    had_prefix = False
    for prefix in ("https://t.me/s/", "https://t.me/", "http://t.me/s/",
                   "http://t.me/", "t.me/s/", "t.me/", "@"):
        if value.startswith(prefix):
            value = value[len(prefix):]
            had_prefix = prefix != "@"
            break
    if had_prefix:
        value = value.split("/")[0].split("?")[0]
    if not value or len(value) > 64:
        return ""
    if not all(char.isalnum() or char == "_" for char in value):
        return ""
    return value


# The preview wraps each message in a container carrying its own post
# identifier. Split rather than matched, because this is untrusted markup.
MESSAGE_MARK = 'class="tgme_widget_message_text'
TIME_MARK = '<time datetime="'
ID_MARK = 'data-post="'
REPLY_MARK = "tgme_widget_message_reply"


def messages(page: str, limit: int = 60) -> list:
    """The posts in a preview page: an id, a time and the text.

    Parsed per message, not by splitting the whole page three times and
    assuming the three lists line up. They do not: a real preview carries a
    reply block with its own <time>, so a reply's timestamp was being read as
    the message's own and every post after a reply was dated wrongly.

    Bounded throughout, because this is markup from a page the tool does not
    control.
    """
    out = []
    for chunk in page.split(ID_MARK)[1:][:limit]:
        post_id = chunk.split('"', 1)[0].split("/")[-1]
        body = _between(chunk, MESSAGE_MARK, "</div>")
        plain = _plain(body)
        if not plain:
            continue
        out.append({
            "id": safety.remove_control(post_id)[:32],
            # Taken from after the message text, which is where the preview
            # puts the message's own time. A reply's time sits before it.
            "at": safety.remove_control(_message_time(chunk))[:32],
            "text": plain,
        })
    return out


def _between(chunk: str, start: str, end: str) -> str:
    """The text between a marker and the next end marker, or empty."""
    if start not in chunk:
        return ""
    tail = chunk.split(start, 1)[1]
    tail = tail.split(">", 1)[1] if ">" in tail else ""
    return tail.split(end, 1)[0]


def _message_time(chunk: str) -> str:
    """The message's own timestamp, which follows its text.

    A reply block carries a <time> of its own and appears before the text, so
    taking the first one in the container read the wrong date.
    """
    after = chunk.split(MESSAGE_MARK, 1)[1] if MESSAGE_MARK in chunk else chunk
    if TIME_MARK in after:
        return after.split(TIME_MARK, 1)[1].split('"', 1)[0]
    # No time after the text: fall back to any in the container that is not
    # part of a reply block.
    for part in chunk.split(TIME_MARK)[1:]:
        before = chunk.split(TIME_MARK + part.split('"', 1)[0], 1)[0]
        if REPLY_MARK not in before[-400:]:
            return part.split('"', 1)[0]
    return ""


def _plain(fragment: str) -> str:
    """Markup out, text in, with a space where an element boundary was."""
    out, depth = [], 0
    for char in fragment[:20_000]:
        if char == "<":
            depth += 1
            out.append(" ")
        elif char == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(char)
    joined = "".join(out)
    for entity, plain in (("&nbsp;", " "), ("&amp;", "&"), ("&lt;", "<"),
                          ("&gt;", ">"), ("&quot;", '"'), ("&#39;", "'")):
        joined = joined.replace(entity, plain)
    return " ".join(joined.split())
