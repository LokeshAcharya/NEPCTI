"""Onion services named in a question file, read through Tor.

Switched off until the operator sets `enabled: true` in the config's
`connectors.onion` section, because contacting dark web services is a decision
for the institution (and, for the thesis, for the supervisor's ethics review),
not a default.

Two jobs, one code path:

- **check** (`max_depth: 0`): is this address reachable, and does its front
  page name one of our institutions.
- **crawl** (`max_depth` 1 to 3): follow links from that page, breadth first,
  within a fixed depth cap.

Controls, each enforced here rather than promised:

- every request goes through the SOCKS proxy with the name resolved inside the
  circuit (socks5h), so the host never looks an onion name up itself;
- at least five seconds between requests to one onion host;
- only text/html and text/plain are read, at most 2 MB, never an image or a
  script; links carrying a query string are not followed, so no form or search
  is ever submitted;
- an onion address on Ahmia's blacklist is never contacted, and when the
  blacklist is not loaded the crawl stays on the seed's own host and says so;
- a page the content filter refuses is dropped and its links are not followed;
- a page is kept only when it names one of our brands, and what is kept is its
  address, the brands and the clear-web hostnames on it. Never the page text.
"""

from __future__ import annotations

import html
import re
import socket
import ssl
import time
import urllib.parse
from collections import deque

from . import base, textposts
from .registry import register

MIN_DELAY = 5.0
MAX_BYTES = 2 * 1024 * 1024
ONION = re.compile(r"\b((?:[a-z2-7]{56})\.onion)\b", re.I)
HREF = re.compile(r"""href\s*=\s*["']([^"'#>]+)""", re.I)
DROP = re.compile(r"<(script|style|noscript)[^>]*>.*?</\1>", re.I | re.S)
TAG = re.compile(r"<[^>]+>")
# A short page with one of these is a gate, not content. Tested 8 Dec 2026:
# Dread shows an access queue, Pitch a JavaScript loader, PwnForums a bot check.
WALL = re.compile(r"access queue|placed in a queue|verify humanity|captcha|"
                  r"checking your browser|javascript is required|do not refresh|"
                  r"log ?in to continue|you must be logged in|ddos protection", re.I)


def _recv_exact(sock, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise OSError("the proxy closed the connection")
        data += chunk
    return data


def socks_connect(proxy: tuple, host: str, port: int, timeout: float):
    """A TCP connection to host:port through a SOCKS5 proxy, name resolved remotely."""
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if _recv_exact(sock, 2) != b"\x05\x00":
            raise OSError("the proxy is not a SOCKS5 proxy without authentication")
        name = host.encode("ascii")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name
                     + port.to_bytes(2, "big"))
        reply = _recv_exact(sock, 4)
        if reply[1] != 0:
            raise OSError(f"the onion service is unreachable (SOCKS error {reply[1]})")
        kind = reply[3]
        if kind == 1:
            _recv_exact(sock, 6)
        elif kind == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
        elif kind == 4:
            _recv_exact(sock, 18)
        return sock
    except Exception:
        sock.close()
        raise


def page_text(markup: str) -> str:
    """Return the visible text of an HTML page, without scripts or styles."""
    return " ".join(html.unescape(TAG.sub(" ", DROP.sub(" ", markup))).split())


def normalise_seed(value: str) -> str:
    """Normalise a seed address to an onion URL, defaulting to http, or return an empty string if it is not an onion address."""
    value = value.strip()
    if "://" not in value:
        value = "http://" + value
    parts = urllib.parse.urlsplit(value)
    host = (parts.hostname or "").lower()
    if not ONION.fullmatch(host):
        return ""
    return urllib.parse.urlunsplit((parts.scheme or "http", host,
                                    parts.path or "/", "", ""))


@register
class OnionConnector(base.Connector):
    """Crawls named onion pages through Tor and extracts text and hostnames. Off unless switched on."""
    id = "onion"
    name = "Onion services (through Tor)"
    kind = "darkweb"
    supports = frozenset({"onion"})
    produces = frozenset({"text_post", "hostname"})
    answers = frozenset({"darkweb_mentions"})
    requires = {"network": True, "credentials": ["enabled"], "tor": True}
    risk = "high"
    risk_note = ("contacts onion services through Tor; off until the operator "
                 "enables it; text pages only, blacklisted onions are never "
                 "contacted, and no page text is stored")
    rate = {"per_minute": 6, "per_day": 600}
    can_verify_empty = False

    def __init__(self, settings=None):
        super().__init__(settings)
        proxy = str(self.settings.get("proxy", "127.0.0.1:9050"))
        host, _, port = proxy.rpartition(":")
        self.proxy = (host or "127.0.0.1", int(port or 9050))
        self.timeout = float(self.settings.get("timeout", 60.0))
        self.delay = max(MIN_DELAY, float(self.settings.get("delay", MIN_DELAY)))
        self.max_depth = max(0, min(3, int(self.settings.get("max_depth", 1))))
        self.max_pages = max(1, min(100, int(self.settings.get("max_pages", 20))))
        self.blacklist_path = str(self.settings.get(
            "blacklist", "data/suppression/ahmia.bin"))
        self._last: dict = {}

    def configured(self) -> bool:
        """Return True when the operator has switched it on."""
        return self.settings.get("enabled") is True

    def health(self) -> base.Health:
        """Check the source with a known query and report whether it is up, down or needs configuration."""
        if not self.configured():
            return base.Health(
                base.NEEDS_CREDENTIALS,
                "switched off: set connectors.onion.enabled to true once "
                "contacting onion services has been approved")
        started = time.monotonic()
        try:
            sock = socket.create_connection(self.proxy, timeout=10)
            sock.sendall(b"\x05\x01\x00")
            ok = _recv_exact(sock, 2) == b"\x05\x00"
            sock.close()
        except OSError as exc:
            return base.Health(
                base.DOWN, f"Tor is not answering on {self.proxy[0]}:"
                f"{self.proxy[1]} ({str(exc)[:80]}); start tor first")
        elapsed = int((time.monotonic() - started) * 1000)
        if not ok:
            return base.Health(base.DOWN, "the proxy did not speak SOCKS5",
                               latency_ms=elapsed)
        return base.Health(base.UP, "Tor is answering", latency_ms=elapsed)

    def _get(self, url: str) -> tuple:
        """(status, content type, body) for one GET, or raises OSError."""
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        wait = self._last.get(host, 0) + self.delay - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last[host] = time.monotonic()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        sock = socks_connect(self.proxy, host, port, self.timeout)
        try:
            if parts.scheme == "https":
                # The onion address already authenticates the service.
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, server_hostname=host)
            path = parts.path or "/"
            sock.sendall((f"GET {path} HTTP/1.0\r\nHost: {host}\r\n"
                          "User-Agent: Mozilla/5.0\r\n"
                          "Accept: text/html,text/plain\r\n"
                          "Connection: close\r\n\r\n").encode("ascii", "ignore"))
            data = b""
            while len(data) < MAX_BYTES:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        finally:
            sock.close()
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1", "replace").split("\r\n")
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            raise OSError("not an HTTP response")
        headers = {}
        for line in lines[1:]:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
        return status, headers, body

    def _blacklist(self):
        try:
            from ..prose import onions
            listing = onions.Blacklist(self.blacklist_path)
            return listing if listing.ready else None
        except Exception:                               # noqa: BLE001
            return None

    def search(self, selector, window=None, budget=None) -> base.Result:
        """Collect for one selector, returning a Result with the items found or the reason for failure."""
        from ..prose import refuse

        if not self.accepts(selector.type):
            return base.Result(base.FAILED, detail=f"onion does not take {selector.type}")
        if not self.configured():
            return base.Result(base.NOT_COVERED,
                               detail="the onion collector is switched off")
        seed = normalise_seed(selector.value)
        if not seed:
            return base.Result(base.FAILED, detail="not a v3 onion address")
        seed_host = urllib.parse.urlsplit(seed).hostname
        blacklist = self._blacklist()
        if blacklist and blacklist.banned(seed_host):
            return base.Result(base.NOT_COVERED,
                               detail="this address is on Ahmia's blacklist and "
                                      "is never contacted")
        brands = textposts.brand_words(self.settings)

        frontier = deque([(seed, 0)])
        seen = {seed}
        found, fetched, unreachable, refused, skipped, walled = [], 0, 0, 0, 0, 0
        notes = []
        if blacklist is None and self.max_depth:
            notes.append("blacklist not loaded, so the crawl stayed on the seed's host")
        while frontier and fetched < self.max_pages:
            url, depth = frontier.popleft()
            try:
                status, headers, body = self._get(url)
            except OSError as exc:
                unreachable += 1
                if url == seed:
                    return base.Result(base.FAILED,
                                       detail=f"{seed_host}: {str(exc)[:120]}")
                continue
            fetched += 1
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                target = urllib.parse.urljoin(url, headers["location"])
                if urllib.parse.urlsplit(target).hostname == urllib.parse.urlsplit(url).hostname \
                        and target not in seen:
                    seen.add(target)
                    frontier.appendleft((target, depth))
                continue
            kind = headers.get("content-type", "").split(";")[0].strip().lower()
            if status != 200 or kind not in ("text/html", "text/plain", ""):
                skipped += 1
                continue
            markup = body.decode("utf-8", "replace")
            text = page_text(markup) if kind != "text/plain" else markup
            if refuse.check(text)["refused"]:
                refused += 1
                continue
            if len(text.split()) < 200 and WALL.search(text):
                walled += 1
                # depth 0 covers the seed after an http-to-https redirect,
                # which is how Dread answers.
                if depth == 0:
                    return base.Result(
                        base.EMPTY_UNVERIFIED,
                        detail=f"{seed_host}: blocked by an access queue, bot "
                               "check or login, so nothing behind it could be "
                               "read; a person with a browser is needed")
                continue
            posts = [(text, url, "")]
            kept, _, _ = textposts.observations(self.id, selector.value, posts,
                                                brands, confidence=0.3)
            found.extend(kept)
            if depth >= self.max_depth:
                continue
            for href in HREF.findall(markup):
                target = urllib.parse.urljoin(url, href.strip())
                parts = urllib.parse.urlsplit(target)
                host = (parts.hostname or "").lower()
                if parts.query or parts.scheme not in ("http", "https"):
                    continue
                if not host.endswith(".onion") or not ONION.fullmatch(host):
                    continue
                if host != seed_host:
                    if blacklist is None or blacklist.banned(host):
                        continue
                target = urllib.parse.urlunsplit((parts.scheme, host,
                                                  parts.path or "/", "", ""))
                if target not in seen:
                    seen.add(target)
                    frontier.append((target, depth + 1))

        detail = (f"{seed_host}: {fetched} pages read, {unreachable} unreachable"
                  + (f", {refused} refused" if refused else "")
                  + (f", {skipped} not text" if skipped else "")
                  + (f", {walled} behind a gate" if walled else "")
                  + (f"; {'; '.join(notes)}" if notes else ""))
        if found:
            return base.Result(base.OK, found, detail=detail)
        return base.Result(base.EMPTY_UNVERIFIED, detail=detail)
