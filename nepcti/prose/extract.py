"""Pull well-formed values out of text, including the hidden forms.

A plain pattern finds `example.com` and misses every form that criminal and
security text actually uses. Somebody who wrote `example[.]com` believed the
name was dangerous, so **which trick was used is reported with what was
found**: the obfuscation is evidence about intent, not noise to be silently
cleaned away.

Six families are read: bracketed and parenthesised separators, the word "dot",
`hxxp` schemes, percent-encoding, hexadecimal and base64. The word " at " for
an address is deliberately **not** read, because "a page at example.com" and
"write to abuse at example.org" are grammatically identical and no validation
separates them.

No pattern runs over unbounded input. Text is capped before any scan.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

from .. import normalize

MAX_TEXT = 20000
MAX_VALUES = 200

# Separator disguises, in the order they are undone.
SEPARATORS = (
    ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."),
    ("(dot)", "."), ("{dot}", "."), (" dot ", "."), ("[:]", ":"),
    ("[/]", "/"), ("[@]", "@"), ("(@)", "@"), ("[at]", "@"),
)
SCHEMES = (("hxxps://", "https://"), ("hxxp://", "http://"),
           ("hXXps://", "https://"), ("hXXp://", "http://"),
           ("meow://", "http://"))

# Non-ASCII letters are included deliberately. An ASCII-only pattern did not
# merely miss `nаbilbank-verify.com` with a Cyrillic "а": it matched the tail
# and produced `verify.com`, a real and unrelated domain, which is a **false
# indicator** rather than a miss. A wrong name reaching hand-off is the worst
# outcome this parser can produce.
# Combining marks are included explicitly. Python's `re` has no Unicode
# property classes, and `\w` does not match category Mn or Mc, so a Devanagari
# label broke at its first vowel sign and `नेपाल.com` came out as `ल.com`: a
# truncated name, which is a **wrong** indicator rather than a partial one.
# `MARKS` is the Devanagari block's mark range plus the generic combining
# block, which covers the scripts this project actually meets.
MARKS = ("\u0900-\u0903\u093a-\u094f\u0951-\u0957\u0962\u0963"
         "\u0300-\u036f")
LABEL = r"[^\W_" + MARKS + "]"
HOST_RE = re.compile(
    r"((?:" + LABEL + r"(?:[\w" + MARKS + r"-]{0,61}" + LABEL + r")?\.){1,8}"
    r"[^\W\d_]{2,24})",
    re.UNICODE)


def _truncated(text: str, start: int) -> bool:
    """True when a match began in the middle of a name.

    Checked on the character before the match rather than with a lookbehind,
    because the character that caused the truncation is itself a combining
    mark and a lookbehind over word characters cannot see it.
    """
    if start == 0:
        return False
    before = text[start - 1]
    return (before in "-_.@" or before.isalnum()
            or unicodedata.category(before) in ("Mn", "Mc", "Me"))
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>\\]{4,400}", re.IGNORECASE)
IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
EMAIL_RE = re.compile(
    r"\b([a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24})\b",
    re.IGNORECASE)
ONION_RE = re.compile(r"\b([a-z2-7]{16,56}\.onion)\b", re.IGNORECASE)
B64_RE = re.compile(r"\b([A-Za-z0-9+/]{16,400}={0,2})\b")
HEX_RE = re.compile(r"\b((?:[0-9a-fA-F]{2}){8,200})\b")


def deobfuscate(text: str) -> tuple:
    """Undo the disguises and report which ones were present."""
    tricks, out = [], text
    for bad, good in SCHEMES:
        if bad in out:
            tricks.append("scheme")
            out = out.replace(bad, good)
    for bad, good in SEPARATORS:
        if bad in out:
            tricks.append("separator")
            out = out.replace(bad, good)
    if "%2e" in out.lower() or "%3a" in out.lower():
        tricks.append("percent")
        out = unquote(out)
    return out, sorted(set(tricks))


def _decoded_candidates(text: str) -> tuple:
    """Text hidden inside base64 or hex, and which encoding held it."""
    found, tricks = [], []
    for blob in B64_RE.findall(text)[:20]:
        pad = blob + "=" * (-len(blob) % 4)
        try:
            raw = base64.b64decode(pad, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if decoded.isprintable() and ("." in decoded or "@" in decoded):
            found.append(decoded)
            tricks.append("base64")
    for blob in HEX_RE.findall(text)[:20]:
        try:
            raw = bytes.fromhex(blob)
        except ValueError:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if decoded.isprintable() and "." in decoded:
            found.append(decoded)
            tricks.append("hex")
    return found, sorted(set(tricks))


def values(text: str) -> dict:
    """Every well-formed value in the text, with the tricks that hid them.

    Hostnames are kept only when their suffix is real, which is what stops
    `version.1.2` and `file.tar.gz` from becoming indicators.
    """
    text = (text or "")[:MAX_TEXT]
    plain, tricks = deobfuscate(text)
    hidden, more = _decoded_candidates(plain)
    tricks = sorted(set(tricks) | set(more))
    corpus = "\n".join([plain] + hidden)

    urls = _unique(URL_RE.findall(corpus))
    onions = _unique(m.lower() for m in ONION_RE.findall(corpus))
    emails = _unique(m.lower() for m in EMAIL_RE.findall(corpus))
    ips = _unique(ip for ip in IPV4_RE.findall(corpus) if _is_ipv4(ip))

    hosts, dropped, confusable = [], 0, {}
    email_hosts = {e.split("@", 1)[1] for e in emails}
    raw_hosts = [m.group(1).lower() for m in HOST_RE.finditer(corpus)
                 if not _truncated(corpus, m.start(1))]
    for host in _unique(raw_hosts):
        if host in onions or host in email_hosts:
            continue
        if not _has_real_suffix(host):
            dropped += 1
            continue
        hosts.append(host)
        # A name is reported as itself. What it imitates is recorded beside
        # it, never substituted for it: the folded form may not be registered,
        # so returning it as the indicator would be a different error.
        folded = normalize.fold(host)
        if folded != host:
            confusable[host] = folded
            tricks = sorted(set(tricks) | {"mixed_script"})

    return {
        "hosts": hosts,
        "urls": urls,
        "onions": onions,
        "emails": emails,
        "ips": ips,
        "tricks": tricks,
        "confusable_of": confusable,
        "dropped_unreal_suffix": dropped,
    }


def _unique(items) -> list:
    seen, out = set(), []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
        if len(out) >= MAX_VALUES:
            break
    return out


def _is_ipv4(value: str) -> bool:
    parts = value.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255
                                   and (p == "0" or not p.startswith("0"))
                                   for p in parts)


def _has_real_suffix(host: str) -> bool:
    """True when the name ends in a suffix the copied list knows.

    `split_suffix` returns four values: the registrable domain, the suffix,
    whether the suffix is a shared platform, and whether the suffix was known
    at all. An earlier version of this function unpacked it into two names and
    wrapped the result in a bare `except Exception: return False`, so the
    ValueError was swallowed and **every hostname was silently dropped**,
    including one of this project's confirmed indicators. The exception
    handling hid the bug, which is the failure the plan's section 6 exists to
    prevent, committed in this file.

    So nothing is caught here. A malformed host is handled by the caller or it
    is a crash worth seeing.
    """
    _domain, suffix, _platform, known = normalize.split_suffix(host)
    return bool(known) and bool(suffix)
