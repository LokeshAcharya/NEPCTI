"""Input validation and output encoding for untrusted names.

See SECURITY.md. Hostnames reaching this module are chosen by an attacker, so
validation is done with explicit loops rather than regular expressions (C2) and
each output format gets its own escape step (C4).
"""

from __future__ import annotations

import json
import string

HOST_CHARS = frozenset(string.ascii_lowercase + string.digits + "-")
MAX_HOST_LEN = 253
MAX_LABEL_LEN = 63
MAX_INPUT_LEN = 2048

CONTROL = frozenset(chr(c) for c in range(0x20)) | {chr(0x7F)}
CONTROL |= frozenset(chr(c) for c in range(0x80, 0xA0))

# Characters that reorder how the rest of a string is displayed. These are
# format characters, not control characters, so they survive a naive filter and
# then rewrite the output: a filename ending "invoice<U+202E>fdp.exe" appears in
# a terminal or a browser as "invoiceexe.pdf". A tool that reports this trick
# must not reproduce it while doing so.
BIDI = frozenset(chr(c) for c in (
    0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069, 0x061C,
))
CONTROL |= BIDI


class UnsafeValue(ValueError):
    """Raised when a value cannot be made safe for an output format."""


def is_valid_hostname(host) -> bool:
    """True only for a canonical ASCII hostname (C1)."""
    if not isinstance(host, str):
        return False
    if not host or len(host) > MAX_HOST_LEN:
        return False
    if host != host.lower():
        return False
    if host.startswith(".") or host.endswith("."):
        return False
    if ".." in host:
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL_LEN:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        for ch in label:
            if ch not in HOST_CHARS:
                return False
    return True


def require_hostname(host) -> str:
    """Return host unchanged if it is a canonical hostname, otherwise raise UnsafeValue."""
    if not is_valid_hostname(host):
        raise UnsafeValue(f"not a canonical hostname: {describe(host)}")
    return host


def truncate_input(value) -> str:
    """Bound the size of anything coming from outside (C7)."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    return text[:MAX_INPUT_LEN]


def strip_control(value) -> str:
    """For output: replace control characters with a visible mark (C4).

    Replacing rather than deleting is deliberate. A reader should be able to
    see that something was taken out of a name, which is why a filename that
    arrived carrying a direction override is shown with a `?` in it.

    This is the wrong function to call before parsing a value. Use
    `remove_control` there: the mark is a character like any other, and gluing
    one to a token has broken parsing twice in this project, once in a resolver
    log line and once in an email authentication header.
    """
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    return "".join("?" if ch in CONTROL else ch for ch in text)


def remove_control(value) -> str:
    """For parsing: delete control characters rather than marking them.

    A parser wants the hostile character gone, not replaced by something it
    then has to understand. `spf=fail` folded across two header lines became
    `??spf=fail` and the method was never recognised, so an authentication
    failure went unreported.
    """
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    return "".join(ch for ch in text if ch not in CONTROL)


def collapse_whitespace(value) -> str:
    """Fold any run of whitespace into one space.

    Long email headers are folded across lines by the sender, which is normal
    and not an attack. Unfolding has to happen before the header is split into
    fields, or the continuation marker lands inside the first field on the
    next line.
    """
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    return " ".join(text.split())


def describe(value) -> str:
    """A safe, bounded rendering of a rejected value for error messages."""
    text = strip_control(truncate_input(value))
    return repr(text[:120])


def escape_cef(value) -> str:
    """Escape a CEF extension value: backslash, equals and newlines (C4)."""
    text = strip_control(truncate_input(value))
    text = text.replace("\\", "\\\\").replace("=", "\\=")
    return text.replace("\r", " ").replace("\n", " ")


def escape_json(value) -> str:
    """Return a truncated value as a JSON string literal."""
    return json.dumps(truncate_input(value))


def safe_filename_part(value) -> str:
    """Reduce a value to characters that cannot escape a directory (C1, T5)."""
    text = strip_control(truncate_input(value)).lower()
    out = [ch if ch in HOST_CHARS or ch == "." else "_" for ch in text]
    cleaned = "".join(out).strip("._")
    if not cleaned:
        raise UnsafeValue("value has no safe characters for a filename")
    return cleaned[:100]
