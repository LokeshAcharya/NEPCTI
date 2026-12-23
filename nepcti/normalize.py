"""Hostname normalisation, confusable folding and structural checks."""

from __future__ import annotations

import codecs
import ipaddress
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote, urlsplit

from . import safety

DATA_DIR = Path(__file__).resolve().parent / "data"

# Two kinds of invisible character, and the difference decides what a name
# actually resolves to.
#
# IDNA (UTS-46) maps these to nothing, so a name carrying one resolves to the
# name without it. nabil<SHY>bank.com really does reach nabilbank.com, and
# treating it as an impersonation would be wrong.
IGNORED_BY_IDNA = {
    0x00AD, 0x034F, 0x180B, 0x180C, 0x180D, 0x200E, 0x200F, 0xFEFF,
}
IGNORED_BY_IDNA |= set(range(0xFE00, 0xFE10))

# UTS-46 disallows these. A label containing one is not a valid domain name, so
# it does not resolve to the brand it reads as; whatever the attacker
# registered is something else. Quietly removing them and reporting the result
# as the official domain would tell an analyst a link is safe when it is not.
DISALLOWED_INVISIBLE = {
    0x180E, 0x200B, 0x200C, 0x200D, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069,
    0x061C,
}

INVISIBLE = IGNORED_BY_IDNA | DISALLOWED_INVISIBLE

# Ideographic and fullwidth full stops. Written as codepoints so no ambiguous
# character sits in the source (SECURITY.md).
ALT_SEPARATORS = frozenset(chr(c) for c in (0x3002, 0xFF0E, 0xFF61))

MAX_LABEL_LEN = 63


@dataclass
class Flag:
    """A warning raised while analysing a hostname, such as mixed scripts or a punycode label."""
    code: str
    detail: str

    def __str__(self) -> str:
        return f"{self.code}: {self.detail}"


@dataclass
class Analysis:
    """Everything learned about one input while normalising it: the host in each form, its labels and any flags."""
    raw: str
    host: str = ""
    host_unicode: str = ""
    host_ascii: str = ""
    labels: list = field(default_factory=list)
    n_labels: int = 0
    host_len: int = 0
    is_ip: bool = False
    ip_version: int = 0
    registrable: str = ""
    suffix: str = ""
    platform: str = ""
    skeleton: str = ""
    label_scripts: dict = field(default_factory=dict)
    scheme: str = ""
    userinfo: str = ""
    port: str = ""
    path: str = ""
    flags: list = field(default_factory=list)

    def flag(self, code: str, detail: str) -> None:
        """Add a warning to this analysis."""
        self.flags.append(Flag(code, detail))

    def codes(self) -> set:
        """Return the set of flag codes raised."""
        return {f.code for f in self.flags}

    def has(self, code: str) -> bool:
        """Return True if the given flag code was raised."""
        return any(f.code == code for f in self.flags)


@lru_cache(maxsize=1)
def load_confusables() -> dict:
    """Load the table of lookalike characters used to fold a hostname to its skeleton."""
    table = {}
    path = DATA_DIR / "confusables.txt"
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 2:
            parts = line.split()
        if len(parts) != 2:
            continue
        table[chr(int(parts[0], 16))] = parts[1]
    return table


@lru_cache(maxsize=1)
def load_suffixes() -> tuple:
    """Load the public suffixes, split into ICANN suffixes and hosting platform suffixes."""
    icann, platform = set(), set()
    bucket = None
    path = DATA_DIR / "suffixes.txt"
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[icann]":
            bucket = icann
            continue
        if line == "[platform]":
            bucket = platform
            continue
        if bucket is not None:
            bucket.add(line.lower())
    return frozenset(icann), frozenset(platform)


def script_of(ch: str) -> str:
    """Return the Unicode script of a character, or COMMON for digits and punctuation."""
    category = unicodedata.category(ch)
    if not (category.startswith("L") or category.startswith("M")):
        return "COMMON"
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"
    first = name.split()[0]
    return "CANADIAN_ABORIGINAL" if first == "CANADIAN" else first


def scripts_in(text: str) -> set:
    """Return the scripts used in text, ignoring common characters."""
    found = {script_of(ch) for ch in text}
    found.discard("COMMON")
    return found


def fold(text: str) -> str:
    """Confusable skeleton: lowercase, compatibility form, marks removed,
    lookalike characters replaced by their plain ASCII equivalent."""
    table = load_confusables()
    normalised = unicodedata.normalize("NFKC", text.lower())
    out = []
    for ch in unicodedata.normalize("NFD", normalised):
        if unicodedata.category(ch).startswith("M"):
            continue
        out.append(table.get(ch, ch))
    return unicodedata.normalize("NFC", "".join(out))


def label_to_unicode(label: str) -> tuple:
    """Decode a punycode label; the second value is False when decoding failed."""
    if not label.lower().startswith("xn--"):
        return label, True
    try:
        return codecs.decode(label[4:].encode("ascii"), "punycode"), True
    except Exception:
        return label, False


def label_to_ascii(label: str) -> str:
    """Encode a label to its ASCII (punycode) form if it contains other characters."""
    try:
        label.encode("ascii")
        return label
    except UnicodeEncodeError:
        try:
            return "xn--" + codecs.encode(label, "punycode").decode("ascii")
        except Exception:
            return label


def split_suffix(host: str) -> tuple:
    """Return (registrable domain, public suffix, is_platform_suffix, suffix_known).

    When the ending is not in the suffix list the last label is assumed to be the
    suffix and suffix_known is False, so the caller can say the list needs updating.
    """
    icann, platform = load_suffixes()
    labels = host.split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in platform:
            return ".".join(labels[max(i - 1, 0):]), candidate, True, True
        if candidate in icann:
            return ".".join(labels[max(i - 1, 0):]), candidate, False, True
    if len(labels) >= 2:
        return ".".join(labels[-2:]), labels[-1], False, False
    return host, "", False, False


def analyze(value: str, max_host_len: int = 60, max_labels: int = 5) -> Analysis:
    # Bound the input before any parsing, so a huge string cannot be used to
    # burn time in punycode decoding or URL splitting (SECURITY.md C7).
    """Normalise an input to a hostname and flag anything suspicious about its form.

    Accepts a URL, a defanged name or a bare host. Input is truncated first,
    lookalike characters are folded, punycode is decoded, and the registrable
    domain and hosting platform are worked out. Nothing is fetched.
    """
    raw = safety.truncate_input(value).strip()
    result = Analysis(raw=raw)
    if not raw:
        result.flag("EMPTY_INPUT", "nothing to analyse")
        return result
    if len(raw) == safety.MAX_INPUT_LEN:
        result.flag("INPUT_TRUNCATED", f"input was cut to {safety.MAX_INPUT_LEN} characters")

    # urlsplit quietly removes newlines and tabs, which would turn an injection
    # attempt into an innocent-looking hostname. Record it instead, so callers
    # can refuse the value rather than act on a silently rewritten name.
    control = sorted({ord(ch) for ch in raw if ch in safety.CONTROL})
    if control:
        names = ", ".join("U+%04X" % code for code in control)
        result.flag("CONTROL_CHAR", f"control characters in the input: {names}")

    work = raw
    if "://" in work:
        parts = urlsplit(work)
    elif "/" in work or "@" in work or work.startswith("["):
        parts = urlsplit("//" + work)
    else:
        parts = urlsplit("//" + work)

    result.scheme = parts.scheme
    result.path = parts.path or ""
    try:
        host = parts.hostname or ""
        if parts.username:
            result.userinfo = parts.username
            result.flag(
                "URL_USERINFO",
                f"text before '@' is ignored by browsers; the real host is '{host}'",
            )
        if parts.port:
            result.port = str(parts.port)
    except ValueError:
        host = work
        result.flag("MALFORMED_URL", "could not be parsed as a URL")

    if "%" in host:
        result.flag("PERCENT_ENCODED_HOST", f"host contained percent-encoding: '{host}'")
        host = unquote(host)

    disallowed = [ch for ch in host if ord(ch) in DISALLOWED_INVISIBLE]
    ignored = [ch for ch in host if ord(ch) in IGNORED_BY_IDNA]
    if ignored:
        names = ", ".join("U+%04X" % ord(ch) for ch in ignored)
        result.flag(
            "IGNORED_CHAR",
            f"characters IDNA maps to nothing ({names}), so the name resolves "
            "as if they were not there",
        )
    if disallowed:
        names = ", ".join("U+%04X" % ord(ch) for ch in disallowed)
        result.flag(
            "NAME_NOT_RESOLVABLE",
            f"characters that cannot appear in a domain name ({names}). The "
            "name reads as one thing and does not resolve to it, so whatever "
            "was registered is something else",
        )
    host = "".join(ch for ch in host if ord(ch) not in INVISIBLE)

    for sep in ALT_SEPARATORS:
        if sep in host:
            result.flag("ALT_LABEL_SEPARATOR", "non-standard dot character U+%04X" % ord(sep))
            host = host.replace(sep, ".")

    if host.endswith("."):
        result.flag("TRAILING_DOT", "name ended with a dot")
        host = host.rstrip(".")

    host = host.lower()
    result.host = host
    result.host_len = len(host)

    try:
        address = ipaddress.ip_address(host)
        result.is_ip = True
        result.ip_version = address.version
        result.flag("HOST_IS_IP", f"host is a raw IPv{address.version} address")
        result.host_unicode = result.host_ascii = result.skeleton = host
        return result
    except ValueError:
        pass

    raw_labels = host.split(".")
    if any(label == "" for label in raw_labels):
        result.flag("EMPTY_LABEL", "name contained an empty part, such as a double dot")
        raw_labels = [label for label in raw_labels if label]

    unicode_labels = []
    for label in raw_labels:
        decoded, ok = label_to_unicode(label)
        if not ok:
            result.flag("PUNYCODE_INVALID", f"'{label}' starts with xn-- but does not decode")
        elif decoded != label:
            result.flag("PUNYCODE", f"'{label}' decodes to '{decoded}'")
        unicode_labels.append(unicodedata.normalize("NFKC", decoded))

    result.labels = unicode_labels
    result.n_labels = len(unicode_labels)
    result.host_unicode = ".".join(unicode_labels)
    result.host_ascii = ".".join(label_to_ascii(label) for label in unicode_labels)
    result.skeleton = fold(result.host_unicode)

    if any(ord(ch) > 127 for ch in result.host_unicode):
        result.flag("NON_ASCII", "name uses characters outside plain English letters")

    for label in unicode_labels:
        scripts = scripts_in(label)
        result.label_scripts[label] = sorted(scripts)
        if len(scripts) > 1:
            result.flag(
                "MIXED_SCRIPT",
                f"'{label}' mixes {' and '.join(sorted(scripts))} in one part of the name",
            )
        elif scripts and "LATIN" not in scripts:
            folded = fold(label)
            if folded != label and folded.isascii():
                result.flag(
                    "WHOLE_SCRIPT_CONFUSABLE",
                    f"'{label}' is written entirely in {next(iter(scripts))} "
                    f"but reads as '{folded}'",
                )

    table = load_confusables()
    swapped = sorted({ch for ch in result.host_unicode if ch in table})
    if swapped:
        letters = [ch for ch in swapped if not ch.isdigit()]
        digits = [ch for ch in swapped if ch.isdigit()]
        if letters:
            detail = ", ".join(
                "'%s' (U+%04X) reads as '%s'" % (ch, ord(ch), table[ch]) for ch in letters
            )
            result.flag("CONFUSABLE_CHAR", detail)
        if digits:
            detail = ", ".join(f"'{ch}' reads as '{table[ch]}'" for ch in digits)
            result.flag("DIGIT_FOR_LETTER", detail)

    for label in raw_labels:
        if label.startswith("-"):
            result.flag("LEADING_HYPHEN", f"'{label}' starts with a hyphen")
        if label.endswith("-"):
            result.flag("TRAILING_HYPHEN", f"'{label}' ends with a hyphen")
        if "--" in label and not label.lower().startswith("xn--"):
            result.flag("DOUBLE_HYPHEN", f"'{label}' contains a double hyphen")
        if len(label) > MAX_LABEL_LEN:
            result.flag("LABEL_TOO_LONG", f"'{label[:20]}...' is longer than 63 characters")

    registrable, suffix, is_platform, suffix_known = split_suffix(result.host_ascii)
    result.registrable = registrable
    result.suffix = suffix
    if is_platform:
        result.platform = suffix
        result.flag(
            "PLATFORM_SUFFIX",
            f"'{suffix}' is a shared hosting or dynamic DNS service, "
            f"so only the full name '{result.host_ascii}' can be acted on",
        )
    if not suffix_known:
        result.flag(
            "UNKNOWN_SUFFIX",
            f"'{suffix or result.host_ascii}' is not in the suffix list, so the "
            f"registrable domain was guessed as '{registrable}'",
        )

    if result.host_len > max_host_len:
        result.flag("LONG_HOST", f"name is {result.host_len} characters long")
    if result.n_labels > max_labels:
        result.flag("MANY_LABELS", f"name has {result.n_labels} parts")

    return result
