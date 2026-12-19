"""Pulling indicators out of free text, before any model is involved.

Telegram posts, leak-site pages, forwarded messages and search snippets carry
hostnames inside prose, and they rarely carry them plainly. People who pass
indicators around neutralise them first, so the text says
laxmisunrise-nid-sample[.]vercel[.]app and hxxps://, because a live link in a chat
window is a hazard. That obfuscation is not an obstacle to work around: it is
evidence. Somebody who defanged a name believed it was dangerous, and the
tricks found are reported alongside what was extracted.

Rules first, and deliberately no model. The collection research is explicit
that no public corpus contains Nepali financial brands, Romanised Nepali or
Devanagari mixed with English, so a relevance classifier cannot be trained
before the tool has collected Nepali text. A parser ships now, measures what it
misses, and a model is added only where it demonstrably misses something.

A brand named without a hostname is a *mention*, never an indicator. Long et
al. found that spelling features from earlier named-entity work produced false
positives that look like indicators but are not malicious, so a mention enters
the queue for a person and can never become an indicator on its own.

The body is never stored. What survives is the hostnames, the brands matched
and the tricks seen (SECURITY.md: message_body and author are never stored).
Scanning is bounded and uses splits rather than patterns, because this is the
least trustworthy input the tool takes.
"""

from __future__ import annotations

import unicodedata

from . import normalize, safety

MAX_TEXT = 200_000
MAX_HOSTS = 400
MAX_MENTIONS = 60
MIN_HOST_LENGTH = 4

# How a name arrives neutralised, and what it means plainly. Only unambiguous
# markers belong here, because this pass rewrites the whole body before
# anything is tokenised.
#
# " at " and " dot " were in this list and had to come out. English prose is
# full of both: "a fraudulent page at laxmisunrise-nid-sample[.]vercel[.]app" became
# "page@laxmisunrise-nid-sample.vercel.app", so the hostname was filed as a mail
# domain and the sentence's grammar decided the record's type. The spaced-out
# spellings are handled per token instead, in _join_spaced, where a join is
# kept only if it forms a valid hostname.
DEFANG = (
    ("[dot]", "."), ("(dot)", "."), ("{dot}", "."), ("[.]", "."), ("(.)", "."),
    ("{.}", "."), ("[:]", ":"), ("[/]", "/"), ("[at]", "@"), ("(at)", "@"),
    ("{at}", "@"), ("[@]", "@"),
    ("hxxps", "https"), ("hxxp", "http"), ("hxtps", "https"),
    ("h__ps", "https"), ("h__p", "http"), ("meow://", "http://"),
    ("fxp://", "ftp://"),
)

# The spelled-out separators, handled only between two tokens.
#
# "at" is not here and cannot be. "a page at example.com" and "write to abuse
# at example.org" are grammatically identical, so no amount of validation
# separates prose from an address: the right-hand side is a valid hostname in
# both. Guessing filed hostnames as mail domains and turned ordinary words
# into local parts. The bracketed spellings [at] and (at) are unambiguous and
# stay in DEFANG.
SPACED = {"dot": ".", "punkt": "."}

# Percent-encoded separators, which do the same job as a bracket.
ENCODED = (("%2e", "."), ("%2E", "."), ("%3a", ":"), ("%3A", ":"),
           ("%40", "@"), ("%2f", "/"), ("%2F", "/"))

TRICK_NAMES = {
    ".": "the dots were bracketed or spelled out",
    ":": "the colon was bracketed",
    "@": "the at sign was bracketed or spelled out",
    "http": "the scheme was altered, as hxxp",
    "%": "separators were percent-encoded",
}

STOP = set(" \t\r\n\"'<>()[]{},;|\\`")
TRAILING = ".,;:!?)]}'\"<>"

# Suffixes that appear in prose constantly and are not an indicator on their
# own. A bare "google.com" in a sentence is not what this is looking for.
NOISE_SUFFIXES = frozenset({
    "t.me", "bit.ly", "goo.gl", "tinyurl.com", "youtu.be",
})


def refang(text: str) -> tuple:
    """Return (plain_text, tricks_found). The tricks are part of the finding."""
    body = (text or "")[:MAX_TEXT]
    tricks = []

    lowered = body.lower()
    for marker, plain in DEFANG:
        if marker in lowered:
            # Replaced case-insensitively by walking the lowered copy, so the
            # positions stay aligned with the original.
            body = _replace_insensitive(body, marker, plain)
            lowered = body.lower()
            name = TRICK_NAMES.get(plain if plain != "https" else "http")
            if name and name not in tricks:
                tricks.append(name)

    if "%" in body:
        for marker, plain in ENCODED:
            if marker in body:
                body = body.replace(marker, plain)
                if TRICK_NAMES["%"] not in tricks:
                    tricks.append(TRICK_NAMES["%"])
    return body, tricks


def _replace_insensitive(body: str, marker: str, plain: str) -> str:
    """Case-insensitive replace by scanning, with no pattern compiled."""
    out = []
    lowered = body.lower()
    position = 0
    width = len(marker)
    while True:
        index = lowered.find(marker, position)
        if index == -1:
            out.append(body[position:])
            return "".join(out)
        out.append(body[position:index])
        out.append(plain)
        position = index + width


def _join_spaced(tokens: list) -> list:
    """Rejoin "example dot com", following the chain to its end.

    Greedy, because a name is often spelled out all the way:
    "sunrise-portal dot example dot com" is three joins and not one. Each step
    is kept only if the result so far validates as a hostname, so the English
    word "dot" cannot rewrite prose that was not a name.
    """
    out = []
    index = 0
    while index < len(tokens):
        current = tokens[index].strip(TRAILING)
        while index + 2 < len(tokens):
            middle = tokens[index + 1].strip(TRAILING).lower()
            if middle not in SPACED:
                break
            right = tokens[index + 2].strip(TRAILING)
            candidate = f"{current}{SPACED[middle]}{right}"
            if not _host_from_token(candidate):
                break
            current = candidate
            index += 2
        out.append(current or tokens[index])
        index += 1
    return out


def _candidates(body: str) -> list:
    """Whitespace and punctuation separated tokens, bounded."""
    out = []
    current = []
    for char in body:
        if char in STOP:
            if current:
                out.append("".join(current))
                current = []
                if len(out) >= MAX_HOSTS * 6:
                    break
            continue
        current.append(char)
    if current:
        out.append("".join(current))
    return _join_spaced(out)


def _host_from_token(token: str) -> str:
    """The hostname a token denotes, or empty if it denotes none."""
    return _analysed(token)[0]


def _analysed(token: str) -> tuple:
    """Return (host, note). The note names why a name was altered or refused."""
    cleaned = token.strip().strip(TRAILING)
    if not cleaned or "." not in cleaned:
        return "", ""
    # Checked on the raw token, before normalisation, because normalisation
    # removes the characters that matter here. A right-to-left override is
    # dropped by IDNA mapping, so checking afterwards found a clean name and
    # lost the fact that somebody had hidden what it reads as. Refuse at the
    # input (SECURITY.md C1).
    if cleaned != safety.remove_control(cleaned):
        return "", "a hidden control character"
    if "@" in cleaned and "://" not in cleaned:
        # An address. Its domain is handled separately as an email_domain.
        return "", ""
    candidate = cleaned if "://" in cleaned else "http://" + cleaned
    try:
        analysis = normalize.analyze(candidate)
    except Exception:                                   # noqa: BLE001
        return "", ""
    host = analysis.host_ascii or analysis.host
    if not host or len(host) < MIN_HOST_LENGTH:
        return "", ""
    if host != safety.remove_control(host):
        return "", "a hidden control character"
    if not safety.is_valid_hostname(host):
        return "", ""

    note = ""
    for flag in analysis.flags or []:
        if flag.code == "NAME_NOT_RESOLVABLE":
            # The name reads as one thing and resolves to another, so whatever
            # was registered is not what the text shows. Extracting the
            # cleaned form would assert a name nobody wrote.
            return "", "a character that cannot appear in a name"
        if flag.code == "IGNORED_CHAR":
            # IDNA maps it to nothing, so the name does resolve to the cleaned
            # form. Kept, and recorded, because somebody put it there.
            note = "a character IDNA ignores, so the name resolves without it"
    return host, note


def hosts_in(text: str) -> dict:
    """Hostnames, email domains and addresses found in free text."""
    body, tricks = refang(text)
    hosts, emails, addresses = [], [], []
    refused: dict = {}
    seen = set()

    for token in _candidates(body):
        if len(hosts) >= MAX_HOSTS:
            break
        cleaned = token.strip().strip(TRAILING)

        if "@" in cleaned and "://" not in cleaned:
            _, _, domain = cleaned.rpartition("@")
            host, note = _analysed(domain)
            if host and host not in seen:
                seen.add(host)
                emails.append(host)
            elif note:
                refused[note] = refused.get(note, 0) + 1
            continue

        literal = _address_from_token(cleaned)
        if literal:
            if literal not in seen:
                seen.add(literal)
                addresses.append(literal)
            continue

        host, note = _analysed(cleaned)
        if host:
            if note and note not in tricks:
                tricks.append(note)
            if host in seen:
                continue
            seen.add(host)
            # An address is an address whether or not it arrived with a scheme.
            # http://45.79.222.138/login was being filed as a hostname while
            # the bare form was filed as an address, so the same infrastructure
            # appeared as two different kinds of thing.
            if _address_from_token(host):
                addresses.append(host)
            else:
                hosts.append(host)
        elif note:
            # Counted, because a hidden character inside a name is itself the
            # finding even though the name is refused.
            refused[note] = refused.get(note, 0) + 1

    for reason, count in sorted(refused.items()):
        was = "name was" if count == 1 else "names were"
        line = (f"{count} {was} refused rather than cleaned, for "
                f"{reason}")
        if line not in tricks:
            tricks.append(line)
    return {"hosts": hosts, "email_domains": emails, "addresses": addresses,
            "tricks": tricks, "refused": sum(refused.values())}


def _address_from_token(token: str) -> str:
    """An IPv4 literal, if the token is one."""
    parts = token.split(".")
    if len(parts) != 4:
        return ""
    for part in parts:
        if not part.isdigit() or len(part) > 3 or int(part) > 255:
            return ""
    return token


def _words(body: str) -> set:
    """The text's own words, lowercased, for whole-token matching.

    Matching a short brand as a substring found chito inside chitosan during
    an earlier phase of this build, so a single-word brand is matched against
    the words the text actually contains.
    """
    out = set()
    current = []
    for char in body.lower():
        if char.isalnum():
            current.append(char)
        else:
            if current:
                out.add("".join(current))
                current = []
    if current:
        out.add("".join(current))
    return out


def mentions(text: str, brands) -> list:
    """Brands named in the text, as mentions and never as indicators.

    `brands` maps a surface form to the assets that claim it, so the caller
    supplies aliases and transliterations from the asset register rather than
    this module guessing at them. A value may be one asset id or several.

    A form claimed by more than one institution is reported as ambiguous and
    is not attributed. In Nepal that is not an edge case: six brand words in
    the sample register are shared, and every one of them is shared between a
    bank and a microfinance institution of the same name, or between two
    microfinance institutions. "Laxmi" alone belongs to both Laxmi Sunrise
    Bank and Laxmi Laghubitta, and this project's own data holds one indicator
    aimed at each of them. Picking a claimant would attribute a finding to the
    wrong sector.
    """
    body, _ = refang(text)
    words = _words(body)
    lowered = body.lower()
    found, seen = [], set()

    for surface, claimants in (brands or {}).items():
        form = (surface or "").strip().lower()
        if not form or form in seen:
            continue
        if " " in form or "-" in form:
            # A multi-word brand is matched as a phrase.
            hit = form in lowered
        else:
            hit = form in words
        if not hit:
            continue
        seen.add(form)
        owners = list(claimants) if isinstance(claimants, (list, tuple, set)) \
            else [claimants]
        found.append({
            "surface": surface,
            "asset": owners[0] if len(owners) == 1 else "",
            "assets": owners,
            "ambiguous": len(owners) > 1,
            "kind": "mention",
        })
        if len(found) >= MAX_MENTIONS:
            break
    return found


def extract(text: str, brands=None) -> dict:
    """Everything a post yields, with the body deliberately left behind."""
    body, tricks = refang(text)
    found = hosts_in(text)
    named = mentions(text, brands)
    return {
        "hosts": found["hosts"],
        "email_domains": found["email_domains"],
        "addresses": found["addresses"],
        "mentions": named,
        "tricks": tricks,
        "defanged": bool(tricks),
        "length": len(text or ""),
        # What was deliberately not kept, so minimisation is visible rather
        # than implied.
        "minimised": ["message_body"],
    }


def summarise(found: dict) -> str:
    """One line for a person, naming the tricks because they are the evidence."""
    counts = []
    for key, label in (("hosts", "hostname"), ("email_domains", "mail domain"),
                       ("addresses", "address"), ("mentions", "brand mention")):
        number = len(found.get(key) or [])
        if number:
            counts.append(f"{number} {label}{'s' if number != 1 else ''}")
    head = ", ".join(counts) if counts else "nothing extractable"
    if found.get("tricks"):
        return f"{head}; {'; '.join(found['tricks'])}"
    return head


# --- preparing text for a reader, or for a prompt ---------------------------
#
# `safety.remove_control` deletes control characters so a value can be parsed,
# which handles category Cc. Tested 29 November 2026: it leaves U+200B,
# U+00AD and U+2060 in place. For a hostname that does not matter, because a
# host is folded label by label. For text that goes in front of an analyst or
# into a prompt it matters a great deal, because
#
#     "ignore​ previous­ instructions"
#
# reads as three harmless words to a person and tokenises as an instruction.
# So this section deletes the invisibles as well, and the bidirectional
# overrides that let text render in an order other than the one it is stored
# in. Nothing here guesses at meaning: it deletes characters that carry no
# meaning for a reader and can carry meaning for a parser.

# Deleted outright: anything that renders as nothing. Categories Cc (control),
# Cf (format) and Cs (surrogate) plus the explicit bidirectional overrides,
# which are category Cf but named here so the reason is visible.
BIDI = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # embedding, override
    "\u2066", "\u2067", "\u2068", "\u2069",            # isolates
    "\u200e", "\u200f",                                # marks
}

# Kept despite being control characters, because they are real whitespace.
KEEP = {"\t", "\n", "\r"}

MAX_PROMPT_CHARS = 4000


def visible(text: str) -> str:
    """Delete characters that a reader cannot see."""
    out = []
    for ch in text:
        if ch in KEEP:
            out.append(ch)
            continue
        if ch in BIDI:
            continue
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co"):
            continue
        out.append(ch)
    return "".join(out)


def collapse(text: str) -> str:
    """One space between words, no leading or trailing space."""
    return " ".join(text.split())


def for_prompt(text: str, budget: int = MAX_PROMPT_CHARS) -> str:
    """Prepare collected text to sit inside a prompt's data block.

    Order is delete, then collapse, then truncate, and it is deliberately
    **not** the collapse-before-delete rule the copied `safety` module encodes.
    That rule exists for folded header whitespace. Here the goal is different:
    reproduce what a human reader actually sees. A zero-width space renders as
    nothing, so `nabil<ZWSP>bank` is read by a person as `nabilbank`, and
    deleting gives exactly that while replacing with a space would invent a
    word break nobody wrote. Collapse then normalises the real whitespace that
    remains.

    Truncation is last so that the budget applies to text already reduced to
    its visible form, which stops an injection buying room by padding with
    invisible characters.
    """
    return collapse(visible(text))[:budget]


def fences(text: str) -> bool:
    """True when the text tries to close a data block or open an instruction.

    Not a filter and not a defence on its own: the delimiters are chosen so
    that collected text cannot contain them, and this exists to *count* how
    often something tries. A source that starts trying is worth knowing about,
    which is the difference between a control and a blind spot.
    """
    lowered = text.lower()
    markers = ("</data", "<|", "|>", "```", "###", "[/inst]", "<<sys",
               "system:", "assistant:", "ignore the above",
               "ignore previous", "disregard the")
    return any(marker in lowered for marker in markers)
