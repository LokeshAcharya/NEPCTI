"""Generates the lookalike space for a protected domain.

Variants are produced from the owner label only, then recombined with the public
suffix, so a generated name is always a registrable domain an attacker could
actually buy. Unicode variants are stored in punycode, because that is the form a
resolver sees. Generation is capped (C7) and every result is validated (C1).
"""

from __future__ import annotations

import string
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable, Iterator

from . import normalize, safety

LETTERS = string.ascii_lowercase
DIGITS = string.digits
VOWELS = "aeiou"

ADJACENT = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh",
    "u": "yij", "i": "uok", "o": "ipl", "p": "ol",
    "a": "qsz", "s": "awdx", "d": "serfc", "f": "drtgv", "g": "fthb",
    "h": "gyjn", "j": "hukm", "k": "jiln", "l": "kop",
    "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn",
    "n": "bhjm", "m": "njk",
    "0": "9o", "1": "2ql", "2": "13w", "3": "24e", "4": "35r", "5": "46t",
    "6": "57y", "7": "68u", "8": "79i", "9": "80o",
}

DEFAULT_SWAP_TLDS = (
    "com", "net", "org", "info", "biz", "co", "io", "me", "online", "site",
    "live", "shop", "store", "xyz", "top", "icu", "cyou", "click", "link",
    "club", "vip", "win", "bet", "lol", "work", "one", "app", "dev", "page",
    "space", "website", "fun", "pw", "tk", "ml", "ga", "cf", "gq", "buzz",
    "np", "com.np", "org.np", "net.np", "in", "co.in", "ph", "com.ph",
)

MAX_VARIANTS_PER_BASE = 5000


@dataclass(frozen=True)
class Variant:
    """A generated lookalike name, the method that produced it and the name it imitates."""
    host: str
    algorithm: str
    base: str


@lru_cache(maxsize=2)
def _lookalike_map(ascii_only: bool) -> dict:
    """Letter to the characters that fold back to it.

    Split deliberately: a substitution from another script produces an
    internationalised name that has to be stored as punycode, while a digit
    substitution stays plain ASCII. They are different attacks, so they are
    reported as different algorithms.
    """
    reverse = {}
    for ch, ascii_char in normalize.load_confusables().items():
        if len(ascii_char) != 1 or ascii_char not in LETTERS:
            continue
        if ch.isascii() == ascii_only:
            reverse.setdefault(ascii_char, []).append(ch)
    return {k: tuple(sorted(v)) for k, v in reverse.items()}


def _owner_and_suffix(domain: str) -> tuple:
    analysis = normalize.analyze(domain)
    host = analysis.host_ascii or analysis.host
    suffix = analysis.suffix
    if suffix and host.endswith("." + suffix):
        owner = host[: -(len(suffix) + 1)]
    else:
        parts = host.split(".")
        owner, suffix = parts[0], ".".join(parts[1:])
    return owner, suffix


def _emit(owner: str, suffix: str) -> str:
    return f"{owner}.{suffix}" if suffix else owner


def _omission(owner: str) -> Iterator[str]:
    for i in range(len(owner)):
        yield owner[:i] + owner[i + 1:]


def _repetition(owner: str) -> Iterator[str]:
    for i, ch in enumerate(owner):
        if ch != "-":
            yield owner[:i] + ch + owner[i:]


def _transposition(owner: str) -> Iterator[str]:
    for i in range(len(owner) - 1):
        if owner[i] != owner[i + 1]:
            yield owner[:i] + owner[i + 1] + owner[i] + owner[i + 2:]


def _substitution(owner: str) -> Iterator[str]:
    for i, ch in enumerate(owner):
        for replacement in LETTERS + DIGITS:
            if replacement != ch:
                yield owner[:i] + replacement + owner[i + 1:]


def _insertion(owner: str) -> Iterator[str]:
    for i in range(len(owner) + 1):
        for extra in LETTERS + DIGITS:
            yield owner[:i] + extra + owner[i:]


def _adjacent_key(owner: str) -> Iterator[str]:
    for i, ch in enumerate(owner):
        for neighbour in ADJACENT.get(ch, ""):
            yield owner[:i] + neighbour + owner[i + 1:]


def _vowel_swap(owner: str) -> Iterator[str]:
    for i, ch in enumerate(owner):
        if ch in VOWELS:
            for vowel in VOWELS:
                if vowel != ch:
                    yield owner[:i] + vowel + owner[i + 1:]


def _hyphenation(owner: str) -> Iterator[str]:
    if "-" in owner:
        yield owner.replace("-", "")
    for i in range(1, len(owner)):
        if owner[i - 1] != "-" and owner[i] != "-":
            yield owner[:i] + "-" + owner[i:]


def _plural(owner: str) -> Iterator[str]:
    if owner.endswith("s"):
        yield owner[:-1]
    else:
        yield owner + "s"


def _bitsquat(owner: str) -> Iterator[str]:
    for i, ch in enumerate(owner):
        for bit in range(7):
            flipped = chr(ord(ch) ^ (1 << bit))
            if flipped in safety.HOST_CHARS and flipped != ch:
                yield owner[:i] + flipped + owner[i + 1:]


def _homoglyph(owner: str) -> Iterator[str]:
    table = _lookalike_map(ascii_only=False)
    for i, ch in enumerate(owner):
        for lookalike in table.get(ch, ()):  # one substitution at a time
            yield normalize.label_to_ascii(owner[:i] + lookalike + owner[i + 1:])


def _digit_swap(owner: str) -> Iterator[str]:
    table = _lookalike_map(ascii_only=True)
    for i, ch in enumerate(owner):
        for lookalike in table.get(ch, ()):
            yield owner[:i] + lookalike + owner[i + 1:]


OWNER_ALGORITHMS = (
    ("repetition", _repetition),
    ("omission", _omission),
    ("transposition", _transposition),
    ("digit_swap", _digit_swap),
    ("homoglyph", _homoglyph),
    ("adjacent_key", _adjacent_key),
    ("vowel_swap", _vowel_swap),
    ("hyphenation", _hyphenation),
    ("plural", _plural),
    ("bitsquat", _bitsquat),
    ("substitution", _substitution),
    ("insertion", _insertion),
)


def generate(
    domain: str,
    lure_terms: Iterable = (),
    swap_tlds: Iterable = DEFAULT_SWAP_TLDS,
    max_variants: int = MAX_VARIANTS_PER_BASE,
) -> Iterator[Variant]:
    """Yield validated lookalike hostnames for one protected domain.

    Algorithms run cheapest first so that a low cap still covers the high-value
    cases, and a variant equal to the base domain is skipped.

    Each hostname is yielded once, attributed to the first algorithm that
    produced it. Several algorithms can reach the same name (deleting the hyphen
    from nabil-bank is both an omission and a de-hyphenation), so the algorithm
    column means "first route to this name", not "only route".
    """
    base = normalize.analyze(domain).host_ascii or domain.lower()
    owner, suffix = _owner_and_suffix(base)
    if not owner:
        return

    seen = {base}
    produced = 0

    def offer(host: str, algorithm: str):
        """Keep a generated name if it is new, valid and within the per-name limit."""
        nonlocal produced
        if produced >= max_variants:
            return None
        if host in seen or not safety.is_valid_hostname(host):
            return None
        seen.add(host)
        produced += 1
        return Variant(host=host, algorithm=algorithm, base=base)

    # Same owner label, different ending.
    for tld in swap_tlds:
        if tld == suffix:
            continue
        item = offer(_emit(owner, tld), "tld_swap")
        if item:
            yield item

    # Dots turned into hyphens, so the whole domain becomes one label.
    flattened = base.replace(".", "-")
    for tld in ("com", "net", "xyz", "online", "info"):
        item = offer(_emit(flattened, tld), "dot_to_hyphen")
        if item:
            yield item

    # Brand combined with a lure term, on the real ending and on swapped ones.
    terms = [t for t in lure_terms if t and t.isascii() and t.isalnum()]
    endings = [suffix] + [t for t in ("com", "net", "online", "site", "xyz") if t != suffix]
    for term in terms:
        for separator in ("", "-"):
            for first, second in ((owner, term), (term, owner)):
                label = f"{first}{separator}{second}"
                for ending in endings:
                    item = offer(_emit(label, ending), "combosquat")
                    if item:
                        yield item

    # Edits to the owner label, keeping the real ending.
    for name, algorithm in OWNER_ALGORITHMS:
        for mutated in algorithm(owner):
            if not mutated or mutated == owner:
                continue
            item = offer(_emit(mutated, suffix), name)
            if item:
                yield item
        if produced >= max_variants:
            return


def store(conn, brand_id, domain, lure_terms=(), max_variants=MAX_VARIANTS_PER_BASE) -> dict:
    """Generate and save variants, discarding anything legitimate (C10)."""
    protected = {
        row["domain"] for row in conn.execute("SELECT domain FROM official_domains")
    }
    trusted = {row["domain"] for row in conn.execute("SELECT domain FROM allowlist")}
    excluded = protected | trusted

    kept = skipped = 0
    rows = []
    for variant in generate(domain, lure_terms=lure_terms, max_variants=max_variants):
        if variant.host in excluded:
            skipped += 1
            continue
        rows.append((variant.host, brand_id, variant.base, variant.algorithm))
        kept += 1
    conn.executemany(
        "INSERT OR IGNORE INTO variants (host, brand_id, base_domain, algorithm) "
        "VALUES (?, ?, ?, ?)",
        rows,
    )
    return {"generated": kept + skipped, "stored": kept, "skipped_legitimate": skipped}


def store_all(conn, max_variants=MAX_VARIANTS_PER_BASE, brand_id=None) -> dict:
    """Generate lookalike names for every official domain and store them."""
    lure_terms = [row["term"] for row in conn.execute("SELECT term FROM lure_terms")]
    query = (
        "SELECT domain, brand_id FROM official_domains"
        + (" WHERE brand_id = ?" if brand_id else "")
        + " ORDER BY domain"
    )
    rows = conn.execute(query, (brand_id,) if brand_id else ()).fetchall()

    totals = {"domains": 0, "generated": 0, "stored": 0, "skipped_legitimate": 0}
    for row in rows:
        result = store(conn, row["brand_id"], row["domain"], lure_terms, max_variants)
        totals["domains"] += 1
        for key in ("generated", "stored", "skipped_legitimate"):
            totals[key] += result[key]
    conn.commit()
    totals["unique_hosts"] = conn.execute(
        "SELECT COUNT(DISTINCT host) AS n FROM variants"
    ).fetchone()["n"]
    return totals
