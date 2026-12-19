"""Shared by the collectors that read posts: Telegram channels and Reddit.

A post is kept only when it names one of the institution's brands, which is
the relevance rule of the whole tool: what mentions nobody here is not
collected. What is kept is the post's reference, the brands it names and the
hostnames inside it. Never the post text and never its author.
"""

from __future__ import annotations

from .. import text as text_module
from . import base

_CACHE: dict = {}


def brand_words(settings=None) -> dict:
    """{keyword: [brand ids]} from the asset register, read-only and cached.

    A collector has no database handle of its own, so it opens the configured
    one read-only. `settings["db_path"]` overrides it, which the tests use.
    """
    from .. import config as config_module, store

    path = (settings or {}).get("db_path")
    if not path:
        path = str(config_module.load().db_path)
    if path in _CACHE:
        return _CACHE[path]
    words: dict = {}
    try:
        conn = store.connect_readonly(path)
        try:
            for row in conn.execute("SELECT keyword, brand_id FROM brand_keywords"):
                words.setdefault(row["keyword"].lower(), []).append(row["brand_id"])
        finally:
            conn.close()
    except Exception:                                   # noqa: BLE001
        words = {}
    _CACHE[path] = words
    return words


def _real_name(host: str) -> bool:
    """A name that ends in a real top-level domain.

    Share prices ("12.88") and dates ("kitta.4th-dec-2026") in a stock-market
    post read as hostnames to a tokenizer. The suffix list is curated rather
    than complete, so an unknown ending is still accepted when it is purely
    letters, which is what every real top-level domain is.
    """
    from .. import normalize

    _, suffix, _, known = normalize.split_suffix(host.lower())
    last = suffix.rsplit(".", 1)[-1]
    return known or (last.isalpha() and 2 <= len(last) <= 24)


def observations(connector_id: str, selector_value: str, posts, brands: dict,
                 confidence: float = 0.4) -> tuple:
    """Observations for the posts that name a brand, and how many were refused.

    `posts` yields (text, ref, published_at). Each relevant post gives one
    text_post observation (its reference, never its text) and one hostname
    observation per host it carries.
    """
    from ..prose import refuse

    found, refused, relevant = [], 0, 0
    for text, ref, published in posts:
        if not text:
            continue
        if refuse.check(text)["refused"]:
            refused += 1
            continue
        named = text_module.mentions(text, brands)
        if not named:
            continue
        relevant += 1
        surfaces = sorted({m["surface"] for m in named})
        owners = sorted({a for m in named for a in m["assets"]})
        found.append(base.Observation(
            type="text_post", value=ref[:200], connector=connector_id,
            selector=selector_value, first_seen=(published or "")[:19],
            source_ref=ref[:200], confidence=confidence,
            extra={"brands": ", ".join(surfaces)[:200],
                   "institutions": ", ".join(owners)[:200],
                   "ambiguous": any(m["ambiguous"] for m in named),
                   "message_body": text, "author": ""},
        ))
        for host in [h for h in text_module.extract(text)["hosts"] if _real_name(h)]:
            found.append(base.Observation(
                type="hostname", value=host, connector=connector_id,
                selector=selector_value, first_seen=(published or "")[:19],
                source_ref=ref[:200], confidence=confidence,
                extra={"brands": ", ".join(surfaces)[:200],
                       "message_body": text, "author": ""},
            ))
        if len(found) >= 200:
            break
    return found, refused, relevant
