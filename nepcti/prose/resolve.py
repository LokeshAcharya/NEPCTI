"""Entity resolution: a name in prose to an asset, with a score not a verdict.

A leak site names a victim as `Laxmi Laghubitta Bittiya Sanstha Ltd.` and a
forum post writes `NIC ASIA BANK LTD`. Neither is an identifier, so this is
the one place in the pipeline where matching is a judgement, and it returns a
**score with a reason** rather than an answer.

Three lessons are built in rather than rediscovered. They come from the other
tool's §21.2, where each was paid for with a wrong result.

**The score is symmetric.** Dividing by the shorter name gives every one-word
query a perfect score against anything containing that word: `Prime Bank
Kenya` scored 1.00 against Prime Commercial Bank once `bank` and `commercial`
were dropped as generic. Unmatched words on **both** sides have to cost
something, so the measure is over the union.

**Strength does not depend on how many words matched.** Requiring two made
"strong" unreachable in this sector, because an institution's name reduces to
one distinctive word once `bank`, `laghubitta`, `bittiya` and `sanstha` are
gone.

**What decides confidence is whether anyone else claims the word.**
`Nabil Bank Limited` is strong because only one institution claims `nabil`.
`Himalayan Bank` is weak and flagged, because a commercial bank and a
microfinance institution of the same name both claim `himalayan`, and this
project holds one indicator aimed at each of the two Laxmi institutions, so
the ambiguity is not hypothetical.

**One distinction that matters.** The `unmatchable_in_text` flag exists for
the gate, which scans prose where `support` would fire on every message. It
does **not** apply here: a caller giving this function a name is asserting
that the string is an organisation's name, so `Support Laghubitta Bittiya
Sanstha` resolves normally.
"""
from __future__ import annotations

import io
import json
import re

from .. import normalize

# Words that carry no identity in this sector. Stripped before scoring, which
# is why the measure has to be symmetric: after stripping, many names reduce
# to a single token.
GENERIC = {
    "bank", "banks", "banking", "laghubitta", "bittiya", "sanstha", "limited",
    "ltd", "ltd.", "pvt", "private", "company", "co", "development",
    "commercial", "finance", "financial", "microfinance", "micro", "capital",
    "nepal", "nepalese", "national", "and", "the", "of", "inc", "plc",
    "corporation", "corp", "services", "service", "institution",
}

LEGAL_TAIL = re.compile(r"\b(ltd|limited|pvt|private|plc|inc|co)\b\.?", re.I)
WORD = re.compile(r"[a-z0-9]+")

# The generic words are not all equally useless. In this sector the word that
# carries no identity is the word that carries the **sector**, and the two
# institutions sharing a stem differ by exactly that word: `Laxmi Sunrise
# Bank` against `Laxmi Laghubitta`, `NIC Asia Bank` against `NIC Asia
# Laghubitta`. Dropping both left those pairs indistinguishable, so the hint
# is kept and used to break a tie. It never creates a match: a sector word
# alone resolves to nothing.
SECTOR_WORDS = {
    "bank": "commercial_bank", "banks": "commercial_bank",
    "banking": "commercial_bank",
    "laghubitta": "microfinance", "bittiya": "microfinance",
    "sanstha": "microfinance", "microfinance": "microfinance",
    "micro": "microfinance",
}

STRONG = "strong"
WEAK = "weak"
AMBIGUOUS = "ambiguous"
NONE = "none"


def tokens(name: str) -> tuple:
    """Distinctive words in a name, and everything that was dropped."""
    folded = normalize.fold((name or "").lower())
    plain = LEGAL_TAIL.sub(" ", folded)
    words = WORD.findall(plain)
    kept = tuple(w for w in words if w not in GENERIC and len(w) > 1)
    dropped = tuple(w for w in words if w in GENERIC or len(w) <= 1)
    return kept, dropped


def joined_pairs(name: str) -> tuple:
    """Adjacent words run together, for names that are entirely generic.

    `Nepal Bank Ltd.` and `National Microfinance Laghubitta Bittiya Sanstha`
    have no distinctive word at all: every token is generic in this sector.
    Both are real institutions and both resolved to nothing. Their declared
    tokens hold `nepalbank` and `nationalmicrofinance`, which is the same
    words with the space removed, so that is what is tried.
    """
    folded = normalize.fold((name or "").lower())
    words = [w for w in WORD.findall(LEGAL_TAIL.sub(" ", folded))
             if len(w) > 1]
    return tuple(words[i] + words[i + 1] for i in range(len(words) - 1))


def sector_hint(name: str) -> str:
    """Which sector the dropped words point at, or empty when they disagree.

    Read from the words `tokens()` discards. A name carrying both `bank` and
    `laghubitta` gives no hint rather than a guess.
    """
    folded = normalize.fold((name or "").lower())
    seen = {SECTOR_WORDS[w] for w in WORD.findall(folded) if w in SECTOR_WORDS}
    return seen.pop() if len(seen) == 1 else ""


def score(query: set, surface: set) -> float:
    """How much of the query this asset accounts for.

    Measured over the **query**, not the union. The union looked symmetric and
    was not fair: it charged an asset for every extra alias it happened to
    declare, so 34 of 77 institutions resolved only weakly against their own
    exact names, and `Everest Bank Ltd.` scored 0.33 against Everest Bank.
    An asset having more names for itself is not evidence against a match.

    Unmatched **query** words still cost, which is the part that matters: they
    are what says `Prime Bank Kenya` is not Prime Commercial Bank. The caller
    additionally caps strength when an unmatched query word is distinctive,
    because `kenya` is not a word anybody drops by accident.
    """
    if not query or not surface:
        return 0.0
    return len(query & surface) / len(query)


class Resolver:
    """Works out which protected institution a collected post is about."""
    @classmethod
    def from_register(cls, conn):
        """Build from the engine's asset register, which is the usual path."""
        from . import register
        return cls(data=register.build(conn))

    def __init__(self, assets_path: str = "", data: dict = None):
        if data is None:
            with io.open(assets_path, encoding="utf-8") as handle:
                data = json.load(handle)
        self.assets = data["assets"]
        self.ambiguous_stems = set(data.get("ambiguous", {}))

        self.index = []
        claims: dict = {}
        for asset in self.assets:
            kept, _ = tokens(asset["name"])
            surface = set(kept)
            # The declared tokens are surface forms too: `nicasia` is how the
            # name appears without its space, and a post may write it either
            # way.
            for token in asset.get("tokens", []):
                surface.update(WORD.findall(token))
            stem = asset.get("stem", "")
            if stem:
                surface.add(stem)
            surface = {s for s in surface if s not in GENERIC and len(s) > 1}
            self.index.append((asset, surface, set(kept)))
            for word in surface:
                claims.setdefault(word, set()).add(asset["id"])

        # A word claimed by more than one institution cannot carry confidence
        # on its own. This is computed here rather than taken from the asset
        # file, because the surface set is wider than the stems.
        self.claimed_by = claims
        self.shared = {w for w, ids in claims.items() if len(ids) > 1}
        # Brand words that are ordinary English. Carried over from the asset
        # file, where the flag exists for the gate. Here it has a narrower
        # job: a caller supplying a whole name is believed, but a caller
        # supplying the bare word `Support` has given almost no information,
        # so one ordinary word on its own cannot be strong.
        self.ordinary = {a.get("stem", "") for a in self.assets
                         if a.get("unmatchable_in_text")} - {""}

    def resolve(self, name: str, minimum: float = 0.25) -> dict:
        """Best matches for a name, with the reason the score is what it is."""
        query, dropped = tokens(name)
        query_set = set(query)
        fallback = False
        if not query_set:
            # Every word was generic. Try the words run together before
            # giving up, because two real institutions are named that way.
            query_set = {p for p in joined_pairs(name)}
            fallback = bool(query_set)
        if not query_set:
            return {"name": name, "strength": NONE, "matches": [],
                    "reason": "no distinctive word after generic terms",
                    "dropped": list(dropped), "sector_hint": sector_hint(name),
                    "sectors": []}

        scored = []
        for asset, surface, name_tokens in self.index:
            value = score(query_set, surface)
            if fallback and value > 0:
                # The fallback query is a set of **alternative** joined forms,
                # not the components of one name. Most pairs are expected to
                # match nothing, so coverage of the set is the wrong measure
                # and made `National Microfinance Laghubitta Bittiya Sanstha`
                # score 0.25 against itself. Matching any one alternative is
                # a match.
                value = 1.0
            if value <= 0:
                continue
            overlap = sorted(query_set & surface)
            # How much of the institution's own name the query accounts for.
            # `Samudayik Laghubitta` resolved to Janautthan Samudayik
            # Laghubitta, because both claim `samudayik` and both scored the
            # same. The one whose own name is fully covered is the better
            # answer, and this was indexed and then never used.
            covered = (len(name_tokens & query_set) / len(name_tokens)
                       if name_tokens else 0.0)
            scored.append({"id": asset["id"], "name": asset["name"],
                           "sector": asset["sector"], "score": round(value, 3),
                           "covered": round(covered, 3), "on": overlap})
        scored.sort(key=lambda row: (-row["score"], -row["covered"],
                                     row["id"]))
        keep = [row for row in scored if row["score"] >= minimum]
        hint = sector_hint(name)

        # The sector word breaks a tie and nothing else. It cannot promote a
        # candidate that did not already match on a distinctive word.
        if hint and len(keep) > 1:
            agreeing = [row for row in keep if row["sector"] == hint]
            if len(agreeing) == 1 and agreeing[0]["score"] >= minimum:
                keep = agreeing + [r for r in keep if r is not agreeing[0]]

        if not keep:
            return {"name": name, "strength": NONE, "matches": scored[:3],
                    "reason": "nothing scored above the floor",
                    "dropped": list(dropped), "sector_hint": hint,
                    "sectors": []}

        top = keep[0]
        tied = [row for row in keep if row["score"] == top["score"]
                and row["covered"] == top["covered"]]
        if hint and top["sector"] == hint and len(
                [r for r in keep if r["sector"] == hint]) == 1:
            # Resolved by sector, so the others are no longer tied with it.
            tied = [top]
        distinctive = [w for w in top["on"] if w not in self.shared]
        # A query word that matched nothing and is not generic is evidence
        # against the match, not merely absent evidence for it. `kenya`.
        # Not applied to the fallback. There, the query is every adjacent
        # pair of words run together, and most pairs are expected to match
        # nothing: `bittiyasanstha` failing to match is the normal case, not
        # evidence against the one pair that did. Charging for it made
        # `National Microfinance Laghubitta Bittiya Sanstha` weak against
        # itself.
        leftover = [] if fallback else sorted(
            w for w in query_set - set(top["on"]) if w not in GENERIC)

        # The hint settles *which* institution, never *how confident*. An
        # earlier version let it promote `Prime Bank Kenya` to strong at a
        # score of 0.33, which is the mistake the symmetric score exists to
        # prevent, reintroduced through the back door.
        resolved_by_sector = bool(
            hint and top["sector"] == hint
            and len([r for r in keep if r["sector"] == hint]) == 1
            and len(keep) > 1)

        # "Bare" means the caller really did supply just the word. A full
        # organisational name also reduces to one distinctive token, so the
        # test is on the name as given, not on what survived stripping:
        # `Support Laghubitta Bittiya Sanstha` carries a sector word and is a
        # name, while `Support` on its own is not. Checking the reduced form
        # alone demoted six institutions that resolve correctly.
        raw_words = WORD.findall(normalize.fold((name or "").lower()))
        bare_ordinary = (len(query_set) == 1 and not fallback
                         and not sector_hint(name)
                         and len(raw_words) <= 2
                         and next(iter(query_set)) in self.ordinary)

        if bare_ordinary:
            strength, reason = WEAK, (
                "matched on %s, which is an ordinary English word, so a name "
                "consisting only of it is weak evidence"
                % ", ".join(top["on"]))
        elif leftover:
            strength, reason = WEAK, (
                "matched on %s, but %s in the query matched nothing here"
                % (", ".join(top["on"]), ", ".join(leftover)))
        elif resolved_by_sector and top["score"] >= 0.5:
            strength, reason = STRONG, (
                "matched on %s, and the name says %s, which separates it from "
                "%d other institution(s) claiming that word"
                % (", ".join(top["on"]), hint.replace("_", " "),
                   len([r for r in keep if r["sector"] != hint])))
        elif resolved_by_sector:
            strength, reason = WEAK, (
                "the name says %s, which points at this institution rather "
                "than the %d other(s) claiming %s, but the score is only %.2f"
                % (hint.replace("_", " "),
                   len([r for r in keep if r["sector"] != hint]),
                   ", ".join(top["on"]), top["score"]))
        elif len(tied) > 1:
            strength, reason = AMBIGUOUS, (
                "%d institutions share this name on %s"
                % (len(tied), ", ".join(sorted(
                    {w for row in tied for w in row["on"]}))))
        elif not distinctive:
            strength, reason = AMBIGUOUS, (
                "matched only on %s, which more than one institution claims"
                % ", ".join(top["on"]))
        elif top["score"] >= 0.5:
            strength, reason = STRONG, (
                "matched on %s, which only this institution claims%s"
                % (", ".join(distinctive),
                   " (matched on the joined form)" if fallback else ""))
        else:
            strength, reason = WEAK, (
                "matched on %s but most words on one side are unmatched"
                % ", ".join(distinctive))

        return {"name": name, "strength": strength,
                "matches": tied if len(tied) > 1 else keep[:3],
                "reason": reason, "dropped": list(dropped),
                "sector_hint": hint,
                "sectors": sorted({row["sector"] for row in tied})}
