"""The relevance gate: does this text concern a protected institution at all?

This is stage 0 and it is a **minimisation control, not an optimisation**. Text
that mentions no asset is dropped before anything is written, so the database
never holds other people's conversations. Because that decision destroys data
irreversibly, it is deterministic: no model owns it, and a model may only run
beside it and be compared.

Two dictionaries, which is the shape the literature settles on.

**Technical.** The well-formed values from `extract`: a host, a URL, an
address, a mail address, an onion. These are matched exactly and need no
guessing.

**Contextual.** The words that make a mention hostile rather than incidental:
logs, dump, access, sold. These are **fuzzed**, because a seller writes `l0gs`
and `ph1sh`, and a list of literals misses most of what is there.

The pass condition is the asset mention, never the context. A message full of
hostile words about an institution nobody here protects is not relevant, and a
dry mention of a protected brand is. Context changes priority only.
"""
from __future__ import annotations

import io
import json
import re

from .. import language, normalize
from . import extract

MAX_TEXT = 20000
SHORT_TOKEN = 6          # at or below this length, match whole words only

# Words that make a mention hostile. Deliberately small: every entry has to
# earn its place by appearing in real criminal text, and a long list of
# plausible words is how a gate becomes a sieve.
CONTEXT = (
    "logs", "log", "dump", "dumps", "combo", "combolist", "fullz", "cvv",
    "carding", "sold", "selling", "sale", "price", "access", "rdp", "vpn",
    "smtp", "webmail", "cpanel", "shell", "leak", "leaked", "breach",
    "breached", "database", "db", "otp", "otpbot", "bypass", "phish",
    "phishing", "scam", "panel", "fresh", "valid", "hacked", "exploit",
    "ransom", "stealer", "bank", "banking", "login", "credential",
    "credentials", "password", "passwords",
)

# Character swaps a seller actually uses. Bounded on purpose: each extra swap
# multiplies the variant set, and the point is coverage of the common cases
# rather than every theoretical spelling.
SWAPS = {"o": "0", "i": "1", "l": "1", "e": "3", "a": "4", "s": "5",
         "t": "7", "g": "9"}

WORD_RE = re.compile(r"[a-z0-9]+")


def fuzz(word: str, limit: int = 24) -> set:
    """A word and its common character-swapped forms."""
    out = {word}
    for plain, swapped in SWAPS.items():
        if plain in word:
            out.add(word.replace(plain, swapped))
            if len(out) >= limit:
                break
    return out


def context_vocabulary() -> set:
    """Return the context words, with their character-swapped forms, that make a post worth keeping."""
    vocab = set()
    for word in CONTEXT:
        vocab |= fuzz(word)
    return vocab


def _at_boundary(token: str, label: str) -> bool:
    """True when the token begins or ends a label, or is the whole label.

    Measured on the 191 analyst labels: matching a token anywhere inside the
    host passed **81 of 85 unrelated foreign sites**, because a brand word
    buried in an ordinary word is coincidence rather than evidence.
    `asesewaprincess.example.com` matched `esewa`, `primepayindia.example.com` matched
    `imepay`, `caminadepet.com` matched `nadep`.

    A brand used against an institution sits at a boundary instead, and every
    one of this project's six confirmed hosts does: `esewa99` starts with it,
    `connectipss` starts with it, `login-connectips` is a whole label once the
    hyphen is split, and `mailllbs` **ends** with `llbs`. So both ends count
    and the middle does not.
    """
    if not token or not label:
        # An empty token starts and ends every label, so it would match
        # everything. The caller filters short tokens, which made this
        # unreachable rather than safe.
        return False
    return label.startswith(token) or label.endswith(token)


class Gate:
    """Holds the asset dictionary and decides relevance."""

    @classmethod
    def from_register(cls, conn):
        """Build from the engine's asset register, which is the usual path."""
        from . import register
        return cls(data=register.build(conn))

    def __init__(self, assets_path: str = "", data: dict = None):
        if data is None:
            with io.open(assets_path, encoding="utf-8") as handle:
                data = json.load(handle)
        self.schema = data.get("schema", "")
        self.assets = data["assets"]
        self.ambiguous = data.get("ambiguous", {})
        self.context = context_vocabulary()

        # token -> set of asset ids. Only text-safe tokens: a brand word that
        # is ordinary English is excluded by the asset builder, because a gate
        # matching "support" fires on every message containing the word.
        self.tokens: dict = {}
        self.domains: dict = {}
        self.stems: dict = {}
        # Used only inside a hostname label, never against prose.
        self.host_tokens: dict = {}
        for asset in self.assets:
            for token in asset.get("text_tokens", asset.get("tokens", [])):
                self.tokens.setdefault(token, set()).add(asset["id"])
            for domain in asset.get("domains", []):
                self.domains.setdefault(domain, set()).add(asset["id"])
            # The stem is the bare brand word. It has to be in the vocabulary
            # or a plain mention of "Laxmi" matches nothing, because the asset
            # file holds only the compounds `laxmisunrise` and `laxmibank`.
            # Stems that are ordinary English are excluded, which is what the
            # unmatchable flag is for.
            for token in asset.get("host_tokens", []):
                self.host_tokens.setdefault(token, set()).add(asset["id"])
            stem = asset.get("stem", "")
            if stem and not asset.get("unmatchable_in_text"):
                self.stems.setdefault(stem, set()).add(asset["id"])
        self.unmatchable = [a["id"] for a in self.assets
                            if a.get("unmatchable_in_text")]

    # --- matching ----------------------------------------------------------

    def _brand_hits(self, lowered: str, words: set) -> dict:
        hits: dict = {}
        for stem, ids in self.stems.items():
            # A bare brand word in prose is matched as a whole word only.
            if stem in words:
                for asset_id in ids:
                    hits.setdefault(asset_id, set()).add(stem)
        for token, ids in self.tokens.items():
            if len(token) <= SHORT_TOKEN:
                # Whole word only. The other tool learned this the hard way:
                # a short keyword matched as a substring produced most of its
                # noise.
                if token not in words:
                    continue
            elif token not in lowered:
                continue
            for asset_id in ids:
                hits.setdefault(asset_id, set()).add(token)
        return hits

    def _host_label_hits(self, values: dict) -> dict:
        """Brand tokens inside an extracted hostname's own labels.

        Whole-word matching is right for prose and wrong here. `esewa99.example.com`
        and `nabilbank-verify.top` are the actual attack pattern, and in both
        the brand sits inside a longer label, so a word-boundary rule misses
        exactly the names that matter. Matching is confined to the labels of a
        value the parser already validated, which is why a substring is safe
        here and would not be in free text.
        """
        hits: dict = {}
        candidates = set(values["hosts"]) | set(values["onions"])
        for url in values["urls"]:
            rest = url.split("://", 1)[-1]
            candidates.add(rest.split("/", 1)[0].split(":", 1)[0].lower())
        for host in candidates:
            labels = [part for part in host.replace("-", ".").split(".")
                      if part]
            for vocab in (self.tokens, self.stems, self.host_tokens):
                for token, ids in vocab.items():
                    if len(token) < 4:
                        continue
                    if not any(_at_boundary(token, label)
                               for label in labels):
                        continue
                    for asset_id in ids:
                        hits.setdefault(asset_id, set()).add(
                            token + "@" + host)
        return hits

    def _domain_hits(self, values: dict) -> dict:
        hits: dict = {}
        seen = set(values["hosts"]) | {e.split("@", 1)[1]
                                       for e in values["emails"]}
        for host in seen:
            for domain, ids in self.domains.items():
                if host == domain or host.endswith("." + domain):
                    for asset_id in ids:
                        hits.setdefault(asset_id, set()).add(domain)
        return hits

    def judge(self, text: str) -> dict:
        """Decide, and say why in terms a person can check.

        Returns `relevant`, the assets matched, the context words present, the
        values extracted and the obfuscations used.
        """
        text = (text or "")[:MAX_TEXT]
        folded = normalize.fold(text.lower())
        words = set(WORD_RE.findall(folded))

        values = extract.values(text)
        brands = self._brand_hits(folded, words)
        domains = self._domain_hits(values)
        labels = self._host_label_hits(values)

        assets: dict = {}
        for source_hits in (brands, domains, labels):
            for asset_id, matched in source_hits.items():
                assets.setdefault(asset_id, set()).update(matched)

        # An asset that matched only on a word somebody else also claims is
        # the weaker candidate when another asset matched on a word only it
        # claims. `laxmisunrise-nid-sample.vercel.app` matched CB10 on
        # `laxmisunrise`, which only CB10 claims, and MF13 on the bare stem
        # `laxmi`, which both claim: a claim against MF13 is a false
        # attribution somebody has to read and reject.
        #
        # Genuine ambiguity is untouched. Where **no** asset has a
        # distinctive match, as in a bare mention of "Laxmi", every candidate
        # is kept and the finding is attributed to neither.
        distinctive_assets = {
            asset_id for asset_id, matched in assets.items()
            if any(token.split("@", 1)[0] not in self.ambiguous
                   for token in matched)}
        if distinctive_assets and len(distinctive_assets) < len(assets):
            assets = {k: v for k, v in assets.items()
                      if k in distinctive_assets}

        context_hits = sorted(words & self.context)
        # The lure wording layer, which until now was reachable from no code
        # path at all. It holds the Romanised Nepali phrases a real lure uses,
        # `khata bandha`, `turant`, `nagarikta pramanit`, alongside the
        # English urgency and authority families.
        #
        # It raises priority and it **cannot** make text relevant. Wording is
        # not evidence: a message full of urgency that names no protected
        # asset is somebody else's conversation, and the gate drops before
        # storage, so letting a tone decide what is kept would fill the
        # database with other people's messages. This is the same cap the
        # engine puts on wording in its own rules, where `L01` can never
        # raise an action above `alert`.
        wording = language.scan(text)
        # A stem claimed by more than one institution cannot attribute a
        # finding to a sector, so it is reported and attributed to neither.
        # Ambiguous means more than one institution could be meant. Computed
        # **after** narrowing, because a shared word that appears alongside a
        # distinctive one has been resolved: `laxmisunrise-nid-sample.vercel.app`
        # matched the shared `laxmi` and the distinctive `laxmisunrise`, and
        # reporting it as ambiguous told an analyst that no sector was implied
        # when the sector had in fact been identified.
        shared_tokens = sorted(
            {t.split("@", 1)[0] for matched in assets.values() for t in matched
             if t.split("@", 1)[0] in self.ambiguous})
        ambiguous = shared_tokens if len(assets) > 1 else []

        reasons = []
        if brands:
            reasons.append("brand token")
        if domains:
            reasons.append("official domain")
        if labels:
            reasons.append("brand inside a hostname")
        if not assets:
            reasons.append("no protected asset mentioned")

        return {
            "relevant": bool(assets),
            "assets": {k: sorted(v) for k, v in sorted(assets.items())},
            "ambiguous": ambiguous,
            "context": context_hits,
            "priority": _priority(bool(assets), len(context_hits), values,
                                  wording),
            "wording": sorted(wording),
            "wording_examples": {family: hits[:2]
                                 for family, hits in sorted(wording.items())},
            "values": values,
            "reasons": reasons,
        }


def _priority(relevant: bool, context_count: int, values: dict,
              wording: dict | None = None) -> int:
    """Nothing irrelevant has a priority. Context, values and wording raise it.

    Wording adds at most one, and only to text that was already relevant. A
    lure that threatens account closure in Romanised Nepali is worth reading
    sooner than a neutral mention of the same brand, and it is still only a
    reason to look, which is why it buys one point and not a verdict.
    """
    if not relevant:
        return 0
    score = 1
    if context_count:
        score += min(2, context_count)
    if values["hosts"] or values["urls"]:
        score += 1
    if values["tricks"]:
        score += 1
    if values["onions"]:
        score += 1
    if wording:
        score += 1
    return score
