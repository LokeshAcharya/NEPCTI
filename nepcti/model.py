"""The machine learning layer, which scores and never decides.

What it is for
--------------
The rules catch brand impersonation. They only work because they are handed the
79 protected domains: take that list away and they detect nothing. The model
does the job rules cannot, which is to score a name that imitates nothing at
all. The first two rows of the training data make the difference plain:

    petrcennan.shop        phishing
    amazom.yunmdzf.xyz     phishing

The second is a brand lookalike and a rule could reach it. The first imitates
nothing, and no rule anyone could write would flag it, yet it is phishing.
Something in the shape of the name separates it from a real site, and that is
what is learned here.

Three design decisions
----------------------
**It can never produce a block.** The action it contributes is capped in code at
`alert`, so even a policy file edited to say otherwise cannot make a score
block a name. A score is not a sentence, and only something that can be stated
in one sentence is allowed to block (PLAN.md D3).

**The trained model is stored as JSON, never as a pickle.** Loading a pickle
runs whatever is inside it, so a model file would become an arbitrary code
execution path into a security tool. Coefficients, the scaler and the n-gram
weights are plain numbers, the sigmoid is six lines, and inference needs no
scikit-learn at all. It also means the model is readable: anyone can open the
file and see that `kyc` carries a positive weight.

**The score is corrected for the base rate.** Training is balanced, 20,000
against 20,000, so the raw output answers "is this phishing, given a coin flip".
A real candidate stream is nothing like that: five in-scope positives among 578
candidates is under one percent. Reporting the raw number as a probability would
overstate every score by about two orders of magnitude, so the intercept is
shifted to an assumed base rate and the assumption is recorded in the file.
"""

from __future__ import annotations

import csv
import json
import math
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from . import normalize, safety

MODEL_FILE = "model.json"
MODEL_RULE = "M01"

# A score only ever contributes this much, whatever a policy file says.
MAX_MODEL_ACTION = "alert"

NGRAM = 3
MAX_NGRAMS = 2000
DEFAULT_BASE_RATE = 0.01
DEFAULT_FPR_BUDGET = 0.001
EDIT_CAP = 2
BLOCK_CANDIDATES = 60
MIN_SHARED_GRAMS = 2

RISKY_SUFFIXES = frozenset("""
xyz top icu cyou click link live online site shop store space website fun
tk ml ga cf gq pw buzz vip win bet lol work rest sbs lat bond cfd monster
men racing review date stream download party science cricket accountant
""".split())

NUMERIC_FEATURES = (
    "host_len", "n_labels", "n_hyphens", "n_digits", "digit_ratio", "entropy",
    "vowel_ratio", "max_label_len", "longest_consonant_run", "has_punycode",
    "non_ascii", "mixed_script", "platform_suffix", "risky_suffix",
    "lure_term", "edit_distance", "skeleton_collision", "reference_token",
)

VOWELS = set("aeiou")


class OwnerIndex:
    """Finds the nearest reference name without comparing against all of them.

    The first attempt at training compared each of 35,000 hosts against 5,000
    reference names, which is 175 million edit distances and did not finish.
    So reference names are indexed by their letter pairs: a name one edit away
    still shares most of its pairs, so only the few dozen names that share any
    are worth measuring. Work per host is bounded, which is what makes the
    feature affordable at all (SECURITY.md C7 applies to training too).
    """

    def __init__(self, owners):
        self.owners = [owner for owner in owners if owner]
        self.by_gram = {}
        for index, owner in enumerate(self.owners):
            for gram in self._grams(owner):
                self.by_gram.setdefault(gram, []).append(index)

    @staticmethod
    def _grams(text: str) -> set:
        if len(text) < 2:
            return {text}
        return {text[i:i + 2] for i in range(len(text) - 1)}

    def nearest(self, owner: str, cap: int = EDIT_CAP) -> int:
        """Return the smallest edit distance from owner to any indexed official name, or cap + 1 if none is within cap."""
        if not owner or not self.owners:
            return cap + 1
        counts = {}
        for gram in self._grams(owner):
            for index in self.by_gram.get(gram, ()):
                counts[index] = counts.get(index, 0) + 1
        candidates = sorted(
            (count, index) for index, count in counts.items()
            if count >= MIN_SHARED_GRAMS
        )
        best = cap + 1
        for _, index in candidates[-BLOCK_CANDIDATES:]:
            candidate = self.owners[index]
            if abs(len(candidate) - len(owner)) > cap:
                continue
            distance = _bounded_distance(owner, candidate, min(best - 1, cap))
            if distance < best:
                best = distance
                if best == 0:
                    break
        return min(best, cap + 1)


@dataclass
class Reference:
    """What the features are measured against.

    At training time this is a pool of popular domains, so the model learns
    what a lookalike of something popular looks like. At inference time it is
    the protected brands. The feature code is identical either way, which is
    the only reason a model trained on global data can be applied here at all.
    """

    owners: frozenset = frozenset()
    skeletons: frozenset = frozenset()
    tokens: frozenset = frozenset()
    lures: frozenset = frozenset()
    index: object = None

    def __post_init__(self):
        if self.index is None:
            object.__setattr__(self, "index", OwnerIndex(self.owners))

    def nearest_owner(self, owner: str, cap: int = EDIT_CAP) -> int:
        """Return the edit distance from owner to the closest official name, or cap + 1 when there is no index."""
        return self.index.nearest(owner, cap) if self.index else cap + 1

    @classmethod
    def from_hosts(cls, hosts, lures=()):
        """Build a reference from a list of official hostnames and optional lure terms."""
        owners, skeletons, tokens = set(), set(), set()
        for host in hosts:
            analysis = normalize.analyze(host)
            owner = _owner(analysis)
            if owner and len(owner) >= 4:
                owners.add(owner)
                tokens.add(owner)
            if analysis.skeleton:
                skeletons.add(analysis.skeleton)
        return cls(frozenset(owners), frozenset(skeletons), frozenset(tokens),
                   frozenset(t.lower() for t in lures))

    @classmethod
    def from_db(cls, conn):
        """Build a reference from the official domains, skeletons and lure terms stored in the database."""
        owners, skeletons, tokens = set(), set(), set()
        for row in conn.execute("SELECT domain, suffix, skeleton FROM official_domains"):
            domain, suffix = row["domain"], row["suffix"] or ""
            owner = domain[: -(len(suffix) + 1)].split(".")[-1] if \
                suffix and domain.endswith("." + suffix) else domain.split(".")[0]
            if owner:
                owners.add(owner)
            if row["skeleton"]:
                skeletons.add(row["skeleton"])
        for row in conn.execute("SELECT keyword FROM brand_keywords"):
            tokens.add(row["keyword"].replace("-", ""))
        lures = {row["term"] for row in conn.execute("SELECT term FROM lure_terms")}
        return cls(frozenset(owners), frozenset(skeletons), frozenset(tokens),
                   frozenset(lures))


MAX_TOKENS_MEASURED = 4
MIN_TOKEN_LEN = 4


def _tokens(host: str, suffix: str = "") -> list:
    """Every dot and hyphen separated part worth measuring.

    Measuring only the registrable owner misses the two commonest shapes.
    In amazom.yunmdzf.xyz the lookalike is the subdomain, and the owner label
    is the meaningless yunmdzf. In laxmisunrise-nid-sample.vercel.app the brand is a
    hyphen token inside the owner. So each part is measured and the closest
    one counts.
    """
    # The public suffix is not a brand. Measuring it matched petrcennan.shop
    # at one edit on the token "shop", which says nothing about the name.
    skip = {part for part in (suffix or "").split(".") if part}
    parts = []
    for label in host.split("."):
        for piece in label.split("-"):
            if len(piece) >= MIN_TOKEN_LEN and piece not in parts and piece not in skip:
                parts.append(piece)
    parts.sort(key=len, reverse=True)
    return parts[:MAX_TOKENS_MEASURED]


def _owner(analysis) -> str:
    host, suffix = analysis.host_ascii or analysis.host, analysis.suffix or ""
    if suffix and host.endswith("." + suffix):
        return host[: -(len(suffix) + 1)].split(".")[-1]
    return host.split(".")[0]


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def _longest_consonant_run(text: str) -> int:
    best = run = 0
    for char in text:
        if char.isalpha() and char not in VOWELS:
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


def _bounded_distance(left: str, right: str, limit: int) -> int:
    if left == right:
        return 0
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    previous = list(range(len(right) + 1))
    for i, lch in enumerate(left, start=1):
        current, best = [i], i
        for j, rch in enumerate(right, start=1):
            cost = 0 if lch == rch else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            current.append(value)
            best = min(best, value)
        if best > limit:
            return limit + 1
        previous = current
    return previous[-1]


def numeric_features(host: str, reference: Reference) -> dict:
    """Features that need no brand list, plus three measured against one."""
    analysis = normalize.analyze(host)
    ascii_host = analysis.host_ascii or analysis.host
    owner = _owner(analysis)
    labels = [part for part in ascii_host.split(".") if part]
    letters = [c for c in owner if c.isalpha()]

    distance = EDIT_CAP + 1
    for token in _tokens(ascii_host, analysis.suffix):
        distance = min(distance, reference.nearest_owner(token))
        if distance == 0:
            break

    token_hit = 0
    if reference.tokens:
        squashed = ascii_host.replace(".", "").replace("-", "")
        for token in reference.tokens:
            if len(token) >= 5 and token in squashed:
                token_hit = 1
                break

    lure_hit = 0
    if reference.lures:
        for term in reference.lures:
            if len(term) >= 3 and term in ascii_host:
                lure_hit = 1
                break

    return {
        "host_len": float(len(ascii_host)),
        "n_labels": float(len(labels)),
        "n_hyphens": float(ascii_host.count("-")),
        "n_digits": float(sum(c.isdigit() for c in ascii_host)),
        "digit_ratio": sum(c.isdigit() for c in ascii_host) / max(1, len(ascii_host)),
        "entropy": _entropy(owner),
        "vowel_ratio": sum(c in VOWELS for c in letters) / max(1, len(letters)),
        "max_label_len": float(max((len(part) for part in labels), default=0)),
        "longest_consonant_run": float(_longest_consonant_run(owner)),
        "has_punycode": 1.0 if analysis.has("PUNYCODE") else 0.0,
        "non_ascii": 1.0 if analysis.has("NON_ASCII") else 0.0,
        "mixed_script": 1.0 if analysis.has("MIXED_SCRIPT") else 0.0,
        "platform_suffix": 1.0 if analysis.platform else 0.0,
        "risky_suffix": 1.0 if (analysis.suffix or "").split(".")[-1]
        in RISKY_SUFFIXES else 0.0,
        "lure_term": float(lure_hit),
        "edit_distance": float(min(distance, EDIT_CAP + 1)),
        "skeleton_collision": 1.0 if (
            analysis.skeleton in reference.skeletons and ascii_host not in reference.skeletons
        ) else 0.0,
        "reference_token": float(token_hit),
    }


def ngrams(host: str) -> list:
    """Character n-grams of the name, padded so a start and end are visible."""
    text = f" {unicodedata.normalize('NFKC', host.lower())} "
    return [text[i:i + NGRAM] for i in range(len(text) - NGRAM + 1)]


@dataclass
class Model:
    """A trained model, loaded from plain numbers."""

    numeric_names: list = field(default_factory=list)
    numeric_mean: list = field(default_factory=list)
    numeric_scale: list = field(default_factory=list)
    numeric_coef: list = field(default_factory=list)
    ngram_coef: dict = field(default_factory=dict)
    intercept: float = 0.0
    base_rate: float = DEFAULT_BASE_RATE
    train_base_rate: float = 0.5
    threshold: float = 0.5
    metadata: dict = field(default_factory=dict)

    @property
    def prior_shift(self) -> float:
        """Move the intercept from the training base rate to the assumed one."""
        def logit(p):
            """Return the log-odds of probability p, clipped away from 0 and 1."""
            p = min(max(p, 1e-9), 1 - 1e-9)
            return math.log(p / (1 - p))

        return logit(self.base_rate) - logit(self.train_base_rate)

    def raw_logit(self, host: str, reference: Reference) -> float:
        """Return the model's log-odds for host before any prior shift, from the standardised numeric features and n-grams."""
        values = numeric_features(host, reference)
        total = self.intercept
        for name, mean, scale, coef in zip(
            self.numeric_names, self.numeric_mean, self.numeric_scale,
            self.numeric_coef,
        ):
            scaled = (values.get(name, 0.0) - mean) / (scale or 1.0)
            total += scaled * coef
        seen = set()
        for gram in ngrams(host):
            if gram in seen:
                continue  # the trained vectoriser was binary
            seen.add(gram)
            total += self.ngram_coef.get(gram, 0.0)
        return total

    def score(self, host: str, reference: Reference) -> float:
        """A calibrated probability, corrected for the assumed base rate.

        A name that is not canonical scores zero. The control-character check
        is separate from the validity check on purpose: urlsplit quietly
        removes newlines and tabs, so "evil.com\\ninjected" arrives here as the
        perfectly valid "evil.cominjected". Scoring that would mean putting a
        number on a name the sender never wrote, which is the same mistake this
        project has now made twice elsewhere and tests against in both places.
        """
        analysis = normalize.analyze(host)
        if analysis.has("CONTROL_CHAR"):
            return 0.0
        if not safety.is_valid_hostname(analysis.host_ascii or host):
            return 0.0
        logit = self.raw_logit(host, reference) + self.prior_shift
        return 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, logit))))

    def explain(self, host: str, reference: Reference, limit: int = 4) -> list:
        """The features that pushed this score up, strongest first."""
        values = numeric_features(host, reference)
        parts = []
        for name, mean, scale, coef in zip(
            self.numeric_names, self.numeric_mean, self.numeric_scale,
            self.numeric_coef,
        ):
            scaled = (values.get(name, 0.0) - mean) / (scale or 1.0)
            parts.append((scaled * coef, name))
        for gram in sorted(set(ngrams(host))):
            weight = self.ngram_coef.get(gram)
            if weight:
                parts.append((weight, f"the letters {gram.strip() or 'space'!r}"))
        parts.sort(reverse=True)
        return [name for value, name in parts[:limit] if value > 0]

    def to_json(self) -> str:
        """Serialise the model to the readable JSON format stored on disk."""
        return json.dumps({
            "format": "nepcti-model-1",
            "numeric_names": self.numeric_names,
            "numeric_mean": self.numeric_mean,
            "numeric_scale": self.numeric_scale,
            "numeric_coef": self.numeric_coef,
            "ngram_coef": self.ngram_coef,
            "intercept": self.intercept,
            "base_rate": self.base_rate,
            "train_base_rate": self.train_base_rate,
            "threshold": self.threshold,
            "metadata": self.metadata,
        }, indent=1, sort_keys=True) + "\n"

    @classmethod
    def from_json(cls, text: str) -> "Model":
        """Load a model from its JSON text, refusing anything that is not a NepCTI model file."""
        payload = json.loads(text)
        if payload.get("format") != "nepcti-model-1":
            raise ValueError("not a NepCTI model file")
        return cls(
            numeric_names=list(payload["numeric_names"]),
            numeric_mean=[float(v) for v in payload["numeric_mean"]],
            numeric_scale=[float(v) for v in payload["numeric_scale"]],
            numeric_coef=[float(v) for v in payload["numeric_coef"]],
            ngram_coef={str(k): float(v) for k, v in payload["ngram_coef"].items()},
            intercept=float(payload["intercept"]),
            base_rate=float(payload.get("base_rate", DEFAULT_BASE_RATE)),
            train_base_rate=float(payload.get("train_base_rate", 0.5)),
            threshold=float(payload.get("threshold", 0.5)),
            metadata=dict(payload.get("metadata", {})),
        )


def model_path(cfg) -> Path:
    """Return where the trained model file lives, next to the database."""
    return Path(cfg.db_path).parent / MODEL_FILE


def load(cfg):
    """Load the model, or None when none has been trained."""
    path = model_path(cfg)
    if not path.exists():
        return None
    try:
        return Model.from_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError):
        return None


def capped_action(policy_action: str) -> str:
    """Whatever a policy file says, a score never blocks."""
    from .policy import STRENGTH

    if STRENGTH.get(policy_action, 0) > STRENGTH[MAX_MODEL_ACTION]:
        return MAX_MODEL_ACTION
    return policy_action


# --- training ---------------------------------------------------------------

def read_public_sample(path) -> tuple:
    """The 40,000 hostname training set: 20,000 phishing, 20,000 popular."""
    phishing, benign = [], []
    with open(path, newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            host = (row.get("host") or "").strip().lower()
            if not host:
                continue
            (phishing if row.get("y") == "1" else benign).append(host)
    return phishing, benign


def train(
    public_csv,
    lures=(),
    reference_size: int = 3000,
    base_rate: float = DEFAULT_BASE_RATE,
    fpr_budget: float = DEFAULT_FPR_BUDGET,
    official_domains=(),
    stream_hosts=(),
    seed: int = 42,
) -> tuple:
    """Fit the model and choose a threshold. Needs scikit-learn; inference does not.

    The reference pool is held out of training, so no host is ever measured
    against itself.
    """
    import numpy
    from scipy.sparse import csr_matrix, hstack
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import average_precision_score, roc_auc_score
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler

    phishing, benign = read_public_sample(public_csv)
    if not phishing or not benign:
        raise ValueError("the training file has no usable rows")

    rng = numpy.random.default_rng(seed)
    benign = list(benign)
    rng.shuffle(benign)
    reference_hosts = benign[:reference_size]
    benign_pool = benign[reference_size:]
    reference = Reference.from_hosts(reference_hosts, lures=lures)

    hosts = phishing + benign_pool
    labels = [1] * len(phishing) + [0] * len(benign_pool)

    numeric = [numeric_features(host, reference) for host in hosts]
    matrix = numpy.array(
        [[row[name] for name in NUMERIC_FEATURES] for row in numeric], dtype=float
    )
    scaler = StandardScaler().fit(matrix)

    vectoriser = CountVectorizer(
        analyzer="char_wb", ngram_range=(NGRAM, NGRAM), max_features=MAX_NGRAMS,
        binary=True, lowercase=True, min_df=5,
    )
    grams = vectoriser.fit_transform(hosts)

    features = hstack([csr_matrix(scaler.transform(matrix)), grams]).tocsr()
    target = numpy.array(labels)

    train_x, test_x, train_y, test_y = train_test_split(
        features, target, test_size=0.2, random_state=seed, stratify=target
    )
    classifier = LogisticRegression(max_iter=3000, C=1.0, solver="liblinear")
    classifier.fit(train_x, train_y)

    probabilities = classifier.predict_proba(test_x)[:, 1]
    held_out = {
        "roc_auc": round(float(roc_auc_score(test_y, probabilities)), 4),
        "average_precision": round(
            float(average_precision_score(test_y, probabilities)), 4
        ),
        "n_train": int(train_x.shape[0]),
        "n_test": int(test_x.shape[0]),
    }

    coefficients = classifier.coef_[0]
    n_numeric = len(NUMERIC_FEATURES)
    vocabulary = vectoriser.get_feature_names_out()
    model = Model(
        numeric_names=list(NUMERIC_FEATURES),
        numeric_mean=[float(v) for v in scaler.mean_],
        numeric_scale=[float(v) for v in scaler.scale_],
        numeric_coef=[float(v) for v in coefficients[:n_numeric]],
        ngram_coef={
            str(vocabulary[i]): float(coefficients[n_numeric + i])
            for i in range(len(vocabulary))
            if abs(coefficients[n_numeric + i]) > 1e-6
        },
        intercept=float(classifier.intercept_[0]),
        base_rate=float(base_rate),
        train_base_rate=0.5,
        metadata={
            "trained_from": str(public_csv),
            "phishing_rows": len(phishing),
            "benign_rows": len(benign_pool),
            "reference_pool": len(reference_hosts),
            "held_out": held_out,
            "seed": seed,
            "note": (
                "Trained only on public global hostnames, with no Nepali "
                "example. The reference pool was held out of training."
            ),
        },
    )

    # The budget has to be measured on names that look like the stream the
    # tool will actually see. Popular global domains are a poor stand-in: a
    # candidate set is mostly parked lookalikes and unrelated foreign sites,
    # which score far higher than a top-ranked site does. Unlabelled candidates
    # are used for this, never the analyst-labelled set, so the threshold is
    # chosen on one set of names and measured on another.
    threshold, fpr_detail = choose_threshold(
        model, reference, official_domains,
        list(benign_pool[:3000]) + list(stream_hosts), fpr_budget
    )
    model.threshold = threshold
    model.metadata["threshold"] = fpr_detail
    return model, reference


def choose_threshold(model, reference, official_domains, benign_hosts,
                     budget: float = DEFAULT_FPR_BUDGET) -> tuple:
    """Pick the threshold from a false-positive budget, not from accuracy.

    An accuracy figure on a balanced set says nothing about a stream where
    fewer than one name in a hundred is phishing. What matters operationally is
    how often a legitimate name is flagged, so the threshold is the lowest one
    that keeps that below the budget, measured on real benign names and on the
    protected domains themselves.
    """
    benign_scores = sorted(
        (model.score(host, reference) for host in benign_hosts), reverse=True
    )
    official_scores = sorted(
        (model.score(domain, reference) for domain in official_domains), reverse=True
    )
    pool = benign_scores + official_scores
    if not pool:
        return 0.5, {"budget": budget, "note": "no benign sample, kept 0.5"}

    allowed = max(0, int(len(pool) * budget))
    ranked = sorted(pool, reverse=True)
    threshold = ranked[allowed] if allowed < len(ranked) else ranked[-1]
    threshold = min(0.999, max(0.01, threshold + 1e-9))

    # What the threshold actually achieves, not only what was asked for. A
    # budget can be unreachable: if more names than the budget allows all sit
    # at the top of the range, no threshold separates them, and saying so is
    # more use than quietly reporting the request as though it were met.
    over = sum(1 for score in pool if score >= threshold)
    achieved = over / len(pool)
    return threshold, {
        "budget": budget,
        "benign_sample": len(benign_scores),
        "official_domains": len(official_scores),
        "allowed_false_positives": allowed,
        "chosen": round(threshold, 6),
        "flagged_in_calibration": over,
        "achieved_rate": round(achieved, 6),
        "budget_met": achieved <= budget,
        "official_above_threshold": sum(
            1 for score in official_scores if score >= threshold
        ),
        "max_official_score": round(max(official_scores), 6) if official_scores else None,
    }
