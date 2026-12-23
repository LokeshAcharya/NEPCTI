"""The rule engine: deterministic checks, each with a one-sentence reason.

Only rules live here. A rule may be wired to `block` because its reason can be
stated plainly and audited afterwards. The model is not a rule and never reaches
this module (SECURITY.md C9, PLAN.md D3).

Trust is checked before any rule result is applied: a name the bank has marked
legitimate is allowed even when rules fire, and the rules that fired are kept so
the disagreement is visible rather than lost (D5).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import decay, model as model_module, normalize
from . import policy as policy_module, safety, trust

MAX_EDIT_DISTANCE = 2
TOKEN_ONLY_EXTRA = frozenset({"nabil", "sanima", "imepay"})
TOKEN_ONLY_MAX_LEN = 4
PARKING_BRAND_THRESHOLD = 3

# Trust is the bank's decision and overrules the engine, with two exceptions.
# A confirmed indicator still needs a person to look. And a name that cannot
# resolve to the brand it reads as is not that brand, so trusting the brand
# says nothing about it.
NOT_OVERRULED_BY_TRUST = frozenset({"R01", "R15"})


@dataclass
class Finding:
    """One rule that fired for a host, with its confidence and the reason shown to the analyst."""
    rule_id: str
    name: str
    confidence: str
    reason: str


@dataclass
class Verdict:
    """The outcome of evaluating one host for one type of machine: the action, the rules that fired and any trust decision."""
    host: str
    asset_class: str
    action: str = "allow"
    findings: list = field(default_factory=list)
    trusted: bool = False
    trust_reason: str = ""
    suppressed: list = field(default_factory=list)
    analysis: object = None
    model_score: float = None
    model_drivers: list = field(default_factory=list)

    def rule_ids(self) -> list:
        """Return the identifiers of the rules that fired, in the order they fired."""
        return [f.rule_id for f in self.findings]


def bounded_levenshtein(left: str, right: str, limit: int = MAX_EDIT_DISTANCE) -> int:
    """Edit distance, giving up once it passes `limit` (SECURITY.md C7)."""
    if left == right:
        return 0
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    previous = list(range(len(right) + 1))
    for i, lch in enumerate(left, start=1):
        current = [i]
        best = i
        for j, rch in enumerate(right, start=1):
            cost = 0 if lch == rch else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            current.append(value)
            best = min(best, value)
        if best > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _owner_label(host: str, suffix: str) -> str:
    if suffix and host.endswith("." + suffix):
        return host[: -(len(suffix) + 1)].split(".")[-1]
    return host.split(".")[0]


MAX_JOINED_TOKENS = 4


def _token_forms(host: str) -> set:
    """Every way the separators in a hostname could be hiding a brand name.

    Each dot and hyphen separated part, plus runs of consecutive parts joined
    together, so `prime-bank-x` offers `primebank` while
    `primebankingservices` does not. This is stricter than a substring test,
    which matched the brand `primebank` inside the real British company
    primebankingservices.example.com.
    """
    forms = set()
    labels = [part for part in host.split(".") if part]
    for label in labels:
        parts = [p for p in label.split("-") if p]
        forms.update(parts)
        forms.add(label.replace("-", ""))
        for start in range(len(parts)):
            joined = ""
            for offset in range(start, min(start + MAX_JOINED_TOKENS, len(parts))):
                joined += parts[offset]
                forms.add(joined)
    # Runs of whole labels too. nabil.bank.secure-login.xyz reads as the brand
    # to a person, and splitting the brand across a dot was getting past every
    # rule because tokens were only ever joined inside one label.
    for start in range(len(labels)):
        joined = ""
        for offset in range(start, min(start + MAX_JOINED_TOKENS, len(labels))):
            joined += labels[offset].replace("-", "")
            forms.add(joined)
    return forms


class Context:
    """Everything the rules need, read once from the database."""

    def __init__(self, conn, cfg=None):
        self.conn = conn
        self.model = None
        self.model_reference = None
        if cfg is None:
            from . import config as config_module

            try:
                cfg = config_module.load()
            except Exception:
                cfg = None
        if cfg is not None:
            self.model = model_module.load(cfg)
            if self.model is not None:
                self.model_reference = model_module.Reference.from_db(conn)
        self.official = {}
        self.official_owners = {}
        self.official_skeletons = {}
        for row in conn.execute(
            "SELECT domain, brand_id, suffix, skeleton FROM official_domains"
        ):
            domain = row["domain"]
            self.official[domain] = row["brand_id"]
            owner = _owner_label(domain, row["suffix"] or "")
            if owner:
                self.official_owners.setdefault(owner, (domain, row["brand_id"]))
            if row["skeleton"]:
                self.official_skeletons.setdefault(
                    row["skeleton"], (domain, row["brand_id"])
                )

        self.keywords = {}
        for row in conn.execute("SELECT keyword, brand_id FROM brand_keywords"):
            self.keywords.setdefault(row["keyword"], row["brand_id"])

        self.lure_terms = {
            row["term"] for row in conn.execute("SELECT term FROM lure_terms")
        }

        self.indicators = {}
        for row in conn.execute(
            "SELECT host, kind, label, confidence, to_ids, status FROM indicators"
        ):
            self.indicators[row["host"]] = dict(row)

        self.registered_variants = {}
        for row in conn.execute(
            "SELECT host, base_domain, algorithm FROM variants WHERE exists_dns = 1"
        ):
            self.registered_variants[row["host"]] = dict(row)

        # How many distinct brands share one address. Counted from the target
        # ids rather than the keyword string, because a candidate can carry
        # several keywords for the same institution.
        brands_per_ip = {}
        self.candidate_ips = {}
        for row in conn.execute("SELECT host, ip, target_ids FROM candidates"):
            address = (row["ip"] or "").strip()
            self.candidate_ips[row["host"]] = address or None
            if not address:
                continue
            ids = {part.strip() for part in (row["target_ids"] or "").split(";") if part.strip()}
            brands_per_ip.setdefault(address, set()).update(ids)
        self.parking_ips = {
            address: len(ids)
            for address, ids in brands_per_ip.items()
            if len(ids) >= PARKING_BRAND_THRESHOLD
        }

    def brand_hits(self, host: str) -> list:
        """Brand keywords present in a hostname, matched at separator boundaries.

        Stricter than the substring rule used during collection, which is left
        frozen in the research. Brand matches are what drive a block, so a
        loose match here is what costs a legitimate business its access.
        """
        forms = _token_forms(host)
        return [
            (keyword, brand_id)
            for keyword, brand_id in self.keywords.items()
            if keyword.replace("-", "") in forms
        ]

    def lure_hits(self, host: str) -> list:
        """Lure terms, anchored to the edge of a part of the name.

        A lure is allowed to run together with other text, because
        `sunrise-mailllbs` hides the lure `mail` against the institution's
        acronym. But it must sit at the start or the end of a part, otherwise
        short terms turn up inside ordinary words: `obss` matched the middle of
        `jobssecurite` in a real French recruitment site, and the research's own
        notes on these terms say "short so expect noise".
        """
        parts = [p for label in host.split(".") for p in label.split("-") if p]
        hits = set()
        for term in self.lure_terms:
            for part in parts:
                if part == term or part.startswith(term) or part.endswith(term):
                    hits.add(term)
                    break
        return sorted(hits)

    def brand_hits_for(self, analysis) -> list:
        """Match brands on the readable and folded forms, never on punycode.

        A punycode encoding suffix can itself contain a brand keyword.
        xn--ullensvangbredbnd-nrb.no is a Norwegian broadband company, and its
        encoded form ends in "-nrb", which is Nepal Rastra Bank's keyword. Read
        as punycode it looks like a brand match; read as the decoded name
        ullensvangbredband.no it plainly is not.
        """
        return self._hits_for(analysis, self.brand_hits, lambda item: item[0])

    def lure_hits_for(self, analysis) -> list:
        """Return the lure terms found in the analysed host."""
        return self._hits_for(analysis, self.lure_hits, lambda item: item)

    @staticmethod
    def _hits_for(analysis, matcher, key):
        found, seen = [], set()
        for text in (analysis.skeleton, analysis.host_unicode):
            if not text:
                continue
            for item in matcher(text):
                if key(item) in seen:
                    continue
                seen.add(key(item))
                found.append(item)
        return found

    def brand_hits_in_text(self, text: str) -> list:
        """Brand keywords in free text, such as an email sender's display name.

        The text is folded for lookalike characters and then reduced to the
        same token forms a hostname gets, so "Nabil Bank Support" offers
        nabil, nabilbank, bank and support.
        """
        if not text:
            return []
        folded = normalize.fold(text)
        cleaned = "".join(ch if ch.isalnum() else "-" for ch in folded)
        return self.brand_hits(cleaned)

    def nearest_official_owner(self, owner: str):
        """The closest official owner label within the distance limit."""
        best = None
        for candidate, (domain, brand_id) in self.official_owners.items():
            distance = bounded_levenshtein(owner, candidate)
            if distance <= MAX_EDIT_DISTANCE and (best is None or distance < best[0]):
                best = (distance, candidate, domain, brand_id)
        return best


def evaluate(conn, target: str, asset_class: str = policy_module.DEFAULT_ASSET_CLASS,
             context: Context = None, pol: policy_module.Policy = None) -> Verdict:
    """Run every rule against target and return a Verdict.

    The action comes from the policy for asset_class, so the same finding can
    lead to a block on a payment workstation and only an alert on a corporate
    machine. The brand rules ignore the institution's own domains, a name the
    bank has marked legitimate is allowed with the fired rules kept visible,
    and an analyst-confirmed indicator still blocks.
    """
    context = context or Context(conn)
    pol = pol or policy_module.load()
    analysis = normalize.analyze(target)
    host = analysis.host_ascii or analysis.host
    verdict = Verdict(host=host, asset_class=asset_class, analysis=analysis)

    findings = []

    def add(rule_id, name, confidence, reason):
        """Record that a rule fired, with the reason the analyst will read."""
        findings.append(Finding(rule_id, name, confidence, reason))

    # R01 / R02: already known.
    # A stale indicator is still enforced. Quietly dropping enforcement because
    # nobody re-checked it would be the dangerous default (see decay.py).
    known = context.indicators.get(host)
    if known and known["status"] in decay.ENFORCED:
        overdue = (
            ", and overdue for re-verification" if known["status"] == decay.STALE else ""
        )
        if known["to_ids"]:
            add("R01", "confirmed_indicator", "high",
                f"analyst-confirmed {known['label']} indicator, flagged for "
                f"detection{overdue}")
        else:
            add("R02", "known_indicator", "medium",
                f"recorded as {known['label']} with {known['confidence']} confidence, "
                f"not flagged for detection{overdue}")

    # A subdomain of an official domain belongs to the institution, so the
    # brand rules have nothing to say about it. R01 is checked above this, so
    # an analyst-confirmed indicator on a compromised official subdomain still
    # blocks.
    is_official = (
        host in context.official or analysis.registrable in context.official
    )
    owner = _owner_label(host, analysis.suffix)
    brand_hits = context.brand_hits_for(analysis)
    lure_hits = context.lure_hits_for(analysis)

    if not is_official:
        # R03: reads the same as a real domain once lookalike characters are folded.
        match = context.official_skeletons.get(analysis.skeleton)
        if match and match[0] != host:
            add("R03", "skeleton_collision", "high",
                f"reads the same as the official domain {match[0]} ({match[1]}) "
                "once lookalike characters are folded")

        # R04 / R05: internationalised name aimed at a brand.
        if analysis.has("PUNYCODE") and (match or brand_hits):
            add("R04", "punycode_brand", "high",
                f"written in punycode and reads as '{analysis.host_unicode}', "
                "which imitates a protected brand")
        if analysis.has("MIXED_SCRIPT") and (match or brand_hits):
            add("R05", "mixed_script_brand", "high",
                "mixes two alphabets inside one part of the name while imitating "
                "a protected brand")
        if analysis.has("WHOLE_SCRIPT_CONFUSABLE") and match:
            add("R05", "mixed_script_brand", "high",
                "written in another alphabet that reads as a protected brand")

        # R06: a near miss on a real brand name.
        near = context.nearest_official_owner(owner)
        if near and near[0] > 0:
            distance, candidate, domain, brand_id = near
            add("R06", "edit_distance_brand", "medium",
                f"'{owner}' is {distance} character edit(s) from '{candidate}' "
                f"in the official domain {domain} ({brand_id})")

        # R07: the load-bearing rule. A brand, or a near miss on one, parked on a
        # shared platform. This is the shape of connectipss-sample.dpdns.org,
        # laxmisunrise-nid-sample.vercel.app and sunrise-mailllbs-sample.jimdofree.com.
        # Strong evidence is a near miss on the real name, or a brand next to a
        # lure word. A bare brand keyword is weaker: `nabil` is a common given
        # name and `pcbl` or `gibl` are four letters that occur by chance, so
        # those raise an alert for a person rather than blocking on their own.
        if analysis.platform and (near or brand_hits):
            if near:
                detail = (
                    f"'{owner}' is {near[0]} edit(s) from the brand '{near[1]}'"
                    if near[0] else f"'{owner}' is the brand '{near[1]}'"
                )
                strong = True
            else:
                detail = f"contains the brand keyword '{brand_hits[0][0]}'"
                strong = bool(lure_hits)
                if strong:
                    detail += f" together with the lure term '{lure_hits[0]}'"
            where = (
                f" and sits on {analysis.platform}, a shared hosting or dynamic "
                "DNS service that a bank does not use for its own site"
            )
            if strong:
                add("R07", "brand_on_platform", "high", detail + where)
            else:
                add("R07W", "brand_on_platform_weak", "medium",
                    detail + where + ", but the brand keyword alone is weak "
                    "evidence, so this needs a person to look")

        # R08: a brand next to a phishing lure word.
        if brand_hits and lure_hits:
            add("R08", "brand_plus_lure", "high",
                f"combines the brand keyword '{brand_hits[0][0]}' with the lure "
                f"term '{lure_hits[0]}'")

        # R09: a real domain used as the start of somebody else's name.
        for official_domain in context.official:
            if host.startswith(official_domain + "."):
                add("R09", "official_prefix", "high",
                    f"begins with the official domain {official_domain} but is "
                    f"really owned under {analysis.registrable}")
                break

        # R10: the brand name on a different ending.
        if owner in context.official_owners:
            domain, brand_id = context.official_owners[owner]
            if analysis.suffix and not host.endswith(domain):
                add("R10", "tld_swap", "medium",
                    f"uses the brand name '{owner}' from {domain} ({brand_id}) "
                    f"under a different ending, .{analysis.suffix}")

        # R16: the brand appears as a label, or a run of labels, under a
        # domain the bank does not own. A brand split across a dot, or sitting
        # in a subdomain of somebody else's host, got past every other rule.
        # The brand has to be present distinctively, not as a short token
        # buried in a longer label. Any-token matching raised the share of
        # benign hosts flagged from 27% to 38% on the labelled set, which is
        # analyst time spent on names like a blog that mentions a bank.
        # Not when the brand keyword is the registrable name itself. That is
        # the same company in another country: standardchartered.co.kr is the
        # real Standard Chartered, and Standard Chartered Nepal is a licensed
        # Nepali bank, so the keyword cannot tell a subsidiary from its parent.
        # R10 describes that case properly, as a brand under another ending.
        labels = set(host.split("."))
        registrable_owner = analysis.registrable.split(".")[0]
        distinctive = [
            (keyword, brand_id) for keyword, brand_id in brand_hits
            if keyword.replace("-", "") != registrable_owner
            and (
                len(keyword.replace("-", "")) >= 8
                or (keyword in labels and len(keyword.replace("-", "")) >= 6)
            )
        ]
        if distinctive and not analysis.platform:
            keyword, brand_id = distinctive[0]
            where = "is a whole part of" if keyword in labels else "appears in"
            add("R16", "brand_under_another_domain", "medium",
                f"the brand keyword '{keyword}' ({brand_id}) {where} this "
                f"name, but the domain is {analysis.registrable}, which the "
                "institution does not own")

        # R11: a name this tool generated and then found to exist.
        generated = context.registered_variants.get(host)
        if generated:
            add("R11", "generated_variant_registered", "medium",
                f"was generated as a {generated['algorithm']} lookalike of "
                f"{generated['base_domain']} and is registered")

    # R15: the name carries a character that cannot appear in a domain, so it
    # does not resolve to whatever it reads as. Before this, such a name was
    # quietly cleaned up and then matched against the official list, which told
    # an analyst the link went to the bank when it did not.
    if analysis.has("NAME_NOT_RESOLVABLE"):
        reads_as = (
            context.official.get(host)
            or (context.official_skeletons.get(analysis.skeleton) or (None,))[0]
        )
        if reads_as or brand_hits:
            detail = next(
                f.detail for f in analysis.flags if f.code == "NAME_NOT_RESOLVABLE"
            )
            add("R15", "unresolvable_brand_lookalike", "high",
                f"reads as {reads_as or 'a protected brand'} but {detail}")

    # R12: the name or URL is built to mislead a reader.
    obfuscation = [
        code for code in (
            "URL_USERINFO", "HOST_IS_IP", "PERCENT_ENCODED_HOST", "IGNORED_CHAR",
            "CONTROL_CHAR", "ALT_LABEL_SEPARATOR", "NAME_NOT_RESOLVABLE",
        ) if analysis.has(code)
    ]
    if obfuscation:
        detail = next(f.detail for f in analysis.flags if f.code == obfuscation[0])
        add("R12", "url_obfuscation", "medium", detail)

    # R13: parked alongside other brands on one address.
    address = context.candidate_ips.get(host)
    if address and address in context.parking_ips and not is_official:
        add("R13", "parking_cluster", "low",
            f"resolves to {address}, which serves lookalikes of "
            f"{context.parking_ips[address]} different brands")

    # The model scores what the rules could not reach. Its action is capped at
    # alert in code, so a policy file cannot promote a score to a block.
    if context.model is not None and not is_official:
        score = context.model.score(host, context.model_reference)
        verdict.model_score = round(score, 4)
        if score >= context.model.threshold:
            verdict.model_drivers = context.model.explain(
                host, context.model_reference
            )
            drivers = ", ".join(verdict.model_drivers[:3]) or "its overall shape"
            add(model_module.MODEL_RULE, "model_score", "medium",
                f"the model puts this at {score:.0%} on a name that imitates "
                f"nothing the rules know, driven by {drivers}. This is a score, "
                "not a verdict, so it can only ever raise an alert")

    verdict.findings = findings

    # Trust is decided after the rules, so a disagreement stays visible (D5).
    legitimate = trust.is_legitimate(conn, host)
    if legitimate:
        verdict.trusted = True
        verdict.trust_reason = (
            f"on the known legitimate list ({legitimate['source']})"
            + (" as a whole subtree" if legitimate["subtree"] else "")
        )
        verdict.suppressed = [
            f for f in findings if f.rule_id not in NOT_OVERRULED_BY_TRUST
        ]
        verdict.action = "allow"
        if any(f.rule_id == "R15" for f in findings):
            verdict.action = "block"
            verdict.trust_reason += (
                "; but this name cannot resolve to the trusted one, so the "
                "trust does not apply to it"
            )
        elif any(f.rule_id == "R01" for f in findings):
            verdict.action = "alert"
            verdict.trust_reason += (
                "; a confirmed indicator also matches, which needs a human decision"
            )
        return verdict

    actions = []
    for finding in findings:
        action = pol.action_for(asset_class, finding.rule_id)
        if finding.rule_id == model_module.MODEL_RULE:
            action = model_module.capped_action(action)
        actions.append(action)
    if not findings:
        default = pol.default_action(asset_class)
        if default == "block":
            permitted = trust.is_permitted(conn, host, asset_class)
            if permitted:
                verdict.trusted = True
                verdict.trust_reason = f"permitted on {asset_class}"
                verdict.action = "allow"
                return verdict
            verdict.action = "block"
            verdict.findings = [
                Finding("R14", "not_permitted", "high",
                        f"not on the permitted list for {asset_class}, which is "
                        "default-deny")
            ]
            return verdict
        verdict.action = default
        return verdict

    # A name that could not be canonicalised never blocks (C9).
    if not safety.is_valid_hostname(host):
        verdict.action = pol.strongest(["alert"] + [
            a for a in actions if a != "block"
        ])
        return verdict

    verdict.action = pol.strongest(actions)
    return verdict
