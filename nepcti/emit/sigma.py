"""Sigma rules: one per indicator, converted at the edge to whichever SIEM.

The question this answers is the one the whole tool kept running into. A bank
runs Wazuh or Splunk or Elastic or QRadar, and writing a file per product means
five formats to keep correct and five chances to drift. Sigma is the
vendor-neutral detection format, and `sigma-cli` converts one rule into any of
them, so the tool emits the rule once and the bank's own pipeline targets its
own platform.

One rule per indicator rather than one rule listing every indicator. A rule
carries its own title, its own reasoning and its own identifier, so an analyst
reading an alert sees why this name was confirmed, and a rule can be disabled
on its own without touching the rest. A single list cannot be reasoned about
after the fact.

The same discipline as every other output. Only an analyst-confirmed indicator
is emitted at a level that asks anyone to act; everything else is emitted at
informational level with its reason stated. Nothing here decides anything: the
level follows the action the engine already recorded.
"""

from __future__ import annotations

import hashlib
import uuid

from .. import safety

# A fixed namespace, so the same indicator yields the same rule id on every
# run. A SIEM that imports by id can then update a rule instead of
# accumulating duplicates of it.
NAMESPACE = uuid.UUID("6f3a9c2e-5b17-4d8a-9f2b-1c7e4a0d8b53")

LEVELS = {"block": "high", "alert": "medium"}

# Which ATT&CK techniques a label implies. Kept to what the tool can actually
# evidence from a hostname and an analyst's label.
# Matched against the label with separators folded, because the stored labels
# use underscores: "brand_abuse" never matched a key written "brand abuse" and
# fell through to the phishing default, which tagged the eSewa gambling sites
# as credential phishing. Impersonation and phishing are different techniques
# and this project reports them as different findings.
TECHNIQUES = {
    "brand abuse": ["attack.t1656"],
    "phishing other target": ["attack.t1566", "attack.t1566.002"],
    "phishing": ["attack.t1566", "attack.t1566.002"],
    "suspicious": ["attack.t1566"],
    "watchlist": ["attack.t1583.001"],
    "benign": [],
}


def rule_id(host: str) -> str:
    """A stable identifier for the rule covering this name."""
    return str(uuid.uuid5(NAMESPACE, host))


def _title(entry) -> str:
    label = entry.label or "suspicious"
    return f"Nepali financial sector {label}: {entry.host}"


def _quote(value: str) -> str:
    """A YAML double-quoted scalar, escaped for YAML and nothing else."""
    cleaned = safety.remove_control(str(value))
    return '"' + cleaned.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _fold(label: str) -> str:
    """Separators folded to spaces, so brand_abuse and brand-abuse both match."""
    return (label or "").lower().replace("_", " ").replace("-", " ").strip()


def _tags(entry) -> list:
    tags = ["nepcti"]
    label = _fold(entry.label)
    # Longest key first, so "phishing other target" is tried before "phishing".
    for key in sorted(TECHNIQUES, key=len, reverse=True):
        if key in label:
            tags.extend(TECHNIQUES[key])
            break
    else:
        tags.extend(TECHNIQUES["suspicious"])
    if entry.action == "block":
        tags.append("nepcti.confirmed")
    else:
        tags.append("nepcti.unconfirmed")
    return tags


def rule(entry, product: str = "dns") -> str:
    """One Sigma rule for one indicator.

    The DNS query log is the default source because it is the one telemetry
    every institution already has, and because a lookalike is resolved before
    it is visited.
    """
    host = entry.host
    if not safety.is_valid_hostname(host):
        raise ValueError(f"not a usable hostname: {safety.describe(host)}")

    level = LEVELS.get(entry.action, "informational")
    status = "stable" if entry.action == "block" else "experimental"
    tags = "\n".join(f"    - {tag}" for tag in _tags(entry))

    description = entry.reason or f"recorded as {entry.label or 'suspicious'}"
    if entry.action != "block":
        description += (". Not analyst-confirmed, so this is for correlation "
                        "and not for blocking")

    lines = [
        f"title: {_quote(_title(entry))}",
        f"id: {rule_id(host)}",
        f"status: {status}",
        f"description: {_quote(description)}",
        "references:",
        "    - https://github.com/nepcti",
        "author: NepCTI",
        f"date: {entry.first_seen[:10] or '1970-01-01'}",
        f"tags:\n{tags}",
        "logsource:",
        f"    category: {product}_query" if product == "dns" else
        f"    category: {product}",
        "detection:",
        # Two selections, not one endswith. A bare endswith on the name also
        # matches evil-<name>, which over-matches into false positives, and a
        # rule that cries wolf in a bank's SIEM is a rule that gets switched
        # off. This matches the name itself and anything under it, and nothing
        # that merely ends with its text.
        "    exact:",
        f"        query: {_quote(host)}",
        "    subdomains:",
        f"        query|endswith: {_quote('.' + host)}",
        "    condition: exact or subdomains",
        "falsepositives:",
        "    - Deliberate investigation of this name by the security team",
    ]
    if entry.action != "block":
        lines.append("    - A visit to a parked or unrelated site of the same name")
    lines.append(f"level: {level}")
    if entry.expires_at:
        lines.append(f"# expires: {entry.expires_at}, re-verify before then")
    return "\n".join(lines) + "\n"


def filename(entry) -> str:
    """A stable, safe filename for one rule."""
    stem = safety.safe_filename_part(entry.host) or "indicator"
    digest = hashlib.sha256(entry.host.encode("utf-8")).hexdigest()[:8]
    return f"{stem}-{digest}.yml"


def rules(entries, product: str = "dns") -> dict:
    """Every rule, keyed by the filename it should be written under."""
    out = {}
    for entry in entries:
        try:
            out[filename(entry)] = rule(entry, product=product)
        except ValueError:
            # Emission fails closed per name: a name that cannot be validated
            # is not written, and the rest still are.
            continue
    return out


def index(entries) -> str:
    """A listing of what was emitted, for a person rather than a parser."""
    confirmed = [entry for entry in entries if entry.action == "block"]
    other = [entry for entry in entries if entry.action != "block"]
    lines = [
        "# Sigma rules from NepCTI",
        "",
        "One rule per indicator. Convert them for your own platform:",
        "",
        "    sigma convert -t splunk  -p splunk_windows sigma/",
        "    sigma convert -t esql    sigma/",
        "    sigma convert -t wazuh   sigma/",
        "",
        f"{len(confirmed)} analyst-confirmed, at high level:",
    ]
    lines += [f"    {entry.host}" for entry in confirmed] or ["    (none)"]
    lines += [
        "",
        f"{len(other)} recorded but not confirmed, at medium level and for",
        "correlation only:",
    ]
    lines += [f"    {entry.host}" for entry in other[:50]] or ["    (none)"]
    if len(other) > 50:
        lines.append(f"    ... and {len(other) - 50} more")
    return "\n".join(lines) + "\n"
