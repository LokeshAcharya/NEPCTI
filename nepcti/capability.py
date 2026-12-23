"""What a source can answer, named as a capability rather than a question id.

This vocabulary sits in a module of its own and imports nothing, because both
ends of the binding need it: a connector declares which capabilities it has,
and a requirement declares which it needs. Putting the list in either one
would make the other import it, and the requirement loader is deliberately
able to run before the connector registry exists.

It exists because of D1. `auto` used to resolve by selector **type**, so every
connector that accepted a domain was claimed by every requirement that named
one, and three requirements in the sample pack were reported as answered by
the same eight connectors, one of which was broken and one of which only
replays a recorded run. A type match says "I will take that selector". A
capability says "I can answer that question".

A requirement id like `IR-01` belongs to the institution that wrote it, so a
connector naming one would couple generic code to one deployment's pack. A
capability is a property of the source and survives a requirement being
renamed.
"""

from __future__ import annotations

CAPABILITIES = {
    "lookalike_discovery": "finds names that imitate a protected one",
    "certificate_evidence": "certificates issued for a name",
    "certificate_issuance": "the same, as it happens rather than afterwards",
    "registration_evidence": "when and to whom a name was registered",
    "dns_evidence": "what a name resolves to and what it publishes",
    "mail_posture": "SPF, DKIM and DMARC of the institution's own domains",
    "reputation": "somebody else's verdict on a name",
    "leak_mentions": "victim listings on ransomware leak sites",
    "credential_exposure": "staff credentials in a breach corpus",
    "app_listings": "a package pretending to be the institution's",
    "text_mentions": "prose that mentions a protected brand",
    "darkweb_mentions": "onion service pages that mention a protected brand",
    "web_search": "general discovery through a search engine",
    "archive_replay": "a recorded run, for reproducibility only",
}

NAMES = frozenset(CAPABILITIES)


def describe(name: str) -> str:
    """Return the plain-language description of a capability, or an empty string."""
    return CAPABILITIES.get(name, "")
