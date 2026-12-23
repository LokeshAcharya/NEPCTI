"""Claims: what an unreliable party asserted, graded and kept apart.

The rule this module exists to enforce, from the other tool's design and not
softened here: **an unstructured source feeds the structured pipeline, it never
bypasses it.** A hostname found in a Telegram post is a *lead*. It enters the
normal pipeline and must earn its verdict from its own evidence. It gains
nothing from where it was found except priority.

A claim is the assertion itself: "I have access to bank X". A claim can raise
an alert, open an investigation, raise the priority of a related observation
and appear in a report. A claim can **never** block anything, become an
indicator on its own, or be exported as a detection rule, and there is no
analyst override for that, because the underlying evidence is an anonymous
assertion.

Grading uses the Admiralty scale, which this project already uses in its MISP
tagging: source reliability A to F, information credibility 1 to 6. The two
axes are independent on purpose. A leak site is **reliable about the fact of
its own posting** even when the posting exaggerates, so it grades B and its
contents grade low. An unknown Telegram channel offering credentials is F.
"""
from __future__ import annotations

import datetime as dt
import hashlib

# Source reliability. Nothing here is ever A: completely reliable means a
# source with a track record this tool has not established for anybody.
RELIABILITY = {
    "leaksite": ("B", "reliable about the fact of its own posting"),
    "searxng": ("C", "a search index reports what it indexed, not the truth"),
    "telegram": ("F", "an anonymous channel with no established record"),
    "archive": ("B", "this project's own frozen research data"),
}
DEFAULT_RELIABILITY = ("F", "source not known to this tool")

# A hand-over from an analyst, which the Admiralty scale handles better than
# it first appears. Reliability grades **who the information came from**, and
# that is the author of a post on a closed platform, who is unknown. The
# analyst vouches for having seen it, which is not the same thing, so this
# stays at F. What the analyst's work does change is credibility, which rises
# from the evidence the post carried, through the same ladder as any other
# source. Without this entry the grade was still F but the stated reason was
# "source not known to this tool", which is wrong: the source is known, and it
# is the author who is not.
ANALYST_PREFIX = "analyst_"
ANALYST_RELIABILITY = (
    "F", "a post on a platform that permits no collection, seen by an analyst"
         " in their own browser: they vouch for having seen it, not for its"
         " author")

# Information credibility, decided by what the claim came with rather than by
# how confident it sounds.
CONFIRMED = 1
PROBABLE = 2
POSSIBLE = 3
DOUBTFUL = 4
IMPROBABLE = 5
UNJUDGED = 6

CLAIM_TYPES = (
    "credential_sale", "data_leak", "access_sale", "brand_abuse",
    "infrastructure", "unclear",
)

# Words that say what is being asserted. Deliberately small and checked
# against the gate's context list, which is where they come from.
TYPE_WORDS = {
    "credential_sale": ("logs", "log", "combo", "combolist", "fullz", "cvv",
                        "carding", "credential", "credentials", "password",
                        "passwords", "otp"),
    "data_leak": ("leak", "leaked", "breach", "breached", "database", "db",
                  "dump", "dumps"),
    "access_sale": ("access", "rdp", "vpn", "smtp", "webmail", "cpanel",
                    "shell", "panel"),
    "brand_abuse": ("phish", "phishing", "scam"),
    "infrastructure": ("stealer", "exploit", "ransom", "bypass"),
}

# Estimative language, so a graded claim never reads as a statement of fact.
ESTIMATIVE = {
    1: "it is almost certain that",
    2: "it is likely that",
    3: "it is possible that",
    4: "it is unlikely that",
    5: "it is very unlikely that",
    6: "it cannot be judged whether",
}


def now() -> str:
    """Return the current UTC time, to the second."""
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def claim_type(context: list | None) -> str:
    """What is being asserted, from the context words the gate found."""
    words = set(context or ())
    best, score = "unclear", 0
    for name, markers in TYPE_WORDS.items():
        hits = len(words & set(markers))
        if hits > score:
            best, score = name, hits
    return best


def grade(source_name: str, has_indicator: bool, strength: str,
          corroborated: int = 0) -> dict:
    """Reliability and credibility, each with the reason it is what it is."""
    if (source_name or "").startswith(ANALYST_PREFIX):
        letter, why_source = ANALYST_RELIABILITY
    else:
        letter, why_source = RELIABILITY.get(source_name, DEFAULT_RELIABILITY)

    reasons = []
    # Credibility is built as a ladder from UNJUDGED, so that evidence and
    # corroboration **combine** rather than one overriding the other. An
    # earlier version returned PROBABLE for anything corroborated twice, so a
    # corroborated vague claim scored as well as a specific one.
    digit = UNJUDGED
    if has_indicator and strength == "strong":
        digit = POSSIBLE
        reasons.append("carries a checkable value and names one institution")
    elif has_indicator:
        digit = DOUBTFUL
        reasons.append("carries a checkable value but the institution is %s"
                       % (strength or "unresolved"))
    elif strength == "strong":
        digit = DOUBTFUL
        reasons.append("names one institution but carries nothing checkable")
    else:
        reasons.append("nothing checkable and no single institution")

    # Corroboration moves it one step better per independent source beyond the
    # first. It is a step on the ladder, not a replacement for it.
    if corroborated >= 2:
        step = min(2, corroborated - 1)
        digit = max(PROBABLE, digit - step)
        reasons.append("%d independent sources, which moves it %d step(s)"
                       % (corroborated, step))

    # The ceiling for an anonymous source, and the reason it is not absolute.
    # Reliability and credibility are separate axes on purpose: an unreliable
    # source can carry credible information when somebody else says the same
    # thing. So the cap applies only while the claim stands alone, otherwise
    # corroboration would have no effect on the source that needs it most.
    if letter in ("E", "F") and corroborated < 2 and digit < POSSIBLE:
        digit = POSSIBLE
        reasons.append("held at possible: an anonymous source standing alone")

    # Nothing here reaches "confirmed". Confirmation is what the structured
    # pipeline does, and this module only handles assertions.
    if digit < PROBABLE:
        digit = PROBABLE
        reasons.append("an assertion cannot be confirmed from here")

    return {
        "reliability": letter,
        "credibility": digit,
        "admiralty": "%s%d" % (letter, digit),
        "source_reason": why_source,
        "credibility_reason": "; ".join(reasons),
        "estimative": ESTIMATIVE[digit],
    }


def record(conn, item_id: str, source_name: str, verdict: dict,
           resolution: dict | None = None, corroborated: int = 0) -> list:
    """Store one claim per asset the text concerned. Returns the rows.

    Nothing is stored when the gate found no asset, because stage 0 has
    already dropped that text and a claim about nobody is not intelligence.
    """
    if not verdict.get("relevant"):
        return []

    assets = verdict.get("assets") or {}
    strength = (resolution or {}).get("strength", "")
    if not strength:
        strength = "ambiguous" if verdict.get("ambiguous") else "strong" \
            if len(assets) == 1 else "weak"
    has_indicator = bool(verdict["values"]["hosts"]
                         or verdict["values"]["urls"]
                         or verdict["values"]["onions"])
    kind = claim_type(verdict.get("context"))
    grading = grade(source_name, has_indicator, strength, corroborated)

    rows = []
    for asset_id in sorted(assets):
        claim_id = hashlib.sha256(
            ("%s|%s|%s" % (item_id, asset_id, kind)).encode("utf-8")
        ).hexdigest()[:32]
        conn.execute(
            "INSERT OR IGNORE INTO claims (id, item_id, asset_id,"
            " asset_score, claim_type, reliability, credibility, ambiguous,"
            " created_at, reviewed_at, verdict)"
            " VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL)",
            (claim_id, item_id, asset_id,
             (resolution or {}).get("matches", [{}])[0].get("score")
             if resolution and resolution.get("matches") else None,
             kind, grading["reliability"], grading["credibility"],
             1 if verdict.get("ambiguous") else 0, now()))
        rows.append({"id": claim_id, "asset_id": asset_id, "type": kind,
                     "admiralty": grading["admiralty"],
                     "ambiguous": bool(verdict.get("ambiguous")),
                     "estimative": grading["estimative"],
                     "reason": grading["credibility_reason"]})
    return rows


def queue(conn, limit: int = 100) -> list:
    """Unreviewed claims, worst-graded last so the best evidence reads first."""
    rows = conn.execute(
        "SELECT c.*, i.source, i.source_detail, i.published_at, i.ref"
        " FROM claims c JOIN prose_items i ON i.id = c.item_id"
        " WHERE c.reviewed_at IS NULL"
        " ORDER BY c.credibility ASC, c.reliability ASC, c.created_at DESC"
        " LIMIT ?", (limit,)).fetchall()
    out = []
    for row in rows:
        data = dict(row)
        data["admiralty"] = "%s%d" % (row["reliability"], row["credibility"])
        data["estimative"] = ESTIMATIVE[row["credibility"]]
        out.append(data)
    return out
