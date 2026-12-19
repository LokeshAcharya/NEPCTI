"""Language signals: the weakest evidence in the tool, reported as context.

What this deliberately does not do
----------------------------------
**No grammar or spelling check.** That signal has stopped working. Generative
AI writes clean, register-matched corporate prose, so bad English now indicates
a low-effort campaign and nothing else, and good English indicates nothing at
all. Building on it would make the tool worse over time.

**No language model.** A model here would need labelled Nepali phishing email
to be worth anything, and none exists. The thesis behind this tool records that
it replaced an email corpus with hostname lists for exactly that reason.

**No blocking, ever.** A phrase list cannot carry a block. The action is capped
at alert in code, and the shipped policy sets it to monitor, so what this
produces is a line of context underneath a finding that stands on its own
evidence: not "this is phishing" but "this message also presses four different
urgency buttons".

What it is for
--------------
An analyst reading an alert at three in the morning benefits from knowing that
the message also demanded an OTP, threatened account closure and gave a
deadline. That is a sentence worth having. It is not a reason on its own.

The Romanised Nepali phrases are here because the sector is Nepali, not because
this research observed any. The manual baseline and the automated arm found no
Nepali-language lure, so those entries are a reasonable provision and not a
finding. They are marked separately so nobody mistakes one for the other.
"""

from __future__ import annotations

from . import safety

MAX_TEXT = 200_000
MAX_EXAMPLES = 3

# Each family is a different thing being asked of the reader. Phrases are
# matched on the visible text, lowercased, with spaces around short ones so
# they do not turn up inside ordinary words.
FAMILIES = {
    "urgency and deadlines": (
        "immediately", "urgent", "urgently", "within 24 hours", "within 24hrs",
        "act now", "right away", "as soon as possible", "last warning",
        "final notice", "expires today", "expires soon", "before the deadline",
        "time sensitive", "do not delay", "failure to do so",
    ),
    "threat to the account": (
        "account has been blocked", "account is blocked", "account suspended",
        "account has been suspended", "will be suspended", "will be blocked",
        "will be deactivated", "will be closed", "permanently closed",
        "temporarily locked", "unusual activity", "suspicious activity",
        "unauthorised access", "unauthorized access", "security breach",
        "restricted access",
    ),
    "asking for credentials": (
        "confirm your password", "enter your password", "your login details",
        "username and password", "re-enter your credentials", "verify your login",
        "confirm your pin", "enter your pin", "card number", "cvv",
        "expiry date", "mobile banking password", "transaction password",
    ),
    "asking for a one-time code": (
        "one time password", "one-time password", " otp ", "otp code",
        "verification code", "security code", "share the code",
        "do not share this code", "sms code", "token code",
    ),
    "know your customer and verification": (
        "kyc", "know your customer", "update your kyc", "complete your kyc",
        "national identity", "citizenship number", "re-verify",
        "verify your identity", "identity verification", "document verification",
    ),
    "changing where money goes": (
        "change of bank details", "updated bank details", "new account number",
        "change the beneficiary", "amended invoice", "revised invoice",
        "remit to", "wire transfer", "swift instruction", "payment instruction",
        "update our payment details",
    ),
    "borrowed authority": (
        "nepal rastra bank", "central bank", "regulatory requirement",
        "as per directive", "as per circular", "compliance department",
        "audit department", "head office instruction", "ministry of finance",
    ),
    "reward or refund": (
        "you have won", "congratulations", "cash prize", "lucky winner",
        "refund of", "tax refund", "you are eligible", "claim your",
        "unclaimed balance", "bonus amount",
    ),
    "moving to another channel": (
        "call this number", "call us at", "reply to this sms", "whatsapp",
        "viber", "telegram", "contact us on", "dial ", "install the app",
        "download the attached", "remote support", "teamviewer", "anydesk",
    ),
    "pressure to keep quiet": (
        "do not inform", "do not tell", "keep this confidential",
        "between us", "without informing", "do not discuss",
    ),
}

# Provided because the sector is Nepali. None of these was observed in the
# research behind this tool, and the report says so wherever they appear.
NEPALI_FAMILIES = {
    "romanised nepali wording": (
        "turant", "chito", "aaja", "bholi", "khata", "paisa", "rakam",
        "bank khata", "bandh", "bandha", "pin number", "sanketh",
        "nagarikta", "pramanit", "jaruri", "samparka",
    ),
}

ALL_FAMILIES = dict(FAMILIES)
ALL_FAMILIES.update(NEPALI_FAMILIES)

MAX_LANGUAGE_ACTION = "alert"
LANGUAGE_RULE = "L01"


def capped_action(policy_action: str) -> str:
    """A phrase list never blocks, whatever a policy file says."""
    from .policy import STRENGTH

    if STRENGTH.get(policy_action, 0) > STRENGTH[MAX_LANGUAGE_ACTION]:
        return MAX_LANGUAGE_ACTION
    return policy_action


def scan(text: str) -> dict:
    """Which families appear in this text, with the phrases that matched."""
    if not text:
        return {}
    # Parsing, so control characters are removed rather than marked, and
    # whitespace is collapsed so a phrase split across a line break still
    # matches.
    cleaned = safety.collapse_whitespace(
        safety.remove_control(text[:MAX_TEXT])
    ).lower()
    # A single word is matched against the text's own words, so it cannot turn
    # up inside a longer one: the Nepali word "chito" was matching "chitosan",
    # and length was the wrong test for that, because a short word and a long
    # word are both words. A phrase with a space in it is long enough that a
    # substring match is safe, and it also has to survive punctuation between
    # its parts.
    words = set()
    current = []
    for char in cleaned:
        if char.isalnum():
            current.append(char)
        elif current:
            words.add("".join(current))
            current = []
    if current:
        words.add("".join(current))

    found = {}
    for family, phrases in ALL_FAMILIES.items():
        matched = []
        for phrase in phrases:
            needle = phrase.strip()
            if not needle:
                continue
            hit = needle in cleaned if " " in needle else needle in words
            if hit and needle not in matched:
                matched.append(needle)
        if matched:
            found[family] = matched
    return found


def summarise(found: dict) -> str:
    """One sentence an analyst can read, or empty when there is nothing."""
    if not found:
        return ""
    ordinary = [name for name in found if name not in NEPALI_FAMILIES]
    nepali = [name for name in found if name in NEPALI_FAMILIES]

    parts = []
    for family in ordinary:
        examples = ", ".join(f"'{phrase}'" for phrase in found[family][:MAX_EXAMPLES])
        parts.append(f"{family} ({examples})")
    sentence = ""
    if parts:
        sentence = (
            f"the wording covers {len(parts)} "
            f"{'family' if len(parts) == 1 else 'different families'} of pressure: "
            + "; ".join(parts)
        )
    if nepali:
        note = (
            "wording in Romanised Nepali, which this research never observed, "
            "so treat it as a provision rather than a known pattern"
        )
        sentence = f"{sentence}. Also {note}" if sentence else note.capitalize()
    return (
        sentence
        + ". This is wording, not evidence: it counts as context under a finding "
        "that stands on its own, and never blocks on its own"
    )


def score(found: dict) -> int:
    """How many families fired. Reported as a count, never as a probability.

    A count is honest about what it is. A probability would imply a measurement
    nobody has made, because there is no labelled Nepali phishing email to make
    it against.
    """
    return len(found)
