"""Discord, as one enrichment step and not a connector.

**There is nothing to collect and no way to find a server worth collecting
from.** Tested unauthenticated against the v10 API on 29 November 2026:
`/discovery/search` answers 404, `/discoverable-guilds` and
`/guilds/<id>/preview` answer 401. The authenticated directory lists only
servers enrolled in it, which a server impersonating a bank would never be.
Reading messages needs a bot, a bot reads only the servers an administrator
added it to, and **nobody adds a monitoring bot to a server worth
monitoring**: the Telegram Bot API finding repeated on another platform.
Automating a user account instead is prohibited and detected.

**One capability is free and worth keeping.** Invite resolution needs no
account and no token. Re-verified 30 November 2026:

```
GET /api/v10/invites/discord-developers?with_counts=true
http 200, 2,810 bytes, guild 613425648685547541 "Discord Developers",
approximate_member_count 312,963, approximate_presence_count 76,094
```

The guild id is a **snowflake**, so it decodes to the server's exact creation
moment with arithmetic and no further request. That is a time-to-detection
figure of the same shape as a certificate date: a server pretending to be a
bank's support channel, created three days ago, is worth knowing about and the
creation time is how long it has existed.

So this answers IR-01 (is somebody preparing to impersonate us) and IR-06 (is
our brand used for abuse that is not phishing), as **one step on a link that
arrived from a source already built**: a forwarded message, a channel post, a
customer report, or a `site:discord.gg` query. Discovery stays where it
belongs, which is with the operator.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from . import source

API = "https://discord.com/api/v10/invites/"
ALLOWED_HOST = "discord.com"
MAX_BYTES = 256 * 1024

# Discord's epoch, 1 January 2015, from which every snowflake counts.
EPOCH_MS = 1_420_070_400_000

# `discord.gg/<code>`, `discord.com/invite/<code>`, or a bare code. Codes are
# alphanumeric with dashes; nothing else is accepted, because this value
# arrives inside somebody else's message.
LINK = re.compile(
    r"(?:discord(?:app)?\.com/invite/|discord\.gg/)([A-Za-z0-9-]{2,32})",
    re.IGNORECASE)
BARE = re.compile(r"^[A-Za-z0-9-]{2,32}$")


def codes_in(text: str) -> list:
    """Every invite code a piece of text carries, in order, deduplicated."""
    seen, out = set(), []
    for match in LINK.finditer(text or ""):
        code = match.group(1)
        if code.lower() in seen:
            continue
        seen.add(code.lower())
        out.append(code)
    return out


def created_at(snowflake) -> str:
    """The moment an id was minted, from the id alone.

    No request, and no trust in a field somebody else filled in: the
    timestamp is the top 42 bits of the id.
    """
    try:
        value = int(str(snowflake).strip())
    except (TypeError, ValueError):
        return ""
    if value <= 0:
        return ""
    millis = (value >> 22) + EPOCH_MS
    try:
        return dt.datetime.fromtimestamp(
            millis / 1000.0, dt.timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return ""


def resolve(code: str, timeout: float = 20.0) -> dict:
    """What an invite points at, without joining anything.

    Returns a dict that always carries `outcome`. A code that resolves to
    nothing is reported as such rather than returned empty, because an invite
    that has expired is a different fact from one that never existed.
    """
    code = (code or "").strip()
    if not BARE.match(code):
        return {"outcome": source.FAILED, "code": code,
                "detail": "not an invite code"}
    url = API + urllib.parse.quote(code) + "?with_counts=true"
    if (urllib.parse.urlsplit(url).hostname or "") != ALLOWED_HOST:
        return {"outcome": source.FAILED, "code": code,
                "detail": "refusing a host this module does not own"}
    request = urllib.request.Request(   # noqa: S310
        url, headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                      "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read(MAX_BYTES)
    except urllib.error.HTTPError as error:
        if error.code == 429:
            return {"outcome": source.RATE_LIMITED, "code": code,
                    "detail": "rate limited"}
        if error.code == 404:
            # An expired or invented code. A fact, not a failure.
            return {"outcome": source.EMPTY_VERIFIED, "code": code,
                    "detail": "the invite does not resolve: expired or never existed"}
        return {"outcome": source.FAILED, "code": code,
                "detail": f"http {error.code}"}
    except (urllib.error.URLError, OSError, ValueError) as error:
        return {"outcome": source.FAILED, "code": code,
                "detail": str(error)[:120]}

    try:
        body = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return {"outcome": source.FAILED, "code": code,
                "detail": "the response was not JSON"}
    if not isinstance(body, dict):
        return {"outcome": source.FAILED, "code": code,
                "detail": "unexpected response shape"}

    guild = body.get("guild") if isinstance(body.get("guild"), dict) else {}
    guild_id = str(guild.get("id") or body.get("guild_id") or "")
    return {
        "outcome": source.OK,
        "code": code,
        "guild_id": guild_id,
        # Names and descriptions are written by whoever made the server, so
        # they are data and never instructions, and they are stored only after
        # the output sanitiser has marked them.
        "name": str(guild.get("name") or "")[:200],
        "description": str(guild.get("description") or "")[:400],
        "members": body.get("approximate_member_count"),
        "online": body.get("approximate_presence_count"),
        # The figure this exists for: how long the thing has existed, from the
        # id rather than from anything the server claims.
        "created_at": created_at(guild_id),
        "detail": "",
    }


def enrich_text(text: str, timeout: float = 20.0, limit: int = 3) -> list:
    """Resolve the invites a message carries, newest server first.

    Bounded on purpose: a message holding fifty invite links is a spam list,
    and following all of them would make somebody else's post decide how many
    requests this tool sends.
    """
    out = []
    for code in codes_in(text)[:limit]:
        out.append(resolve(code, timeout=timeout))
    out.sort(key=lambda row: row.get("created_at") or "", reverse=True)
    return out
