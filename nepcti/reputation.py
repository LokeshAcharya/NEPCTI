"""What somebody else already knows about an address or a name.

Two free sources, both measured from this machine on 30 November 2026, and two
that need a free key and so ship unable to run.

**Geolocation, keyless.** freeipapi gives country, city, region, ASN and the
organisation behind it. The documented URL has moved: `freeipapi.com/api/json/`
answers **307** to `free.freeipapi.com/api/v1/json/`, which is recorded here
because a redirect that nobody follows looks like an outage. It matters for
this project's central infrastructure finding: `45.79.222.138`, the address
serving 318 hosts across 20 brands, is **AS63949 Akamai Technologies** in the
United States, which the finding never carried before.

**The CIRCL OSINT feed, keyless, and the strongest available test of this
project's headline negative result.** The claim "global feeds miss Nepal" has
rested on two feeds, one of which is 286 hostnames. The feed publishes
`hashes.csv`, the standard MISP artifact of `md5(attribute_value),event_uuid`,
which is **537,085 digests across 1,681 curated events**. Checking a name
against it is one hash and a binary search.

Measured, with the instrument proved first on the feed's own data (40 of 40
control values found, because reporting a zero from an unproven lookup would
be worthless):

```
the six confirmed hosts        0 of 6 present
all 578 research candidates    0 of 578 present
162 distinct addresses         6 present
```

And the six that are present are the finding, not a contradiction: AS13335
Cloudflare, AS40034 Confluence Networks (a parking network), AS47583
Hostinger. The only overlap between this project's data and half a million
curated global indicators is **shared hosting and edge infrastructure listed
for other campaigns**, not one Nepali host.

**abuse.ch and AbuseIPDB need a free key each**, so they answer
`needs_credentials` and say where to get one. abuse.ch covers ThreatFox,
URLhaus and MalwareBazaar from one key; AbuseIPDB gives 1,000 checks a day,
resetting at midnight UTC, which is more than this project's volume needs.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import mmap
import os
import urllib.error
import urllib.parse
import urllib.request

GEO_URL = "https://free.freeipapi.com/api/v1/json/"
GEO_HOST = "free.freeipapi.com"
# The documented host, kept so the redirect is visible to a reader rather than
# surprising in a traceback.
GEO_OLD_URL = "https://freeipapi.com/api/json/"

CIRCL_BASE = "https://www.circl.lu/doc/misp/feed-osint/"
CIRCL_HOST = "www.circl.lu"

# Each record is a 16 byte digest followed by the event uuid's 16 raw bytes,
# sorted by digest, so one binary search answers both "is it known" and
# "where". 537,085 records is 17 MB, against 41.7 MB of CSV.
RECORD = 32

KEYED_SOURCES = {
    "abusech": ("one free key covers ThreatFox, URLhaus and MalwareBazaar;"
                " get it from the abuse.ch portal"),
    "abuseipdb": ("free, 1,000 checks a day, resetting at midnight UTC;"
                  " note that v2 keys differ from v1"),
}


def geolocate(address: str, timeout: float = 25.0) -> dict:
    """Country, city and network for one address. Keyless."""
    address = (address or "").strip()
    if not address:
        return {"outcome": "failed", "detail": "no address"}
    # The shape is checked before a request is made, for the same reason the
    # Discord reader checks an invite code. `quote` does not escape a slash, so
    # `../../etc/passwd` reached the path as a traversal: the host could not
    # change, but an arbitrary endpoint on it was queried and whatever came
    # back was parsed as a geolocation answer. The values passed here come out
    # of the database, so this is a guard on data from elsewhere and not only
    # on a typed argument.
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return {"outcome": "failed",
                "detail": "not an IP address, so nothing was requested"}
    url = GEO_URL + urllib.parse.quote(address)
    if (urllib.parse.urlsplit(url).hostname or "") != GEO_HOST:
        return {"outcome": "failed", "detail": "refusing an unexpected host"}
    request = urllib.request.Request(   # noqa: S310
        url, headers={"User-Agent": "nepcti/0.1 (threat intelligence research)",
                      "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read(256 * 1024)
    except urllib.error.HTTPError as error:
        if error.code == 429:
            return {"outcome": "rate_limited", "detail": "rate limited"}
        return {"outcome": "failed", "detail": f"http {error.code}"}
    except (urllib.error.URLError, OSError, ValueError) as error:
        return {"outcome": "failed", "detail": str(error)[:120]}
    try:
        body = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return {"outcome": "failed", "detail": "the response was not JSON"}
    if not isinstance(body, dict):
        return {"outcome": "failed", "detail": "unexpected response shape"}
    return {
        "outcome": "ok",
        "address": address,
        "country": str(body.get("countryName") or "")[:80],
        "city": str(body.get("cityName") or "")[:80],
        "region": str(body.get("regionName") or "")[:80],
        "asn": body.get("asn"),
        "organisation": str(body.get("asnOrganization") or "")[:120],
        "is_proxy": bool(body.get("isProxy")),
    }


def _fetch(url: str, timeout: float = 180.0, cap: int = 64 * 1024 * 1024) -> bytes:
    if (urllib.parse.urlsplit(url).hostname or "") != CIRCL_HOST:
        raise ValueError("refusing a host this module does not own")
    request = urllib.request.Request(   # noqa: S310
        url, headers={"User-Agent": "nepcti/0.1 (threat intelligence research)"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return response.read(cap)


def build_circl(out_dir: str, timeout: float = 180.0) -> dict:
    """Fetch the feed's hash index and store it sorted for searching in place."""
    raw = _fetch(CIRCL_BASE + "hashes.csv", timeout=timeout)
    records, malformed = [], 0
    for line in raw.decode("utf-8", errors="replace").splitlines():
        digest, _, event = line.partition(",")
        digest = digest.strip().lower()
        event = event.strip().replace("-", "")
        if len(digest) != 32 or len(event) != 32:
            if line.strip():
                malformed += 1
            continue
        try:
            records.append(bytes.fromhex(digest) + bytes.fromhex(event))
        except ValueError:
            malformed += 1
    records.sort()
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "circl.bin")
    with open(path, "wb") as handle:
        for record in records:
            handle.write(record)
    return {"source": CIRCL_BASE + "hashes.csv", "records": len(records),
            "malformed": malformed, "bytes": len(records) * RECORD,
            "path": path}


class CirclIndex:
    """The feed's indicators, searched in place."""

    def __init__(self, path: str = "data/suppression/circl.bin"):
        self.path = path
        self.count = 0
        self._file = None
        self._map = None
        if os.path.exists(path):
            size = os.path.getsize(path)
            if size and size % RECORD == 0:
                self._file = open(path, "rb")   # noqa: SIM115
                self._map = mmap.mmap(self._file.fileno(), 0,
                                      access=mmap.ACCESS_READ)
                self.count = size // RECORD

    @property
    def ready(self) -> bool:
        """A missing index answers nothing rather than answering "absent".

        The difference matters more here than anywhere: this index exists to
        support a **negative** claim, and an unloaded index would make that
        claim for free.
        """
        return self._map is not None and self.count > 0

    def _find(self, digest: bytes) -> str:
        low, high = 0, self.count - 1
        while low <= high:
            mid = (low + high) // 2
            start = mid * RECORD
            found = self._map[start:start + 16]
            if found == digest:
                return self._map[start + 16:start + RECORD].hex()
            if found < digest:
                low = mid + 1
            else:
                high = mid - 1
        return ""

    def seen(self, value: str) -> str:
        """The event a value appears in, or "" when it does not appear.

        Several forms are tried, because a feed records a host sometimes bare
        and sometimes as a URL, and a lookup that only tried one spelling
        would produce a flattering zero.
        """
        if not self.ready or not value:
            return ""
        value = value.strip()
        for form in (value, value.lower(), value.rstrip("."),
                     "http://" + value, "https://" + value):
            event = self._find(hashlib.md5(form.encode(), usedforsecurity=False).digest())  # noqa: S324
            if event:
                return event
        return ""

    def close(self) -> None:
        """Release the memory-mapped CIRCL index."""
        if self._map:
            self._map.close()
        if self._file:
            self._file.close()
        self._map = self._file = None


def check_ours(conn, index: "CirclIndex") -> dict:
    """How much of this project's own data the curated global feed holds.

    This is the measurement the thesis's headline negative claim rests on, and
    it refuses to run without a loaded index, because a zero from an empty
    index is not evidence of anything.
    """
    if not index.ready:
        return {"ran": False,
                "reason": "the feed index is not built, and a zero from an"
                          " empty index would not be evidence of anything"}
    hosts = [row[0] for row in conn.execute("SELECT DISTINCT host FROM candidates")]
    addresses = [row[0] for row in conn.execute(
        "SELECT DISTINCT ip FROM candidates WHERE ip IS NOT NULL AND ip != ''")]
    confirmed = [row[0] for row in conn.execute(
        "SELECT host FROM indicators WHERE kind = 'indicator'")]

    def hits(values):
        """Return the values that appear in the CIRCL feed, with the event that lists them."""
        out = []
        for value in values:
            event = index.seen(value)
            if event:
                out.append({"value": value, "event": event})
        return out

    return {"ran": True, "indicators": index.count,
            "confirmed": {"checked": len(confirmed), "hits": hits(confirmed)},
            "candidates": {"checked": len(hosts), "hits": hits(hosts)},
            "addresses": {"checked": len(addresses), "hits": hits(addresses)}}
