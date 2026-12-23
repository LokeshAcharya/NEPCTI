"""Builds the local suppression datasets.

Two sources, both free and without a key, verified reachable 29 November 2026:
Tranco's top one million registrable domains, and the MISP warninglists of
known-good infrastructure.

Storage is deliberately not a list of strings. One million domains in a Python
set costs around 70 MB of resident memory for a tool that runs from cron and
exits. Instead each domain is reduced to an 8 byte blake2b digest and the
digests are written sorted into one file, which is 8 MB on disk, needs no
parsing, and answers a membership question by binary search over the bytes.
The cost is a false positive rate of about one in 2^64 per lookup, which for a
million entries is near 5e-14: small enough that a collision is less likely
than the disk being wrong.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.request
import zipfile

TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
# Ahmia publishes the digests of the onion services it refuses to index.
# Free, keyless, 60,431 entries when last fetched.
AHMIA = "https://ahmia.fi/blacklist/banned/"
WARNINGLISTS = ("https://codeload.github.com/MISP/misp-warninglists/"
                "tar.gz/refs/heads/main")

# The lists that answer "this is ordinary infrastructure, not an indicator".
# Chosen rather than taking all 232, because most of the rest are scanner
# ranges and sinkholes that this project has no use for.
WANTED = (
    "cloudflare", "akamai", "amazon-aws", "google", "googlebot", "microsoft",
    "microsoft-azure-appid", "microsoft-azure-china", "rfc1918", "rfc5735",
    "rfc6598", "rfc6761", "rfc6890", "public-dns-v4", "public-dns-v6",
    "public-dns-hostname", "second-level-tlds", "tlds", "whats-my-ip",
    "url-shortener", "majestic_million", "cisco_top1000",
)

DIGEST_BYTES = 8


def digest(value: str) -> bytes:
    """Return the short hash used to store a domain in a suppression list."""
    return hashlib.blake2b(value.strip().lower().encode("utf-8"),
                           digest_size=DIGEST_BYTES).digest()


def fetch(url: str) -> bytes:
    # Both callers pass a module constant, and nothing in this file takes a
    # URL from outside it. Asserted rather than assumed, so the noqa below
    # stays true if a caller is ever added.
    """Download one of this module's own sources; any other URL is refused."""
    if url not in (TRANCO, WARNINGLISTS, AHMIA):
        raise ValueError("fetch is only for this module's own sources")
    request = urllib.request.Request(   # noqa: S310
        url, headers={"User-Agent": "nepcti/0.1 (research)"})
    with urllib.request.urlopen(request, timeout=180) as response:  # noqa: S310
        return response.read()


def build_tranco(out_dir: str) -> dict:
    """Download the Tranco list of popular domains and store it as sorted hashes."""
    raw = fetch(TRANCO)
    digests = []
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        name = archive.namelist()[0]
        with archive.open(name) as handle:
            for line in io.TextIOWrapper(handle, "utf-8"):
                parts = line.strip().split(",", 1)
                if len(parts) == 2 and parts[1]:
                    digests.append(digest(parts[1]))
    digests.sort()
    path = os.path.join(out_dir, "tranco.bin")
    with open(path, "wb") as handle:
        handle.write(b"".join(digests))
    return {"entries": len(digests), "bytes": os.path.getsize(path),
            "path": path}


def build_warninglists(out_dir: str) -> dict:
    """Download the MISP warning lists and store their values as sorted hashes."""
    raw = fetch(WARNINGLISTS)
    values: set = set()
    lists: dict = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        return _read_lists(archive, values, lists, out_dir)



def build_ahmia(out_dir: str) -> dict:
    """Ahmia's banned-digest list, stored sorted for a search in place.

    The file arrives as one 32 character hex digest per line. It is stored as
    raw 16 byte digests, sorted, so `onions.Blacklist` can binary search the
    bytes without parsing anything: 60,431 entries is under a megabyte.

    A line that is not a digest is counted and skipped rather than guessed at,
    because a changed format must not quietly produce a filter that bans
    nothing. That is the same silent-zero failure the source contract exists
    to refuse.
    """
    raw = fetch(AHMIA)
    digests, malformed = [], 0
    for line in raw.decode("utf-8", errors="replace").splitlines():
        text = line.strip().lower()
        if not text:
            continue
        if len(text) != 32:
            malformed += 1
            continue
        try:
            digests.append(bytes.fromhex(text))
        except ValueError:
            malformed += 1
    digests.sort()
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "ahmia.bin")
    with open(path, "wb") as handle:
        for item in digests:
            handle.write(item)
    return {"source": AHMIA, "entries": len(digests), "malformed": malformed,
            "bytes": len(digests) * 16, "path": path}

def _read_lists(archive, values: set, lists: dict, out_dir: str) -> dict:
    for member in archive.getmembers():
        if not member.isfile() or not member.name.endswith("/list.json"):
            continue
        name = member.name.rsplit("/", 2)[-2]
        if name not in WANTED:
            continue
        handle = archive.extractfile(member)
        if handle is None:
            continue
        try:
            data = json.loads(handle.read().decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        entries = [str(v) for v in data.get("list", []) if v]
        lists[name] = len(entries)
        values.update(v.strip().lower() for v in entries)
    digests = sorted(digest(v) for v in values)
    path = os.path.join(out_dir, "warninglists.bin")
    with open(path, "wb") as handle:
        handle.write(b"".join(digests))
    return {"lists": lists, "entries": len(digests),
            "bytes": os.path.getsize(path), "path": path}


def main(argv) -> int:
    """Build the suppression data files in the given folder."""
    out_dir = argv[1] if len(argv) > 1 else "data/suppression"
    os.makedirs(out_dir, exist_ok=True)
    tranco = build_tranco(out_dir)
    print("tranco        %7d entries  %8d bytes" %
          (tranco["entries"], tranco["bytes"]))
    warn = build_warninglists(out_dir)
    print("warninglists  %7d entries  %8d bytes  from %d lists" %
          (warn["entries"], warn["bytes"], len(warn["lists"])))
    for name, count in sorted(warn["lists"].items()):
        print("    %-26s %6d" % (name, count))
    with io.open(os.path.join(out_dir, "manifest.json"), "w",
                 encoding="utf-8") as handle:
        json.dump({"tranco": tranco, "warninglists": warn,
                   "digest_bytes": DIGEST_BYTES}, handle, indent=2)
        handle.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
