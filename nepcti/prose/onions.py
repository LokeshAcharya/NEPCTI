"""Ahmia's blacklist, applied to onion addresses found in collected text.

Ahmia indexes onion services and publishes the digests of the ones it refuses
to index. The list is free, needs no key, and was 60,431 entries when last
fetched. This program does not crawl Tor, so the list is not a crawling
control here: it is an **output-side filter**. An onion address that arrives
inside a leak-site post or a channel message is checked before it is stored or
shown to anybody, and a match is dropped.

It costs one file, one hash and a set lookup, and it is the most defensible
single ethics control the program has.

**The convention was settled by test, not by reading.** The digest is MD5 of
the full domain including the suffix. Against the 85 real market addresses in
a maintained public list, `md5("<host>.onion")` matched one and `md5("<host>")`
matched none, which also showed the list is current rather than historical.
MD5 is Ahmia's choice and this is a membership lookup against their published
digests, not a security decision of ours.

Storage follows `suppress.DigestSet`: the digests are written sorted and
searched in place, so a 60,000 entry list costs a megabyte on disk, no parsing
and no resident set.
"""

from __future__ import annotations

import hashlib
import mmap
import os

DIGEST_BYTES = 16
SUFFIX = ".onion"


def digest(host: str) -> bytes:
    """MD5 of the full onion domain, lowercased, suffix included."""
    name = (host or "").strip().lower().rstrip(".")
    if not name:
        return b""
    if not name.endswith(SUFFIX):
        name += SUFFIX
    return hashlib.md5(name.encode("utf-8"), usedforsecurity=False).digest()  # noqa: S324


class Blacklist:
    """The banned digests, searched in place."""

    def __init__(self, path: str = "data/suppression/ahmia.bin"):
        self.path = path
        self.count = 0
        self._file = None
        self._map = None
        if os.path.exists(path):
            size = os.path.getsize(path)
            if size and size % DIGEST_BYTES == 0:
                self._file = open(path, "rb")   # noqa: SIM115
                self._map = mmap.mmap(self._file.fileno(), 0,
                                      access=mmap.ACCESS_READ)
                self.count = size // DIGEST_BYTES

    @property
    def ready(self) -> bool:
        """Whether the list is loaded.

        A filter that is not ready says so rather than answering "nothing is
        banned", because those two look identical to a caller and only one of
        them is a control.
        """
        return self._map is not None and self.count > 0

    def banned(self, host: str) -> bool:
        """Return True if the onion host is on the abuse blacklist, by binary search over hashes."""
        if not self.ready:
            return False
        target = digest(host)
        if not target:
            return False
        low, high = 0, self.count - 1
        while low <= high:
            mid = (low + high) // 2
            start = mid * DIGEST_BYTES
            found = self._map[start:start + DIGEST_BYTES]
            if found == target:
                return True
            if found < target:
                low = mid + 1
            else:
                high = mid - 1
        return False

    def filter(self, hosts) -> dict:
        """Split onion addresses into kept and dropped, with the reason."""
        kept, dropped = [], []
        for host in hosts:
            if self.banned(host):
                dropped.append({"host": host, "reason": "on Ahmia's blacklist"})
            else:
                kept.append(host)
        return {"kept": kept, "dropped": dropped, "ready": self.ready,
                "entries": self.count}

    def close(self) -> None:
        """Release the memory-mapped list."""
        if self._map:
            self._map.close()
        if self._file:
            self._file.close()
        self._map = self._file = None
