"""Suppression: drop the ordinary before an analyst sees it.

This is PRISM's structural finding applied: domain precision is the weak link
in every pattern-based extractor, and the fix sits **after** extraction rather
than in a better pattern. Two deterministic filters ship first, a popularity
list and curated known-good infrastructure, and the contextual third filter is
a separate decision recorded elsewhere.

**The trap this module exists to avoid.** Measured 29 November 2026 against
Tranco: `workers.dev` is rank 90, `pages.dev` 164, `vercel.app` 580,
`netlify.app` 774, `jimdofree.com` 2491 and `dpdns.org` 6585. A filter that
suppresses a host because its registrable domain is popular would therefore
suppress **five of this project's six confirmed in-scope hosts**, every one of
which sits on a platform suffix. So popularity is never applied to a platform
host: the parent being popular says nothing at all about the child, which is
the same rule the other tool states as never reducing a platform host to its
parent.

`esewa.com.np` is itself rank 124,691, so popularity would also suppress a
protected institution's own domain. Trust is therefore checked first and wins:
a protected name is never suppressed, whatever any list says.

Lookups are a binary search over an mmapped file of sorted 8 byte digests.
Nothing is loaded into memory, a membership test is O(log n) over 8 MB, and
the false positive rate is about 5e-14 for a million entries.
"""
from __future__ import annotations

import hashlib
import io
import json
import mmap
import os

import ipaddress

from .. import normalize

DIGEST_BYTES = 8


def digest(value: str) -> bytes:
    """Return the short hash used to look a domain up in a suppression list."""
    return hashlib.blake2b(value.strip().lower().encode("utf-8"),
                           digest_size=DIGEST_BYTES).digest()


class DigestSet:
    """A sorted digest file, searched in place."""

    def __init__(self, path: str):
        self.path = path
        self.count = 0
        self._file = None
        self._map = None
        if os.path.exists(path):
            size = os.path.getsize(path)
            if size and size % DIGEST_BYTES == 0:
                # Not a context manager on purpose: the file has to outlive
                # this call because the mmap borrows its descriptor. `close()`
                # releases both.
                self._file = open(path, "rb")   # noqa: SIM115
                self._map = mmap.mmap(self._file.fileno(), 0,
                                      access=mmap.ACCESS_READ)
                self.count = size // DIGEST_BYTES

    def __contains__(self, value: str) -> bool:
        if not self._map:
            return False
        target = digest(value)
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

    def close(self) -> None:
        """Release the memory-mapped list."""
        if self._map:
            self._map.close()
        if self._file:
            self._file.close()
        self._map = self._file = None


def _as_address(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


class Suppressor:
    """Decides whether an extracted name is ordinary."""

    def __init__(self, data_dir: str = "data/suppression",
                 protected: set | None = None,
                 brand_tokens: set | None = None):
        self.tranco = DigestSet(os.path.join(data_dir, "tranco.bin"))
        self.warn = DigestSet(os.path.join(data_dir, "warninglists.bin"))
        self.protected = {p.lower().lstrip(".") for p in (protected or set())}
        # The institution's own brand words, used for one narrow decision
        # below: telling a CDN's own subdomain apart from a label somebody
        # chose to imitate a bank.
        self.brand_tokens = {t.lower() for t in (brand_tokens or set())
                             if len(t) >= 4}
        manifest = os.path.join(data_dir, "manifest.json")
        self.manifest = {}
        if os.path.exists(manifest):
            with io.open(manifest, encoding="utf-8") as handle:
                self.manifest = json.load(handle)

    @classmethod
    def from_assets(cls, assets_path: str,
                    data_dir: str = "data/suppression") -> "Suppressor":
        """Build a suppressor that never drops the protected institutions' own domains."""
        with io.open(assets_path, encoding="utf-8") as handle:
            data = json.load(handle)
        protected = {d for asset in data["assets"]
                     for d in asset.get("domains", [])}
        tokens = {t for asset in data["assets"]
                  for t in (list(asset.get("tokens", []))
                            + list(asset.get("host_tokens", []))
                            + ([asset.get("stem")] if asset.get("stem") else []))}
        return cls(data_dir, protected, tokens)

    @classmethod
    def from_register(cls, conn, data_dir: str = "data/suppression") -> "Suppressor":
        """Built from the engine's asset register, which is the usual path."""
        from . import register

        data = register.build(conn)
        protected = {d for asset in data["assets"]
                     for d in asset.get("domains", [])}
        tokens = {t for asset in data["assets"]
                  for t in (list(asset.get("tokens", []))
                            + list(asset.get("host_tokens", []))
                            + ([asset.get("stem")] if asset.get("stem") else []))}
        return cls(data_dir, protected, tokens)

    @property
    def ready(self) -> bool:
        """Return True once the popular-domain list is loaded."""
        return bool(self.tranco.count)

    def is_our_own(self, host: str) -> bool:
        """Whether this is one of the institution's own names.

        The suppressor never *suppresses* a protected name, because
        `esewa.com.np` is in Tranco and dropping it would blind the tool to
        its own brand. But a lead is a different question: the institution's
        own domain mentioned in a post is not a lookalike, it is the real
        thing, and asking an analyst to decide about it is the same noise as
        the 257 nameserver rows that used to sit in the queue.
        """
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return False
        domain, _suffix, _platform, _known = normalize.split_suffix(host)
        return self._is_protected(host, domain)

    def _is_protected(self, host: str, domain: str) -> bool:
        if host in self.protected or domain in self.protected:
            return True
        return any(host.endswith("." + p) for p in self.protected)

    def judge(self, host: str) -> dict:
        """Returns `suppressed` and the reason, which is always checkable."""
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return {"host": host, "suppressed": False, "reason": "empty"}

        # An address is not a hostname and must not be judged by suffix. The
        # first version returned "unknown suffix" for 8.8.8.8 and kept it,
        # while the warninglists hold 62,780 public resolvers and the RFC
        # ranges precisely so that an address like that can be dropped.
        address = _as_address(host)
        if address is not None:
            return self._judge_address(host, address)

        domain, suffix, platform, known = normalize.split_suffix(host)

        # Trust first. A protected name is never suppressed, whatever a
        # popularity list says, because `esewa.com.np` is in Tranco.
        if self._is_protected(host, domain):
            return {"host": host, "suppressed": False, "reason": "protected"}

        if not known:
            return {"host": host, "suppressed": False,
                    "reason": "unknown suffix"}

        # A platform host is judged only as itself. The parent being popular
        # says nothing about the child, and five of six confirmed indicators
        # live here.
        if platform:
            if host == suffix:
                return {"host": host, "suppressed": True,
                        "reason": "the platform itself, not a host on it"}
            return {"host": host, "suppressed": False,
                    "reason": "host on a shared platform, judged on its own"}

        bare = host == domain or host == "www." + domain
        if bare and host in self.warn:
            return {"host": host, "suppressed": True,
                    "reason": "known-good infrastructure"}
        if bare and domain in self.warn:
            return {"host": host, "suppressed": True,
                    "reason": "known-good infrastructure"}
        if bare and domain in self.tranco:
            return {"host": host, "suppressed": True,
                    "reason": "popular registrable domain"}
        if not bare:
            # One narrow exception, added 30 November 2026 after a live Reddit
            # run put `i.redd.it`, Reddit's own image host, in front of an
            # analyst. A subdomain of **curated known-good infrastructure**,
            # which is the MISP warninglists and not merely a popular name,
            # is suppressed when its own labels carry none of this
            # institution's brand words.
            #
            # The condition is what keeps the rule safe. Five of six confirmed
            # indicators are hosts on shared platforms, and every one of them
            # carries a brand word in the label it chose:
            # `laxmisunrise-nid-sample.vercel.app`, `login-connectips-sample.netlify.app`.
            # A label an attacker picked to imitate a bank says the bank's
            # name; a CDN's own subdomain says `i` or `cdn`. Platform suffixes
            # never reach this branch anyway, because they are handled above.
            if domain in self.warn and not self._carries_a_brand(host, domain):
                return {"host": host, "suppressed": True,
                        "reason": "a subdomain of known-good infrastructure"
                                  " carrying none of our brand words"}
            # Otherwise left alone deliberately. It may be legitimate
            # infrastructure or an abused subdomain, and a popularity list
            # cannot tell them apart.
            return {"host": host, "suppressed": False,
                    "reason": "subdomain of a name that is not judged here"}
        return {"host": host, "suppressed": False, "reason": "not ordinary"}

    def _carries_a_brand(self, host: str, domain: str) -> bool:
        """Whether the labels below the registrable name say a brand of ours.

        Checked on the subdomain part only. The registrable name is excluded
        because a brand word appearing inside a CDN's own domain would excuse
        every one of its hosts.
        """
        if not self.brand_tokens:
            # With no register loaded this rule cannot be applied safely, so
            # it is not applied: the old behaviour stands and nothing is
            # suppressed on a guess.
            return True
        head = host[:-(len(domain) + 1)] if host.endswith("." + domain) else host
        folded = head.replace("-", "").replace("_", "")
        return any(token in head or token.replace("-", "") in folded
                   for token in self.brand_tokens)

    def _judge_address(self, raw: str, address) -> dict:
        if address.is_private or address.is_loopback or address.is_reserved \
                or address.is_link_local or address.is_multicast \
                or address.is_unspecified:
            return {"host": raw, "suppressed": True,
                    "reason": "not routable on the public internet"}
        if raw in self.warn:
            return {"host": raw, "suppressed": True,
                    "reason": "known-good infrastructure"}
        return {"host": raw, "suppressed": False, "reason": "an address"}

    def filter_hosts(self, hosts) -> dict:
        """Split hosts into those kept and those dropped as popular or harmless, with reasons."""
        kept: list = []
        dropped: list = []
        for host in hosts:
            verdict = self.judge(host)
            (dropped if verdict["suppressed"] else kept).append(verdict)
        return {"kept": kept, "dropped": dropped}

    def close(self) -> None:
        """Release both suppression lists."""
        self.tranco.close()
        self.warn.close()
