"""Stage 3: suppression, and the trap that would destroy the indicators."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nepcti.prose.suppress import Suppressor, digest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "prose_assets.json")
DATA = os.path.join(ROOT, "data", "suppression")
if not os.path.exists(os.path.join(DATA, "tranco.bin")):
    # `nepcti prose fetch-data` has not been run, so use the small sample lists.
    DATA = os.path.join(ROOT, "tests", "fixtures", "sample_suppression")

# Every one of these sits on a platform suffix inside Tranco's top 7,000.
ON_PLATFORMS = [
    "laxmisunrise-nid-sample.vercel.app",
    "laxmi-sunrise-nid-update-sample.vercel.app",
    "sunrise-mailllbs-sample.jimdofree.com",
    "login-connectips-sample.netlify.app",
    "connectipss-sample.dpdns.org",
]


def sup():
    return Suppressor.from_assets(ASSETS, DATA)


def test_datasets_are_present_and_sized():
    s = sup()
    assert s.ready, "run `nepcti prose fetch-data` first"
    if "sample" in DATA:
        assert s.tranco.count == 12
        assert s.warn.count == 6
    else:
        assert s.tranco.count == 1000000
        assert s.warn.count > 100000


def test_no_confirmed_indicator_is_ever_suppressed():
    s = sup()
    for host in ON_PLATFORMS + ["esewa99.example.com"]:
        verdict = s.judge(host)
        assert not verdict["suppressed"], (
            "%s suppressed as %r" % (host, verdict["reason"]))


def test_a_platform_host_is_judged_on_its_own_not_its_parent():
    s = sup()
    # The parent is popular; the child must still survive.
    assert "vercel.app" in s.tranco
    assert not s.judge("anything-at-all.vercel.app")["suppressed"]
    # The platform named by itself is ordinary.
    assert s.judge("vercel.app")["suppressed"]


def test_a_protected_domain_in_tranco_is_not_suppressed():
    s = sup()
    assert "esewa.com.np" in s.tranco, "the trap this test guards has moved"
    verdict = s.judge("esewa.com.np")
    assert not verdict["suppressed"]
    assert verdict["reason"] == "protected"


def test_a_subdomain_of_a_protected_domain_is_protected():
    s = sup()
    assert not s.judge("login.esewa.com.np")["suppressed"]


def test_ordinary_domains_are_suppressed():
    s = sup()
    for host in ("google.com", "github.com", "t.me", "www.google.com"):
        assert s.judge(host)["suppressed"], host


def test_addresses_are_judged_as_addresses():
    s = sup()
    assert s.judge("8.8.8.8")["suppressed"]
    assert s.judge("192.168.1.1")["suppressed"]
    assert s.judge("127.0.0.1")["suppressed"]
    assert s.judge("::1")["suppressed"]
    # The shared host from the research is a real finding and must survive.
    assert not s.judge("45.79.222.138")["suppressed"]


def test_an_unknown_suffix_is_never_suppressed():
    s = sup()
    assert not s.judge("something.invalidtld")["suppressed"]


def test_digest_set_binary_search_is_exact():
    s = sup()
    # Known present and known absent, through the mmapped search.
    assert "google.com" in s.tranco
    assert "this-name-does-not-exist-anywhere-12345.com" not in s.tranco


def test_filter_reports_both_sides():
    s = sup()
    out = s.filter_hosts(["google.com", "laxmisunrise-nid-sample.vercel.app"])
    assert len(out["dropped"]) == 1 and len(out["kept"]) == 1
    assert out["kept"][0]["host"] == "laxmisunrise-nid-sample.vercel.app"


def test_digest_is_stable_and_eight_bytes():
    assert len(digest("example.com")) == 8
    assert digest("Example.COM ") == digest("example.com")


def test_a_missing_dataset_degrades_to_suppressing_nothing():
    s = Suppressor(os.path.join(DATA, "nope"), protected=set())
    assert not s.ready
    assert not s.judge("google.com")["suppressed"]


# --- Ahmia's blacklist, wired 30 November 2026 -----------------------------
#
# The convention was settled by test rather than by reading: the digest is MD5
# of the full onion domain including the suffix, which matched 1 of 85 real
# market addresses while hashing the bare label matched none.

def test_the_digest_is_of_the_full_domain_including_the_suffix():
    import hashlib

    from nepcti.prose import onions

    assert onions.digest("abc") == hashlib.md5(b"abc.onion").digest()
    assert onions.digest("abc.onion") == onions.digest("ABC.ONION.")
    assert onions.digest("") == b""


def test_a_banned_address_is_dropped_and_an_unlisted_one_is_kept(tmp_path):
    import hashlib

    from nepcti.prose import onions

    banned_host = "bannedmarket7xyz.onion"
    allowed_host = "ordinaryservice7xyz.onion"
    path = tmp_path / "ahmia.bin"
    path.write_bytes(hashlib.md5(banned_host.encode()).digest())

    blacklist = onions.Blacklist(str(path))
    assert blacklist.ready and blacklist.count == 1
    assert blacklist.banned(banned_host)
    assert not blacklist.banned(allowed_host)
    outcome = blacklist.filter([banned_host, allowed_host])
    assert outcome["kept"] == [allowed_host]
    assert outcome["dropped"][0]["reason"] == "on Ahmia's blacklist"
    blacklist.close()


def test_a_missing_list_drops_nothing_and_says_so(tmp_path):
    """"No banned addresses" and "no list" must not look the same."""
    from nepcti.prose import onions

    blacklist = onions.Blacklist(str(tmp_path / "absent.bin"))
    assert blacklist.ready is False
    outcome = blacklist.filter(["anything.onion"])
    assert outcome["kept"] == ["anything.onion"]
    assert outcome["ready"] is False and outcome["entries"] == 0
