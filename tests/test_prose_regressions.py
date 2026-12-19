"""One test per bug found while building, named after the bug.

Every case here failed at some point on 29 November 2026. The point of the
file is that a reader can see what went wrong, not only that something passes.
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nepcti.prose import extract
from nepcti.prose.gate import Gate
from nepcti.prose.suppress import Suppressor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "prose_assets.json")
DATA = os.path.join(ROOT, "data", "suppression")
if not os.path.exists(os.path.join(DATA, "tranco.bin")):
    # `nepcti prose fetch-data` has not been run, so use the small sample lists.
    DATA = os.path.join(ROOT, "tests", "fixtures", "sample_suppression")


# 1. A four-value return unpacked into two names, with the ValueError hidden
#    by a bare `except Exception: return False`, so every hostname was
#    silently dropped.
def test_bug01_suffix_check_no_longer_drops_every_host():
    assert extract._has_real_suffix("laxmi-nid.vercel.app") is True
    assert extract.values("see laxmi-nid.vercel.app")["hosts"] == \
        ["laxmi-nid.vercel.app"]


def test_bug01b_the_suffix_check_catches_nothing():
    """Checked through the syntax tree, not by searching the text.

    The first version of this test split the source on the function name and
    searched for "except Exception". It failed, because the function's own
    docstring describes the bug it used to have. The test was wrong and the
    code was right, which is a good argument for asking the parser rather than
    the characters.
    """
    import ast
    with open(os.path.join(ROOT, "nepcti", "prose", "extract.py"),
              encoding="utf-8") as handle:
        src = handle.read()
    tree = ast.parse(src)
    target = next(n for n in ast.walk(tree)
                  if isinstance(n, ast.FunctionDef)
                  and n.name == "_has_real_suffix")
    handlers = [n for n in ast.walk(target)
                if isinstance(n, ast.ExceptHandler)]
    assert handlers == [], "the suffix check caught something again"


# Copied modules are exempt, by name, with the reason stated. Their broad
# handlers all wrap untrusted binary input passing through a foreign library
# (punycode codecs, PIL, OpenCV, libzbar) and every one returns an explicit
# failure value: None, False or an empty list. That is categorically different
# from the stage 2 bug, where `return False` was **indistinguishable from a
# valid negative answer**, so a caller could not tell a failure from a result.
# The rule being enforced is therefore not "never catch broadly" but "never
# let a handler produce a value a caller will mistake for an answer", and for
# original code the simplest way to hold that line is to forbid the broad
# handler outright.
# Nothing is copied any more: the shared modules are imported from the engine
# rather than duplicated, so the sweep below covers every file in the arm.
COPIED: set = set()

# A request handler is the one place a broad catch is the correct shape: it is
# the outermost boundary, and without it an exception closes the connection
# with **no HTTP response at all**, which is the bug this very handler was
# added to fix. It satisfies the rule rather than bending it, because it does
# not produce a value a caller will mistake for an answer: it sends a 500 page
# naming the exception. Listed here by name and function so the exemption is
# argued rather than assumed, and so a second one cannot appear quietly.
BOUNDARIES = {
    # Decoding an untrusted picture through an optional third-party library.
    # Two decoders are tried, either may be absent, and either may raise
    # something undocumented on a crafted image. Each handler answers rather
    # than swallows: the decoder is reported as unavailable or the image as
    # undecodable, and the caller is told which, so no empty result can be
    # mistaken for "this picture held no code".
    ("qr.py", "_grey"),
    ("qr.py", "_decode_pyzbar"),
    ("qr.py", "_decode_opencv"),
    ("qr.py", "decode_image"),
    # Building a source can fail on a misconfigured setting, and one bad
    # source must not stop the whole programme. It answers rather than
    # swallows: the reason is written to the fetch log and the source is
    # marked unavailable, so no requirement can then claim to be covered by
    # it.
    ("collect.py", "run_requirements"),
}


def test_no_original_module_catches_bare_exception():
    """No handler in code written here may catch `Exception` or everything.

    The stage 2 bug was not the wrong unpacking, it was the handler that hid
    it. So this is checked across the package rather than in one function.

    Scoped to the prose package on purpose. Every input here is written by
    somebody hostile, so a handler that turns a parse failure into an ordinary
    empty answer is how collected evidence disappears. The engine's own
    modules read DNS and certificate answers and are allowed a broad boundary
    in places where this arm is not.
    """
    import ast
    offenders = []
    pkg = os.path.join(ROOT, "nepcti", "prose")
    for folder, _dirs, files in os.walk(pkg):
        for name in files:
            if not name.endswith(".py") or name in COPIED:
                continue
            path = os.path.join(folder, name)
            with open(path, encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            # Which function each handler sits in, so a named boundary can
            # be excused and nothing else can.
            for func in ast.walk(tree):
                if not isinstance(func, (ast.FunctionDef,
                                         ast.AsyncFunctionDef)):
                    continue
                for node in ast.walk(func):
                    if not isinstance(node, ast.ExceptHandler):
                        continue
                    caught = node.type
                    broad = caught is None or (
                        isinstance(caught, ast.Name)
                        and caught.id in ("Exception", "BaseException"))
                    if not broad:
                        continue
                    if (name, func.name) in BOUNDARIES:
                        continue
                    offenders.append((name, func.name, node.lineno))
    assert offenders == [], "broad handlers: %r" % (offenders,)


# The test that inspected the standalone viewer's request handler is gone
# with the viewer. The console is the engine's, it is built on a framework with
# registered error handlers, and `tests/test_web_security.py` asserts that a
# failure renders an error page with no stack trace in it.


def test_bug02_homoglyph_host_does_not_yield_a_false_indicator():
    out = extract.values("logs at nаbilbank-verify.com")
    assert out["hosts"] == ["nаbilbank-verify.com"]
    assert "verify.com" not in out["hosts"]


# 3. Combining marks are not word characters, so a Devanagari label broke at
#    its first vowel sign and the host came out as its last character.
def test_bug03_devanagari_host_is_not_truncated():
    out = extract.values("visit नेपाल.com")
    assert out["hosts"] == ["नेपाल.com"]


# 4. The pattern was built from non-raw strings, raising SyntaxWarning that a
#    future Python will reject.
def test_bug04_module_imports_with_warnings_as_errors():
    code = "import sys; sys.path.insert(0, %r); import nepcti.prose.extract" % ROOT
    done = subprocess.run(
        [sys.executable, "-I", "-W", "error::SyntaxWarning", "-c", code],
        capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[-400:]


# 5. `esewa` is five characters, so it matched whole words only, and the word
#    present was `esewa99`. A brand as a label prefix is the attack pattern.
def test_bug05_brand_as_a_hostname_prefix_is_matched():
    verdict = Gate(ASSETS).judge("esewa99[.]example[.]com selling combo")
    assert verdict["relevant"]
    assert "PS01" in verdict["assets"]


# 6. Stems were in no vocabulary, so a plain mention of a brand matched
#    nothing: the asset file holds `laxmisunrise`, not bare `laxmi`.
def test_bug06_a_bare_brand_mention_is_matched_and_flagged_ambiguous():
    verdict = Gate(ASSETS).judge("Laxmi customers please note")
    assert verdict["relevant"]
    assert verdict["ambiguous"] == ["laxmi"]
    assert {"CB10", "MF13"} <= set(verdict["assets"])


# 7. The asset builder discarded tokens under five characters, removing
#    `llbs`, so a confirmed phishing host was judged irrelevant.
def test_bug07_four_letter_abbreviation_matches_inside_a_host_only():
    gate = Gate(ASSETS)
    hit = gate.judge("sunrise-mailllbs-sample.jimdofree.com")
    assert hit["relevant"] and "MF13" in hit["assets"]
    assert not gate.judge("llbs is an abbreviation")["relevant"]


# 8. An address was run through hostname logic and kept as "unknown suffix",
#    while the warninglists hold 62,780 public resolvers.
def test_bug08_addresses_take_their_own_path():
    sup = Suppressor.from_assets(ASSETS, DATA)
    assert sup.judge("8.8.8.8")["suppressed"]
    assert sup.judge("192.168.1.1")["reason"] == \
        "not routable on the public internet"
    assert not sup.judge("45.79.222.138")["suppressed"]


# 9. A keyword-only row with domain_status "n/a" was counted as an
#    institution, giving 78 institutions and two without a domain.
def test_bug09_asset_counts_match_the_established_figures():
    """77 institutions, which is 20 banks, 51 microfinance bodies, 5 payment
    services and the regulator.

    Two differences from the figures this test first carried, both found on 30
    November 2026 when the register moved from a standalone file to the
    engine's own tables, and both recorded here rather than smoothed over.

    The register counted **78** until `sector = 'generic'` was excluded. The
    extra row is `GN01` "Generic microfinance terms", a keyword bucket that
    catches lookalikes of unlisted microfinance bodies. It is not an
    institution, and counting it gave the resolver a stem for an organisation
    that does not exist.

    `with_domain` is **75** here and was 76 from the file, because
    `official_domains` is keyed by domain and `slbbl.com.np` is shared by MF08
    and MF26, so the table can attribute it to only one of them. MF08
    therefore reads as having no domain when what it really has is a shared
    one. MF50 genuinely has none.
    """
    import json
    with open(ASSETS, encoding="utf-8") as handle:
        data = json.load(handle)
    counts = data["counts"]
    assert counts["institutions"] == 77
    assert counts["with_domain"] == 75
    assert counts["institutions"] - counts["with_domain"] == 2


# 10. Exact token comparison found zero shared brand words, because the list
#     publishes `laxmibank` and `laxmilaghubitta` and neither collides.
def test_bug10_shared_brand_stems_are_detected():
    import json
    with open(ASSETS, encoding="utf-8") as handle:
        data = json.load(handle)
    assert data["counts"]["ambiguous_stems"] >= 5
    assert "laxmi" in data["ambiguous"]
    assert data["counts"]["cross_sector_stems"] >= 5


# 11. A brand word that is ordinary English fired the gate on any message
#     containing it, because nothing marked it unmatchable.
def test_bug11_english_brand_words_do_not_fire_on_prose():
    gate = Gate(ASSETS)
    for text in ("support ticket closed", "to infinity and beyond",
                 "first come first served", "global markets fell"):
        assert not gate.judge(text)["relevant"], text


# The trap from stage 3, kept here because it is the costliest of the set.
def test_the_suppression_trap_stays_shut():
    sup = Suppressor.from_assets(ASSETS, DATA)
    for host in ("laxmisunrise-nid-sample.vercel.app",
                 "laxmi-sunrise-nid-update-sample.vercel.app",
                 "sunrise-mailllbs-sample.jimdofree.com",
                 "login-connectips-sample.netlify.app",
                 "connectipss-sample.dpdns.org", "esewa99.example.com"):
        assert not sup.judge(host)["suppressed"], host
    assert sup.judge("esewa.com.np")["reason"] == "protected"


# 12. `fetch` is public, so a caller could have handed the transport a
#     `file://` URL and read the filesystem through a network function.
#     Found by ruff S310, not by a test.
def test_bug12_the_transport_refuses_other_schemes_and_hosts():
    from nepcti.prose.sources import telegram
    src = telegram.Telegram({"delay": 0.2})
    assert src._get("file:///etc/passwd")[1] == "refused scheme or host"
    assert src._get("http://t.me/s/x")[1] == "refused scheme or host"
    assert src._get("https://evil.example/x")[1] == "refused scheme or host"


def test_bug12b_a_channel_name_must_be_an_identifier():
    from nepcti.prose.sources import telegram
    src = telegram.Telegram({"delay": 0.2})
    for bad in ("../../etc/passwd", "a/b", "a.b", "x%2e%2e", "", "ab"):
        assert src.fetch(bad).detail == "refused channel name", bad
    assert src.fetch("telegram", "; DROP TABLE items").detail == \
        "refused marker"
