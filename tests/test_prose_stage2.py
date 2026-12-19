"""Stage 2: extraction and the relevance gate, against real indicators."""
import base64
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nepcti.prose import extract
from nepcti.prose.gate import Gate

ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "prose_assets.json")

# The six in-scope hosts this project confirmed by analyst review. A gate that
# misses one of these is not fit to drop anything before storage.
CONFIRMED = [
    ("laxmisunrise-nid-sample.vercel.app", "CB10"),
    ("laxmi-sunrise-nid-update-sample.vercel.app", "CB10"),
    ("sunrise-mailllbs-sample.jimdofree.com", "MF13"),
    ("login-connectips-sample.netlify.app", "PS04"),
    ("connectipss-sample.dpdns.org", "PS04"),
    ("esewa99.example.com", "PS01"),
]

IRRELEVANT = [
    "anyone selling netflix accounts cheap",
    "support ticket closed, thanks for your help",
    "my db is slow today",
    "fresh combo list 100k valid",
]


def gate():
    return Gate(ASSETS)


# --- extraction ------------------------------------------------------------

def test_defanged_separator_and_scheme_are_undone_and_reported():
    out = extract.values("see hxxps://nabilbank-verify[.]top now")
    assert "nabilbank-verify.top" in out["hosts"]
    assert "scheme" in out["tricks"] and "separator" in out["tricks"]


def test_base64_hidden_host_is_recovered():
    blob = base64.b64encode(b"khalti-verify.xyz").decode()
    out = extract.values("payload " + blob)
    assert "khalti-verify.xyz" in out["hosts"]
    assert "base64" in out["tricks"]


def test_unreal_suffixes_are_dropped_not_kept():
    out = extract.values("file.tar.gz and version.1.2 and laxmi-nid.vercel.app")
    assert out["hosts"] == ["laxmi-nid.vercel.app"]
    assert out["dropped_unreal_suffix"] >= 1


def test_onion_ip_and_email_are_separated_from_hosts():
    out = extract.values(
        "45.79.222.138 admin@evil.com "
        "2a2a2abbjsjcjwfuozip6idfxsxyowoi3ajqyehqzfqyxezhacur7oyd.onion")
    assert out["ips"] == ["45.79.222.138"]
    assert out["emails"] == ["admin@evil.com"]
    assert len(out["onions"]) == 1
    assert "evil.com" not in out["hosts"]


def test_the_word_at_is_deliberately_not_read_as_an_address():
    out = extract.values("write to abuse at example.org about this")
    assert out["emails"] == []


# --- the gate --------------------------------------------------------------

def test_every_confirmed_indicator_passes_the_gate():
    g = gate()
    for host, expected in CONFIRMED:
        verdict = g.judge(host + " panel access")
        assert verdict["relevant"], "gate dropped %s" % host
        assert expected in verdict["assets"], (
            "%s was not attributed to %s, got %s"
            % (host, expected, sorted(verdict["assets"])))


def test_irrelevant_text_is_dropped():
    g = gate()
    for text in IRRELEVANT:
        assert not g.judge(text)["relevant"], "gate passed %r" % text


def test_context_alone_never_makes_text_relevant():
    g = gate()
    verdict = g.judge("fresh logs dump fullz cvv carding sold access rdp")
    assert verdict["context"], "context words were not detected"
    assert not verdict["relevant"]
    assert verdict["priority"] == 0


def test_fuzzed_context_words_are_matched():
    g = gate()
    verdict = g.judge("nabil l0gs for sale")
    assert "logs" in verdict["context"]


def test_a_shared_brand_word_is_reported_ambiguous():
    g = gate()
    verdict = g.judge("Laxmi customers please note")
    assert verdict["relevant"]
    assert verdict["ambiguous"] == ["laxmi"]
    assert {"CB10", "MF13"} <= set(verdict["assets"])


def test_an_english_brand_word_does_not_fire_on_prose():
    g = gate()
    for text in ("support ticket closed", "infinity war was long",
                 "first come first served"):
        assert not g.judge(text)["relevant"], text


def test_short_tokens_match_in_a_hostname_but_not_in_prose():
    g = gate()
    assert g.judge("sunrise-mailllbs-sample.jimdofree.com")["relevant"]
    # The same four letters in prose must not fire.
    assert not g.judge("llbs is an abbreviation someone used")["relevant"]


def test_priority_rises_with_evidence_not_with_words():
    g = gate()
    bare = g.judge("laxmisunrise")["priority"]
    rich = g.judge("fresh logs hxxps://laxmisunrise-nid-sample[.]vercel[.]app")["priority"]
    assert rich > bare


# --- regression: the homoglyph and script bugs -----------------------------

def test_a_homoglyph_host_is_extracted_as_itself_not_truncated():
    # Cyrillic "a" in nabil. The ASCII-only pattern produced "verify.com",
    # a real and unrelated domain, which is a wrong indicator not a miss.
    out = extract.values("fresh logs at nаbilbank-verify.com")
    assert out["hosts"] == ["nаbilbank-verify.com"]
    assert "verify.com" not in out["hosts"]
    assert out["confusable_of"]["nаbilbank-verify.com"] == \
        "nabilbank-verify.com"
    assert "mixed_script" in out["tricks"]


def test_a_devanagari_host_is_not_truncated_at_its_vowel_sign():
    # Combining marks are not word characters, so the label broke and
    # "नेपाल.com" came out as "ल.com".
    out = extract.values("visit नेपाल.com today")
    assert out["hosts"] == ["नेपाल.com"]


def test_a_host_is_never_matched_from_the_middle_of_a_longer_name():
    out = extract.values("notareal.sub.laxmi-nid.vercel.app here")
    assert all(not h.startswith("ub.") and not h.startswith("axmi")
               for h in out["hosts"])


def test_the_gate_and_the_parser_agree_on_a_homoglyph():
    g = gate()
    verdict = g.judge("fresh logs at nаbilbank-verify.com")
    assert verdict["relevant"]
    assert verdict["values"]["hosts"] == ["nаbilbank-verify.com"]


# --- the boundary rule, measured on the 191 analyst labels ----------------

def test_a_brand_buried_inside_an_ordinary_word_is_not_a_match():
    """Matching anywhere inside the host passed 81 of 85 unrelated sites.

    Each example below is a real row from the 2026 labelling sheet, and two of
    them are residue of the `ime-pay` hyphen bug that was fixed in code after
    collection had already run.
    """
    g = gate()
    for host in ("asesewaprincess.example.com", "primepayindia.example.com",
                 "caminadepet.com", "agnesdorasinaa-sample.blogspot.com",
                 "leonesdomersonbooksauthor.example.com",
                 "portal.overtimepayclaimsonline.example.com",
                 "badbankofamerica.example.com", "primepaybank.example.com"):
        assert not g.judge(host)["relevant"], host


def test_a_brand_at_either_end_of_a_label_is_a_match():
    g = gate()
    # Start of a label, whole label, and end of a label: every confirmed host
    # sits at one of the three.
    for host in ("esewa99.example.com", "connectipss-sample.dpdns.org",
                 "login-connectips-sample.netlify.app",
                 "sunrise-mailllbs-sample.jimdofree.com",
                 "laxmisunrise-nid-sample.vercel.app"):
        assert g.judge(host)["relevant"], host


# --- the lure wording layer, wired into the gate 30 November 2026 ----------
#
# `language.py` held the Romanised Nepali phrases and was reachable from no
# code path: in the engine it hung off the deleted email layer, and here it was
# never called. It now raises priority and it may never decide relevance.

def test_wording_raises_priority_on_text_that_was_already_relevant():
    verdict = gate().judge(
        "Nabil Bank: turant verify karnu, khata bandha hunechha")
    plain = gate().judge("Nabil Bank opened a new branch today")
    assert verdict["relevant"] and plain["relevant"]
    assert verdict["wording"], "the Nepali phrases were not detected"
    assert verdict["priority"] > plain["priority"]


def test_wording_alone_can_never_make_text_relevant():
    """The gate drops before storage, so a tone cannot decide what is kept.

    Letting urgency buy relevance would fill the database with other people's
    conversations, which is the one thing the minimisation control exists to
    prevent.
    """
    verdict = gate().judge(
        "turant verify karnu, khata bandha hunechha, act immediately")
    assert verdict["wording"], "the phrases are present"
    assert verdict["relevant"] is False
    assert verdict["priority"] == 0


def test_the_romanised_nepali_family_is_reported_by_name():
    verdict = gate().judge(
        "Siddhartha Bank khata bandha, nagarikta pramanit garnu")
    assert any("nepali" in family for family in verdict["wording"]), \
        verdict["wording"]
    assert verdict["wording_examples"], "the matched phrases are evidence"
