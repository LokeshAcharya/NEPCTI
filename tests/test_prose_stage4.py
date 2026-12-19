"""Stage 4: entity resolution, tested against the lessons it inherits."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nepcti.prose.resolve import Resolver, score, sector_hint, tokens

ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "prose_assets.json")


def res():
    return Resolver(ASSETS)


# --- the score itself ------------------------------------------------------

def test_an_extra_alias_on_the_asset_side_does_not_cost():
    """The contract changed on 29 November 2026, and this states the new one.

    The score was over the union, which looked symmetric and was not fair: it
    charged an asset for every extra alias it declared, so 34 of 77
    institutions resolved only weakly against their own exact names. The score
    is now coverage of the **query**, so extra asset aliases are free.
    """
    assert score({"everest"}, {"everest"}) == 1.0
    assert score({"everest"}, {"everest", "everestbank", "ebl"}) == 1.0


def test_an_unmatched_query_word_still_costs():
    # This is the half that matters, and it is what says Prime Bank Kenya is
    # not Prime Commercial Bank.
    assert score({"prime", "kenya"}, {"prime", "commercial"}) == 0.5
    assert score({"prime"}, {"prime", "commercial"}) == 1.0


def test_generic_words_are_stripped_but_sector_words_are_read():
    kept, dropped = tokens("Laxmi Laghubitta Bittiya Sanstha Ltd.")
    assert kept == ("laxmi",)
    assert "laghubitta" in dropped
    assert sector_hint("Laxmi Laghubitta Bittiya Sanstha Ltd.") == \
        "microfinance"
    assert sector_hint("Laxmi Sunrise Bank Ltd.") == "commercial_bank"


def test_a_name_carrying_both_sector_words_gives_no_hint():
    assert sector_hint("Some Bank and Laghubitta Ltd") == ""


# --- the three inherited lessons -------------------------------------------

def test_a_sole_claimant_resolves_strongly():
    out = res().resolve("Nabil Bank Limited")
    assert out["strength"] == "strong"
    assert out["matches"][0]["id"] == "CB03"


def test_prime_bank_kenya_is_never_strong():
    # The lesson from the other tool's 21.2, the regression my sector hint
    # briefly reintroduced, and now protected by a named reason rather than
    # by a low score: `kenya` matched nothing, which is evidence against.
    out = res().resolve("Prime Bank Kenya")
    assert out["strength"] != "strong", out["reason"]
    assert "kenya" in out["reason"]


def test_a_shared_brand_word_alone_is_ambiguous():
    out = res().resolve("Himalayan")
    assert out["strength"] == "ambiguous"
    assert {m["id"] for m in out["matches"]} >= {"CB06", "MF14"}


# --- the sector word as the disambiguator ----------------------------------

def test_the_sector_word_separates_the_two_himalayans():
    resolver = res()
    bank = resolver.resolve("Himalayan Bank")
    micro = resolver.resolve("Himalayan Laghubitta Bittiya Sanstha")
    assert bank["matches"][0]["id"] == "CB06"
    assert micro["matches"][0]["id"] == "MF14"
    assert bank["strength"] == micro["strength"] == "strong"


def test_the_sector_word_separates_the_two_nic_asias():
    resolver = res()
    assert resolver.resolve("NIC ASIA BANK LTD")["matches"][0]["id"] == "CB15"
    assert resolver.resolve(
        "NIC Asia Laghubitta Bittiya Sanstha")["matches"][0]["id"] == "MF37"


def test_the_sector_word_separates_the_two_laxmis():
    resolver = res()
    assert resolver.resolve("Laxmi Sunrise Bank Ltd.")["matches"][0]["id"] \
        == "CB10"
    assert resolver.resolve(
        "Laxmi Laghubitta Bittiya Sanstha Ltd.")["matches"][0]["id"] == "MF13"


def test_the_sector_word_cannot_create_a_match():
    out = res().resolve("Bank")
    assert out["strength"] == "none"
    assert out["matches"] == []


# --- out of scope and nonsense ---------------------------------------------

def test_a_foreign_bank_does_not_resolve():
    # The Ukrainian bank the research found and excluded.
    assert res().resolve("Oschadbank")["strength"] == "none"


def test_nonsense_does_not_resolve():
    for name in ("Some Random Company Ltd", "", "   ", "Ltd"):
        assert res().resolve(name)["strength"] == "none", name


def test_an_english_brand_name_still_resolves_when_given_as_a_name():
    # The unmatchable flag is for the gate scanning prose. A caller handing a
    # name here is asserting it is an organisation's name.
    out = res().resolve("Support Laghubitta Bittiya Sanstha")
    assert out["matches"][0]["id"] == "MF29"


def test_every_result_carries_a_reason():
    resolver = res()
    for name in ("Nabil Bank Limited", "Himalayan", "Prime Bank Kenya",
                 "Oschadbank", "Bank"):
        out = resolver.resolve(name)
        assert out["reason"]
        assert "sector_hint" in out and "sectors" in out


# --- bugs found by sweeping every institution against its own name ---------

def test_every_institution_resolves_to_itself():
    """The invariant that found four bugs.

    Before the fixes: 3 resolved to the wrong institution and 34 resolved to
    themselves only weakly.
    """
    resolver = res()
    wrong = []
    weak = []
    for asset, _surface, _names in resolver.index:
        out = resolver.resolve(asset["name"])
        if not out["matches"] or out["matches"][0]["id"] != asset["id"]:
            wrong.append(asset["id"])
        elif out["strength"] not in ("strong", "ambiguous"):
            weak.append((asset["id"], out["strength"]))
    assert wrong == [], "resolved to the wrong institution: %r" % (wrong,)
    assert weak == [], "weak against its own name: %r" % (weak,)


def test_a_name_made_only_of_generic_words_still_resolves():
    # `Nepal Bank Ltd.` and `National Microfinance Laghubitta Bittiya
    # Sanstha` have no distinctive word at all, and both returned none.
    resolver = res()
    assert resolver.resolve("Nepal Bank Ltd.")["matches"][0]["id"] == "CB01"
    assert resolver.resolve(
        "National Microfinance Laghubitta Bittiya Sanstha Ltd."
    )["matches"][0]["id"] == "MF24"


def test_the_better_covered_name_wins_a_tie():
    # `Samudayik Laghubitta` resolved to Janautthan Samudayik Laghubitta,
    # because both claim the word and both scored the same.
    out = res().resolve("Samudayik Laghubitta Bittiya Sanstha Ltd.")
    assert out["matches"][0]["id"] == "MF23"
    assert out["matches"][0]["covered"] == 1.0


def test_a_bare_ordinary_word_is_weak_but_a_full_name_is_not():
    resolver = res()
    assert resolver.resolve("Support")["strength"] == "weak"
    assert resolver.resolve("Prime")["strength"] == "weak"
    assert resolver.resolve(
        "Support Laghubitta Bittiya Sanstha")["strength"] == "strong"
    assert resolver.resolve("Prime Commercial Bank")["strength"] == "strong"


def test_a_plausible_foreign_namesake_is_always_weak():
    resolver = res()
    for name in ("Everest Bank Kenya", "Nabil Bank Uganda",
                 "Citizens Bank of Philadelphia",
                 "Standard Chartered Bank Kenya"):
        out = resolver.resolve(name)
        assert out["strength"] == "weak", "%s: %s" % (name, out["strength"])
