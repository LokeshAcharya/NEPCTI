"""Pulling indicators out of free text, the way advisories actually carry them."""


from nepcti import text

# How a defender receives indicators: neutralised, so nobody clicks one by
# accident while reading the warning.
ADVISORY = """
Advisory 2026-11: customers of Laxmi Sunrise Bank should be aware of a
fraudulent verification page at laxmisunrise-nid-sample[.]vercel[.]app and a second
at hxxps://laxmi-sunrise-nid-update-sample[.]vercel[.]app. A staff webmail lure was
reported at sunrise-mailllbs-sample(dot)jimdofree(dot)com. Another was seen at
sunrise-portal dot example dot com. Reports to hostmaster%40example[.]org
or to abuse[at]example[.]org. Infrastructure observed at 45.79.222.138.
"""


# --- the separators -------------------------------------------------------


def test_bracketed_dots_are_read_as_dots():
    for form in ("a[.]example[.]com", "a(.)example(.)com", "a{.}example{.}com",
                 "a[dot]example[dot]com", "a(dot)example(dot)com"):
        assert text.hosts_in(form)["hosts"] == ["a.example.com"], form


def test_an_altered_scheme_is_read_as_a_scheme():
    for form in ("hxxps://a.example.com", "hxxp://a.example.com",
                 "h__ps://a.example.com"):
        assert text.hosts_in(form)["hosts"] == ["a.example.com"], form


def test_percent_encoded_separators_are_decoded():
    found = text.hosts_in("mail hostmaster%40example%2Eorg here")
    assert found["email_domains"] == ["example.org"]


def test_a_spelled_out_dot_is_followed_to_the_end_of_the_chain():
    """Three joins, not one."""
    found = text.hosts_in("see sunrise-portal dot example dot com for details")
    assert found["hosts"] == ["sunrise-portal.example.com"]


def test_the_english_word_at_never_becomes_an_at_sign():
    """"a page at example.com" and "abuse at example.org" are identical prose."""
    found = text.hosts_in("a fraudulent page at laxmi-nid.example.com today")
    assert found["hosts"] == ["laxmi-nid.example.com"]
    assert found["email_domains"] == []


def test_a_bracketed_at_is_an_address_because_it_is_unambiguous():
    found = text.hosts_in("write to abuse[at]example[.]org")
    assert found["email_domains"] == ["example.org"]
    assert found["hosts"] == []


def test_prose_is_not_turned_into_hostnames():
    plain = ("The bank confirmed the incident on Monday and said customers "
             "were not affected at any point.")
    found = text.hosts_in(plain)
    assert found["hosts"] == []
    assert found["email_domains"] == []


# --- the tricks are the evidence -----------------------------------------


def test_defanging_is_reported_because_somebody_chose_to_defang():
    found = text.extract(ADVISORY)
    assert found["defanged"] is True
    assert len(found["tricks"]) == 4
    assert any("bracketed" in trick for trick in found["tricks"])
    assert any("hxxp" in trick for trick in found["tricks"])


def test_plain_text_reports_no_tricks():
    found = text.extract("see https://a.example.com for details")
    assert found["defanged"] is False
    assert found["tricks"] == []


# --- what an advisory yields ---------------------------------------------


def test_every_neutralised_name_in_the_advisory_is_recovered():
    found = text.extract(ADVISORY)
    assert set(found["hosts"]) == {
        "laxmisunrise-nid-sample.vercel.app",
        "laxmi-sunrise-nid-update-sample.vercel.app",
        "sunrise-mailllbs-sample.jimdofree.com",
        "sunrise-portal.example.com",
    }


def test_an_address_is_kept_apart_from_a_hostname():
    found = text.extract(ADVISORY)
    assert found["addresses"] == ["45.79.222.138"]
    assert "45.79.222.138" not in found["hosts"]


def test_a_malformed_address_is_not_one():
    assert text.hosts_in("999.1.1.1 and 1.2.3 here")["addresses"] == []


# --- brands are mentioned, never concluded -------------------------------


def test_a_brand_named_without_a_hostname_is_a_mention(db=None):
    found = text.extract("Nabil customers were warned yesterday",
                         {"nabil": "asset-2"})
    assert found["hosts"] == []
    assert [m["surface"] for m in found["mentions"]] == ["nabil"]
    assert found["mentions"][0]["kind"] == "mention"


def test_a_short_brand_is_matched_as_a_word_and_not_a_substring():
    """chito inside chitosan was a real finding earlier in this build."""
    assert text.mentions("a chitosan supplier", {"chito": "a1"}) == []
    assert text.mentions("the chito branch", {"chito": "a1"})


def test_a_multi_word_brand_is_matched_as_a_phrase():
    assert text.mentions("Laxmi Sunrise Bank said", {"laxmi sunrise": "a1"})
    assert text.mentions("Laxmi and Sunrise merged", {"laxmi sunrise": "a1"}) == []


def test_the_caller_supplies_the_aliases_not_this_module():
    assert text.mentions("the bank", None) == []
    assert text.mentions("the bank", {}) == []


# --- refusal, not cleaning -----------------------------------------------


def test_a_name_carrying_a_control_character_is_refused():
    assert text.hosts_in("see \u0007evil.example.com now")["hosts"] == []


def test_a_bidi_override_does_not_produce_a_name():
    assert text.hosts_in("see ‮evil.example.com now")["hosts"] == []


# --- the body is not kept ------------------------------------------------


def test_the_body_is_never_part_of_the_result():
    found = text.extract(ADVISORY)
    assert "message_body" in found["minimised"]
    for value in found.values():
        assert "customers of Laxmi Sunrise Bank" not in str(value)


def test_the_length_is_kept_but_not_the_words():
    found = text.extract("a" * 500)
    assert found["length"] == 500


# --- bounds ---------------------------------------------------------------


def test_a_very_long_text_is_truncated_rather_than_refused():
    body = " ".join(f"host{i}.example.com" for i in range(5000))
    found = text.hosts_in(body)
    assert 0 < len(found["hosts"]) <= text.MAX_HOSTS


def test_empty_input_yields_an_empty_result():
    for value in ("", None):
        found = text.extract(value)
        assert found["hosts"] == []
        assert found["defanged"] is False


def test_the_summary_counts_correctly():
    found = text.extract("one host at a.example.com")
    assert "1 hostname" in text.summarise(found)
    assert text.summarise(text.extract("nothing here")) == "nothing extractable"


def test_a_refusal_is_counted_and_explained():
    """Normalisation drops a BIDI override, so the check precedes it."""
    found = text.hosts_in("see ‮evil.example.com now")
    assert found["hosts"] == []
    assert found["refused"] == 1
    assert any("1 name was refused" in trick for trick in found["tricks"])


def test_a_character_that_cannot_appear_in_a_name_is_refused():
    """What was registered is not what the text reads as, so assert nothing."""
    found = text.hosts_in("see evil​.example.com now")
    assert found["hosts"] == []
    assert found["refused"] == 1
    assert any("cannot appear" in trick for trick in found["tricks"])


def test_a_character_idna_ignores_is_kept_and_recorded():
    """A soft hyphen maps to nothing, so the name does resolve without it."""
    found = text.hosts_in("see ev­il.example.com now")
    assert found["hosts"] == ["evil.example.com"]
    assert found["refused"] == 0
    assert any("IDNA ignores" in trick for trick in found["tricks"])


# --- bugs found by auditing stage 9 --------------------------------------


def test_an_address_is_an_address_whether_or_not_it_had_a_scheme():
    """http://45.79.222.138/login was filed as a hostname."""
    for body in ("see http://45.79.222.138/login", "see 45.79.222.138 now",
                 "see hxxp://45[.]79[.]222[.]138/x"):
        found = text.hosts_in(body)
        assert found["addresses"] == ["45.79.222.138"], body
        assert found["hosts"] == [], body


def test_a_hostname_is_still_a_hostname():
    found = text.hosts_in("see http://a.example.com/login")
    assert found["hosts"] == ["a.example.com"]
    assert found["addresses"] == []


def test_a_form_one_institution_claims_is_attributed():
    found = text.mentions("Nabil customers", {"nabil": ["asset-1"]})
    assert found[0]["ambiguous"] is False
    assert found[0]["asset"] == "asset-1"


def test_a_form_two_institutions_claim_is_not_attributed_to_either():
    """Laxmi belongs to both Laxmi Sunrise Bank and Laxmi Laghubitta, and this
    project holds one indicator aimed at each."""
    found = text.mentions("Laxmi customers", {"laxmi": ["bank-1", "mfi-1"]})
    assert found[0]["ambiguous"] is True
    assert found[0]["asset"] == ""
    assert sorted(found[0]["assets"]) == ["bank-1", "mfi-1"]


def test_a_single_asset_id_is_still_accepted():
    found = text.mentions("Nabil customers", {"nabil": "asset-1"})
    assert found[0]["asset"] == "asset-1"
    assert found[0]["ambiguous"] is False
