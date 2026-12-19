from nepcti import normalize

OFFICIAL = "nabilbank.com"        # CB03 in nepal_targets.csv
OFFICIAL_NP = "nepalbank.com.np"  # CB01

# Trick characters are built from their codepoints so the source stays readable.
CYRILLIC_A = chr(0x0430)
CYRILLIC_E = chr(0x0435)
CYRILLIC_S = chr(0x0455)
CYRILLIC_W = chr(0x051D)
ZERO_WIDTH_SPACE = chr(0x200B)
IDEOGRAPHIC_DOT = chr(0x3002)


def codes(value, **kwargs):
    return normalize.analyze(value, **kwargs).codes()


def test_plain_official_domain_is_clean():
    result = normalize.analyze(OFFICIAL)
    assert result.host == OFFICIAL
    assert result.registrable == OFFICIAL
    assert result.suffix == "com"
    assert result.platform == ""
    assert result.skeleton == OFFICIAL
    assert result.flags == []


def test_nepali_second_level_suffix():
    result = normalize.analyze(OFFICIAL_NP)
    assert result.suffix == "com.np"
    assert result.registrable == OFFICIAL_NP
    assert result.flags == []


def test_cyrillic_lookalike_is_caught_and_folds_to_the_official_name():
    host = "n" + CYRILLIC_A + "bilbank.com"
    result = normalize.analyze(host)
    assert "MIXED_SCRIPT" in result.codes()
    assert "CONFUSABLE_CHAR" in result.codes()
    assert "NON_ASCII" in result.codes()
    assert result.skeleton == OFFICIAL
    assert result.host_ascii.startswith("xn--")


def test_punycode_is_decoded_and_still_folds():
    puny = normalize.analyze("n" + CYRILLIC_A + "bilbank.com").host_ascii
    result = normalize.analyze(puny)
    assert "PUNYCODE" in result.codes()
    assert result.skeleton == OFFICIAL


def test_whole_script_confusable():
    # esewa written entirely in Cyrillic
    host = CYRILLIC_E + CYRILLIC_S + CYRILLIC_E + CYRILLIC_W + CYRILLIC_A + ".com"
    result = normalize.analyze(host)
    assert "WHOLE_SCRIPT_CONFUSABLE" in result.codes()
    assert "MIXED_SCRIPT" not in result.codes()
    assert result.skeleton == "esewa.com"


def test_an_idna_disallowed_character_is_reported_as_unresolvable():
    result = normalize.analyze("nabil" + ZERO_WIDTH_SPACE + "bank.com")
    assert "NAME_NOT_RESOLVABLE" in result.codes()
    assert result.host == OFFICIAL


def test_non_standard_dot_is_treated_as_a_separator():
    result = normalize.analyze("nabilbank" + IDEOGRAPHIC_DOT + "com")
    assert "ALT_LABEL_SEPARATOR" in result.codes()
    assert result.host == OFFICIAL


def test_userinfo_trick_reports_the_real_host():
    result = normalize.analyze("http://nabilbank.com@evil-site.com/login")
    assert "URL_USERINFO" in result.codes()
    assert result.host == "evil-site.com"
    assert result.userinfo == OFFICIAL


def test_digit_for_letter_folds_to_the_official_name():
    result = normalize.analyze("nabi1bank.com")
    assert "DIGIT_FOR_LETTER" in result.codes()
    assert result.skeleton == OFFICIAL


def test_skeleton_is_stable_for_several_tricks_at_once():
    host = "n" + CYRILLIC_A + "bi1bank.c0m"
    assert normalize.analyze(host).skeleton == OFFICIAL


def test_platform_suffix_keeps_the_full_hostname():
    result = normalize.analyze("laxmisunrise-nid-sample.vercel.app")
    assert "PLATFORM_SUFFIX" in result.codes()
    assert result.platform == "vercel.app"
    assert result.registrable == "laxmisunrise-nid-sample.vercel.app"


def test_dynamic_dns_host_from_the_manual_baseline():
    result = normalize.analyze("connectipss-sample.dpdns.org")
    assert result.platform == "dpdns.org"
    assert result.registrable == "connectipss-sample.dpdns.org"
    assert result.skeleton == "connectipss-sample.dpdns.org"


def test_official_domain_used_as_a_prefix_of_another_domain():
    result = normalize.analyze("nabilbank.com.secure-login.xyz")
    assert result.registrable == "secure-login.xyz"
    assert result.suffix == "xyz"
    assert result.registrable != OFFICIAL
    assert result.host.startswith(OFFICIAL)


def test_brand_gtld_in_the_target_list_is_recognised():
    result = normalize.analyze("nsbl.statebank")
    assert result.suffix == "statebank"
    assert result.registrable == "nsbl.statebank"
    assert "UNKNOWN_SUFFIX" not in result.codes()


def test_unrecognised_suffix_is_reported_rather_than_assumed():
    result = normalize.analyze("nabilbank.invalidsuffixxx")
    assert "UNKNOWN_SUFFIX" in result.codes()


def test_label_and_length_limits_are_reported():
    assert "MANY_LABELS" in codes("a.b.c.d.nabilbank.com")
    assert "LONG_HOST" in codes("nabilbank-kyc-update.com", max_host_len=10)


def test_raw_ip_host():
    result = normalize.analyze("http://45.79.222.138/login")
    assert result.is_ip
    assert "HOST_IS_IP" in result.codes()


def test_percent_encoded_host_is_decoded():
    result = normalize.analyze("http://nabilbank%2ecom/")
    assert "PERCENT_ENCODED_HOST" in result.codes()
    assert result.host == OFFICIAL


def test_trailing_dot_and_double_hyphen():
    assert "TRAILING_DOT" in codes("nabilbank.com.")
    assert "DOUBLE_HYPHEN" in codes("nabil--bank.com")


def test_empty_input():
    assert "EMPTY_INPUT" in codes("")


def test_control_characters_are_reported_not_silently_removed():
    """urlsplit strips newlines and tabs, which would hide an injection attempt."""
    for value in ("evil.com\ninjected", "evil.com\rx", "evil.com\tx"):
        result = normalize.analyze(value)
        assert "CONTROL_CHAR" in result.codes(), value
