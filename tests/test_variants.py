from nepcti import safety, variants


def hosts_for(domain, **kwargs):
    return {v.host for v in variants.generate(domain, **kwargs)}


def by_algorithm(domain, algorithm, **kwargs):
    return {v.host for v in variants.generate(domain, **kwargs) if v.algorithm == algorithm}


def test_the_connectipss_typo_is_generated():
    """The brand typo from the one indicator the automated arm missed.

    connectipss-sample.dpdns.org was a doubled character on connectips. crt.sh matches
    whole tokens, so no keyword search could reach it. PS04's real domain is
    connectips.com, and the generator must produce the doubled-letter form.
    """
    assert "connectipss.com" in by_algorithm("connectips.com", "repetition")


def test_known_limit_typo_plus_platform_suffix_is_not_enumerated():
    """The full observed host is Phase 3's job, not the generator's.

    connectipss-sample.dpdns.org is a typo of the brand placed on a dynamic DNS
    service. Crossing every owner edit with every platform suffix would
    multiply the space, and platform wildcards make DNS existence checks
    useless there anyway, so it is caught by the rule "owner label is close to a
    protected brand and the suffix is a known platform" instead.
    """
    produced = hosts_for("connectips.com")
    assert "connectipss-sample.dpdns.org" not in produced
    assert "connectipss.com" in produced


def test_doubling_works_at_every_position():
    produced = by_algorithm("esewa.com", "repetition")
    assert "eesewa.com" in produced
    assert "esewaa.com" in produced


def test_every_generated_name_is_a_canonical_hostname():
    for domain in ("nabilbank.com", "nepalbank.com.np", "connectips.com.np"):
        for host in hosts_for(domain, lure_terms=("kyc", "login")):
            assert safety.is_valid_hostname(host), host


def test_the_base_domain_is_never_generated():
    for domain in ("nabilbank.com", "nepalbank.com.np"):
        assert domain not in hosts_for(domain)


def test_homoglyph_variants_are_cross_script_and_stored_as_punycode():
    produced = by_algorithm("nabilbank.com", "homoglyph")
    assert produced
    assert all(host.startswith("xn--") for host in produced)
    assert all(safety.is_valid_hostname(host) for host in produced)


def test_digit_swap_is_separate_from_homoglyph_and_stays_ascii():
    produced = by_algorithm("nabilbank.com", "digit_swap")
    assert "nabi1bank.com" in produced
    assert all(host.isascii() for host in produced)
    assert not any(host.startswith("xn--") for host in produced)


def test_tld_swap_keeps_the_owner_label():
    produced = by_algorithm("nabilbank.com", "tld_swap")
    assert "nabilbank.xyz" in produced
    assert "nabilbank.com.np" in produced
    assert "nabilbank.com" not in produced


def test_combosquat_uses_lure_terms_both_ways():
    produced = by_algorithm("nabilbank.com", "combosquat", lure_terms=("kyc",))
    assert "nabilbank-kyc.com" in produced
    assert "kyc-nabilbank.com" in produced
    assert "nabilbankkyc.com" in produced


def test_combosquat_never_creates_a_subdomain_of_the_real_domain():
    """kyc.nabilbank.com belongs to the bank, so it must never be generated."""
    produced = hosts_for("nabilbank.com", lure_terms=("kyc", "login", "verify"))
    for host in produced:
        assert not host.endswith(".nabilbank.com")


def test_dots_become_hyphens():
    produced = by_algorithm("nepalbank.com.np", "dot_to_hyphen")
    assert "nepalbank-com-np.com" in produced


def test_hyphenation_adds_hyphens():
    assert "nabil-bank.com" in by_algorithm("nabilbank.com", "hyphenation")


def test_hyphen_removal_happens_even_if_another_algorithm_claims_it():
    """A name is attributed to the first algorithm that reaches it.

    Deleting the hyphen from nabil-bank is both an omission and a
    de-hyphenation, so the host must be present even though the algorithm
    label may be either one.
    """
    assert "nabilbank" in set(variants._hyphenation("nabil-bank"))
    assert "nabilbank.com" in hosts_for("nabil-bank.com")


def test_generation_respects_the_cap():
    produced = hosts_for("nabilbank.com", max_variants=50)
    assert len(produced) <= 50


def test_cheap_algorithms_run_before_expensive_ones():
    """A low cap must still include the high-value cases."""
    capped = {
        v.algorithm for v in variants.generate("connectips.com.np", max_variants=200)
    }
    assert "tld_swap" in capped
    assert "repetition" in capped
    assert "insertion" not in capped


def test_generation_is_deterministic():
    first = [v.host for v in variants.generate("nabilbank.com", max_variants=300)]
    second = [v.host for v in variants.generate("nabilbank.com", max_variants=300)]
    assert first == second


def test_no_duplicates_within_one_run():
    produced = [v.host for v in variants.generate("nabilbank.com", max_variants=500)]
    assert len(produced) == len(set(produced))
