"""The asset register: what a bank declares it is protecting."""

import csv
import pytest

from nepcti import assets, store

USER = "analyst"


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


# --- canonical form -------------------------------------------------------


def test_a_domain_is_lowercased_and_stripped_of_a_trailing_dot(db):
    row = assets.add(db, "domain", "  NabilBank.Com.NP.  ", actor=USER)
    assert row["canonical"] == "nabilbank.com.np"


def test_an_internationalised_domain_is_stored_as_ascii(db):
    row = assets.add(db, "domain", "bücher.de", actor=USER)
    assert row["canonical"].startswith("xn--")


def test_a_brand_is_folded_so_case_and_spacing_do_not_split_it(db):
    first = assets.add(db, "brand", "Nabil  Bank", actor=USER)
    second = assets.add(db, "brand", "nabil bank", actor=USER)
    assert first["id"] == second["id"]
    assert len(assets.listing(db, "brand")) == 1


def test_a_netblock_is_normalised_to_its_network_address(db):
    row = assets.add(db, "netblock", "103.71.243.4/24", actor=USER)
    assert row["canonical"] == "103.71.243.0/24"


def test_a_package_id_must_look_like_reverse_dns(db):
    assets.add(db, "app", "com.nabilbank.mobile", actor=USER)
    for bad in ("nabilbank", "com..mobile", "com.9lives.app", "com.a b.c"):
        with pytest.raises(assets.AssetError):
            assets.add(db, "app", bad, actor=USER)


# --- refusing bad input ---------------------------------------------------


def test_an_unknown_type_is_refused(db):
    with pytest.raises(assets.AssetError):
        assets.add(db, "spaceship", "anything", actor=USER)


def test_a_hostile_hostname_is_refused_not_repaired(db):
    hostile = ("not a host", "-leading.com", "a..b.com", "x" * 300 + ".com",
               "nabil bank.com", "user@nabilbank.com", "nabilbank.com:8080",
               "nabilbank.com/login", "nabilbank.com?q=1", ".leading.com")
    for bad in hostile:
        try:
            stored = assets.canonicalise("domain", bad)
        except assets.AssetError:
            continue
        raise AssertionError(f"{bad!r} was accepted and became {stored!r}")


def test_a_pasted_url_is_accepted_but_only_a_bare_one(db):
    row = assets.add(db, "domain", "https://nabilbank.com/", actor=USER)
    assert row["canonical"] == "nabilbank.com"
    with pytest.raises(assets.AssetError):
        assets.add(db, "domain", "https://nabilbank.com/login", actor=USER)


def test_control_characters_are_removed_before_storage(db):
    row = assets.add(db, "brand", "Nabil​Bank\u0007", actor=USER)
    assert "\u0007" not in row["canonical"] and "​" not in row["canonical"]
    assert "\u0007" not in row["value"]


def test_criticality_outside_one_to_three_is_refused(db):
    for bad in (0, 4, -1, "high", None):
        with pytest.raises(assets.AssetError):
            assets.add(db, "brand", f"brand{bad}", actor=USER, criticality=bad)


def test_an_unknown_sector_is_refused(db):
    with pytest.raises(assets.AssetError):
        assets.add(db, "brand", "Some Bank", actor=USER, sector="galactic")


def test_a_parent_that_does_not_exist_is_refused(db):
    with pytest.raises(assets.AssetError):
        assets.add(db, "domain", "a.com", actor=USER, parent_id="brand-deadbeef")


# --- behaviour ------------------------------------------------------------


def test_adding_the_same_asset_twice_updates_rather_than_duplicates(db):
    first = assets.add(db, "domain", "nabilbank.com", actor=USER, criticality=3)
    second = assets.add(db, "domain", "NABILBANK.COM", actor=USER, criticality=1)
    assert first["id"] == second["id"]
    assert second["criticality"] == 1
    assert len(assets.listing(db, "domain")) == 1


def test_retiring_keeps_the_row_and_hides_it_from_the_listing(db):
    row = assets.add(db, "domain", "old.com", actor=USER)
    assert assets.retire(db, row["id"], actor=USER, reason="sold")
    assert assets.listing(db, "domain") == []
    assert len(assets.listing(db, "domain", include_retired=True)) == 1
    assert assets.get(db, row["id"])["retired_at"]


def test_re_adding_a_retired_asset_brings_it_back(db):
    row = assets.add(db, "domain", "back.com", actor=USER)
    assets.retire(db, row["id"], actor=USER, reason="mistake")
    again = assets.add(db, "domain", "back.com", actor=USER)
    assert again["id"] == row["id"]
    assert again["retired_at"] is None


def test_every_change_is_written_to_the_audit_log(db):
    row = assets.add(db, "brand", "Nabil Bank", actor=USER)
    assets.retire(db, row["id"], actor=USER, reason="test")
    actions = [r["action"] for r in db.execute(
        "SELECT action FROM audit WHERE action LIKE 'asset_%'").fetchall()]
    assert "asset_add" in actions and "asset_retire" in actions


def test_retiring_an_unknown_asset_reports_failure_rather_than_raising(db):
    assert assets.retire(db, "brand-nope", actor=USER, reason="x") is False


# --- CSV ------------------------------------------------------------------


def _write(path, rows, headers=("type", "value")):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(headers)
        writer.writerows(rows)
    return path


def test_a_csv_import_loads_every_row(db, tmp_path):
    path = _write(tmp_path / "a.csv", [
        ("domain", "nabilbank.com"), ("brand", "Nabil Bank"),
        ("app", "com.nabilbank.mobile"),
    ])
    report = assets.import_csv(db, path, actor=USER)
    assert report["added"] == 3
    assert len(assets.listing(db)) == 3


def test_a_csv_with_one_bad_row_imports_nothing(db, tmp_path):
    path = _write(tmp_path / "b.csv", [
        ("domain", "good.com"), ("domain", "not a host"), ("brand", "Fine"),
    ])
    with pytest.raises(assets.AssetError):
        assets.import_csv(db, path, actor=USER)
    assert assets.listing(db) == [], "a failed import must leave nothing behind"


def test_a_csv_without_the_needed_columns_is_refused(db, tmp_path):
    path = _write(tmp_path / "c.csv", [("x",)], headers=("something",))
    with pytest.raises(assets.AssetError):
        assets.import_csv(db, path, actor=USER)


def test_a_value_that_a_spreadsheet_would_run_is_neutralised():
    for payload in ("=cmd|' /c calc'!A1", "+1+1", "-2+3", "@SUM(A1)"):
        assert assets.csv_safe(payload).startswith("'")
    assert assets.csv_safe("nabilbank.com") == "nabilbank.com"


def test_the_importer_refuses_a_file_that_is_too_large(db, tmp_path):
    rows = [("brand", f"brand number {n}") for n in range(assets.MAX_IMPORT_ROWS + 5)]
    path = _write(tmp_path / "d.csv", rows)
    with pytest.raises(assets.AssetError):
        assets.import_csv(db, path, actor=USER)


# --- entity resolution ------------------------------------------------------


def forms_for(conn, pairs):
    for asset_type, value in pairs:
        assets.add(conn, asset_type, value, actor="t")
    return assets.surface_forms(conn)


def test_a_brand_is_findable_by_its_full_name_and_its_distinctive_words(db):
    forms = forms_for(db, [("brand", "Laxmi Sunrise Bank Ltd.")])
    assert "laxmi sunrise bank ltd" in forms
    assert "laxmi" in forms
    assert "sunrise" in forms
    # Run together, which is how a brand appears inside a hostname.
    assert "laxmisunrise" in forms


def test_a_generic_word_identifies_nobody(db):
    forms = forms_for(db, [("brand", "Nepal Bank Limited")])
    for generic in ("bank", "nepal", "limited", "the"):
        assert generic not in forms, generic


def test_punctuation_does_not_become_part_of_a_form(db):
    """A brand written "... (Nepal)" produced the form "(nepal"."""
    forms = forms_for(db, [("brand", "Example Finance (Nepal) Ltd.")])
    assert not [form for form in forms if not form[0].isalnum()]
    assert "ltd" not in forms and "ltd." not in forms


def test_a_domain_contributes_its_label(db):
    forms = forms_for(db, [("domain", "siddharthabank.com")])
    assert "siddharthabank" in forms


def test_a_form_too_short_to_identify_anything_is_dropped(db):
    forms = forms_for(db, [("brand", "AB Bank")])
    assert "ab" not in forms


def test_every_form_resolves_to_a_real_institution(db):
    asset = assets.add(db, "brand", "Sunrise Microfinance", actor="t")
    forms = assets.surface_forms(db)
    assert forms["sunrise"] == [asset["id"]]


def test_a_retired_asset_is_left_out_unless_asked_for(db):
    asset = assets.add(db, "brand", "Retired Example Brand", actor="t")
    assets.retire(db, asset["id"], actor="t", reason="merged")
    assert "example" not in assets.surface_forms(db)
    assert "example" in assets.surface_forms(db, include_retired=True)


def test_an_institutions_own_rows_do_not_collide_with_each_other(db):
    """A brand, its keywords and its domains are one institution, not three."""
    brand = assets.add(db, "brand", "Suryodaya Womi Laghubitta", actor="t")
    assets.add(db, "product", "suryodaya", actor="t", parent_id=brand["id"])
    assets.add(db, "domain", "suryodaya.com.np", actor="t",
               parent_id=brand["id"])
    assert assets.ambiguous_forms(db) == {}
    assert assets.surface_forms(db)["suryodaya"] == [brand["id"]]


def test_a_word_two_institutions_share_is_reported_as_shared(db):
    """In Nepal this is not an edge case: a bank and a microfinance body
    of the same name share their distinctive word."""
    bank = assets.add(db, "brand", "Himalayan Bank Ltd.", actor="t")
    mfi = assets.add(db, "brand", "Himalayan Laghubitta Bittiya Sanstha Ltd.",
                     actor="t")
    shared = assets.surface_forms(db)["himalayan"]
    assert sorted(shared) == sorted([bank["id"], mfi["id"]])
    assert "himalayan" in assets.ambiguous_forms(db)


def test_an_ambiguous_form_names_the_claimants(db):
    assets.add(db, "brand", "Himalayan Bank Ltd.", actor="t")
    assets.add(db, "brand", "Himalayan Laghubitta Ltd.", actor="t")
    owners = assets.ambiguous_forms(db)["himalayan"]
    assert len(owners) == 2
    assert any("Bank" in name for name in owners)
    assert any("Laghubitta" in name for name in owners)
