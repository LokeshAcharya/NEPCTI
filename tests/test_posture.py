"""Posture tests. The parsers are pure functions, so they are tested directly,
and the lookups are tested against a fake resolver so no test touches DNS."""

import json
from pathlib import Path

import pytest

from nepcti import config as config_module, dnsq, ingest, posture, store

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()


class FakeResolver:
    """Answers from a dictionary. Nothing leaves the machine."""

    usable = True

    def __init__(self, records=None, status_for=None):
        self.records = records or {}
        self.status_for = status_for or {}
        self.asked = []

    def _answer(self, name, rtype):
        self.asked.append((name, rtype))
        status = self.status_for.get(name)
        if status:
            return dnsq.Answer(name, rtype, status, detail="fake")
        values = self.records.get(name)
        if values is None:
            return dnsq.Answer(name, rtype, dnsq.NO_RECORD)
        return dnsq.Answer(name, rtype, dnsq.OK, records=list(values))

    def txt(self, name):
        return self._answer(name, "TXT")

    def mx(self, name):
        return self._answer(name, "MX")

    def addresses(self, name):
        return self._answer(name, "A")


# --- SPF parsing ------------------------------------------------------------

def test_spf_hardfail():
    result = posture.parse_spf(["v=spf1 include:_spf.google.com -all"])
    assert result["present"]
    assert result["policy"] == "hardfail"
    assert result["problems"] == []
    assert result["lookups"] == 1


def test_spf_softfail_is_recorded_without_being_called_a_problem():
    result = posture.parse_spf(["v=spf1 mx ~all"])
    assert result["policy"] == "softfail"
    assert result["problems"] == []


def test_spf_pass_all_is_worse_than_nothing():
    result = posture.parse_spf(["v=spf1 +all"])
    assert result["policy"] == "pass_all"
    assert any("anywhere" in problem for problem in result["problems"])


def test_spf_without_an_all_mechanism_decides_nothing():
    result = posture.parse_spf(["v=spf1 include:example.org"])
    assert result["policy"] == "none"
    assert any("decides nothing" in problem for problem in result["problems"])


def test_two_spf_records_are_invalid():
    result = posture.parse_spf(["v=spf1 -all", "v=spf1 ~all"])
    assert any("invalid" in problem for problem in result["problems"])


def test_spf_lookup_limit_is_reported():
    record = "v=spf1 " + " ".join(f"include:host{i}.example" for i in range(12)) + " -all"
    result = posture.parse_spf([record])
    assert result["lookups"] == 12
    assert any("limit" in problem for problem in result["problems"])


def test_unrelated_txt_records_are_ignored():
    result = posture.parse_spf(["google-site-verification=abc", "some other text"])
    assert result["present"] is False


# --- DMARC parsing ----------------------------------------------------------

def test_dmarc_reject_with_reporting_is_clean():
    result = posture.parse_dmarc(["v=DMARC1; p=reject; rua=mailto:dmarc@example.org"])
    assert result["present"]
    assert result["policy"] == "reject"
    assert result["problems"] == []


def test_dmarc_none_is_named_as_monitoring_not_protection():
    result = posture.parse_dmarc(["v=DMARC1; p=none; rua=mailto:x@example.org"])
    assert result["policy"] == "none"
    assert any("monitoring setting" in problem for problem in result["problems"])


def test_a_missing_dmarc_record_says_what_that_means():
    result = posture.parse_dmarc([])
    assert result["present"] is False
    assert any("cannot be rejected" in problem for problem in result["problems"])


def test_dmarc_without_reporting_is_flagged():
    result = posture.parse_dmarc(["v=DMARC1; p=reject"])
    assert any("no rua" in problem for problem in result["problems"])


def test_partial_pct_is_flagged():
    result = posture.parse_dmarc([
        "v=DMARC1; p=reject; pct=20; rua=mailto:x@example.org"
    ])
    assert result["pct"] == "20"
    assert any("20%" in problem for problem in result["problems"])


def test_subdomain_policy_none_under_a_reject_policy_is_flagged():
    result = posture.parse_dmarc([
        "v=DMARC1; p=reject; sp=none; rua=mailto:x@example.org"
    ])
    assert any("subdomains" in problem for problem in result["problems"])


# --- the headline judgement -------------------------------------------------

@pytest.mark.parametrize("record,expected", [
    (["v=DMARC1; p=reject; rua=mailto:x@e.org"], posture.NOT_SPOOFABLE),
    (["v=DMARC1; p=quarantine; rua=mailto:x@e.org"], posture.PARTLY_SPOOFABLE),
    (["v=DMARC1; p=reject; pct=50; rua=mailto:x@e.org"], posture.PARTLY_SPOOFABLE),
    (["v=DMARC1; p=none; rua=mailto:x@e.org"], posture.DIRECTLY_SPOOFABLE),
    ([], posture.DIRECTLY_SPOOFABLE),
])
def test_spoofability(record, expected):
    spf = posture.parse_spf(["v=spf1 -all"])
    dmarc = posture.parse_dmarc(record)
    assert posture.spoofability(spf, dmarc, complete=True) == expected


def test_an_incomplete_lookup_is_unknown_not_spoofable():
    """A timeout is not evidence that a record is absent."""
    spf = posture.parse_spf([])
    dmarc = posture.parse_dmarc([])
    assert posture.spoofability(spf, dmarc, complete=False) == posture.UNKNOWN


# --- one domain -------------------------------------------------------------

def test_audit_reads_the_right_names():
    resolver = FakeResolver({
        "bank.example": ["v=spf1 -all"],
        "_dmarc.bank.example": ["v=DMARC1; p=reject; rua=mailto:x@bank.example"],
        "default._domainkey.bank.example": ["v=DKIM1; k=rsa; p=MIIB"],
    })
    row = posture.audit_domain(resolver, "bank.example", "CB01", "commercial_bank")
    asked = {name for name, _ in resolver.asked}
    assert "bank.example" in asked
    assert "_dmarc.bank.example" in asked
    assert "_mta-sts.bank.example" in asked
    assert row["spf_policy"] == "hardfail"
    assert row["dmarc_policy"] == "reject"
    assert row["dkim_selectors"] == "default"
    assert row["spoofable"] == posture.NOT_SPOOFABLE
    assert row["lookups_complete"] == 1


def test_a_domain_with_nothing_published_is_directly_spoofable():
    resolver = FakeResolver({})
    row = posture.audit_domain(resolver, "bank.example", check_dkim=False)
    assert row["spf_present"] == 0
    assert row["dmarc_present"] == 0
    assert row["spoofable"] == posture.DIRECTLY_SPOOFABLE


def test_a_timed_out_lookup_is_not_reported_as_a_missing_record():
    resolver = FakeResolver({}, status_for={"_dmarc.bank.example": dnsq.TIMEOUT})
    row = posture.audit_domain(resolver, "bank.example", check_dkim=False)
    assert row["lookups_complete"] == 0
    assert row["spoofable"] == posture.UNKNOWN
    assert "timeout" in row["notes"]


def test_not_finding_dkim_says_so_in_plain_words():
    resolver = FakeResolver({"bank.example": ["v=spf1 -all"]})
    row = posture.audit_domain(resolver, "bank.example")
    assert row["dkim_selectors"] == ""
    assert "not evidence that DKIM is absent" in row["notes"]


def test_an_invalid_domain_is_refused():
    from nepcti import safety
    with pytest.raises(safety.UnsafeValue):
        posture.audit_domain(FakeResolver({}), "bank.example\ninjected")


# --- storage and the sector table ------------------------------------------

@pytest.fixture
def db(tmp_path):
    if not (RESEARCH / "misp_out").exists():
        pytest.skip(f"research data not found at {RESEARCH}")
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp_path / "nepcti.db")
    payload["out_dir"] = str(tmp_path / "out")
    config_path = tmp_path / "nepcti.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")
    cfg = config_module.load(config_path)
    conn = store.init_db(cfg.db_path)
    ingest.ingest_all(conn, cfg.research_dir)
    posture.init_schema(conn)
    return conn


def test_audit_all_covers_the_protected_domains_and_groups_by_sector(db):
    resolver = FakeResolver({})
    counts = posture.audit_all(db, resolver, limit=12, check_dkim=False)
    assert counts["checked"] == 12
    assert counts["spoofable"] == 12
    sectors = posture.by_sector(db)
    assert sectors
    assert sum(row["domains"] for row in sectors) == 12
    assert all(row["sector"] for row in sectors)


def test_results_are_stored_and_can_be_reported_without_dns(db):
    resolver = FakeResolver({})
    posture.audit_all(db, resolver, limit=3, check_dkim=False)
    rows = posture.listing(db, spoofable=posture.DIRECTLY_SPOOFABLE)
    assert len(rows) == 3
    assert all(row["checked_at"] for row in rows)


def test_no_dns_is_used_by_the_parsers(monkeypatch):
    """The parsing half of this module must not touch the network."""
    import socket

    def refuse(*args, **kwargs):
        raise AssertionError("posture parsing tried to use the network")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    assert posture.parse_spf(["v=spf1 -all"])["policy"] == "hardfail"
    assert posture.parse_dmarc(["v=DMARC1; p=reject"])["policy"] == "reject"


# --- the resolver wrapper ---------------------------------------------------

def test_an_empty_answer_distinguishes_its_causes():
    assert dnsq.Answer("x", "TXT", dnsq.NO_RECORD).conclusive is True
    assert dnsq.Answer("x", "TXT", dnsq.NO_DOMAIN).conclusive is True
    assert dnsq.Answer("x", "TXT", dnsq.TIMEOUT).conclusive is False
    assert dnsq.Answer("x", "TXT", dnsq.ERROR).conclusive is False
    assert dnsq.Answer("x", "TXT", dnsq.UNAVAILABLE).conclusive is False


def test_the_resolver_refuses_a_name_it_cannot_use():
    resolver = dnsq.Resolver()
    if not resolver.usable:
        pytest.skip("dnspython not installed")
    assert resolver.query("", "TXT").status == dnsq.ERROR
    assert resolver.query("x" * 300, "TXT").status == dnsq.ERROR
