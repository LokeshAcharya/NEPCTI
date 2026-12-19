"""The connector contract, and the distinction between nothing and not knowing."""

import pytest

from nepcti import connect
from nepcti.connect import base, registry


class FakeSource(base.Connector):
    """A connector whose answers and health are set by the test."""
    id = "fake"
    name = "Fake"
    kind = "feed"
    supports = frozenset({"domain", "keyword"})
    produces = frozenset({"hostname"})
    requires = {"credentials": ["token"]}
    rate = {"per_minute": 6000}

    def __init__(self, settings=None, hits=None, status=base.UP):
        super().__init__(settings)
        self.hits = hits if hits is not None else []
        self.forced = status
        self.health_calls = 0

    def health(self):
        self.health_calls += 1
        if not self.configured():
            return base.Health(base.NEEDS_CREDENTIALS, "no token")
        return base.Health(self.forced, "forced by the test")

    def search(self, selector, window=None, budget=None):
        if not self.accepts(selector.type):
            return base.Result(base.FAILED, detail="wrong selector type")
        if self.hits:
            return base.Result(base.OK, [
                base.Observation(type="hostname", value=h, connector=self.id)
                for h in self.hits
            ])
        health = self.cached_health()
        if health.trusts_empty:
            return base.Result(base.EMPTY_VERIFIED)
        return base.Result(base.EMPTY_UNVERIFIED, detail=health.detail)


# --- the contract ---------------------------------------------------------


def test_a_selector_of_an_unknown_type_is_refused():
    with pytest.raises(ValueError):
        base.Selector("telepathy", "x")


def test_an_observation_of_an_unknown_type_is_refused():
    with pytest.raises(ValueError):
        base.Observation(type="vibes", value="x")


def test_an_observation_always_carries_a_timestamp():
    assert base.Observation(type="hostname", value="a.com").observed_at


def test_a_result_with_an_unknown_status_is_refused():
    with pytest.raises(ValueError):
        base.Result("probably")


# --- nothing versus not knowing -------------------------------------------


def test_only_a_healthy_source_may_report_a_verified_empty():
    up = FakeSource({"token": "x"}, hits=[], status=base.UP)
    assert up.search(base.Selector("domain", "a.com")).status == base.EMPTY_VERIFIED

    down = FakeSource({"token": "x"}, hits=[], status=base.DOWN)
    result = down.search(base.Selector("domain", "a.com"))
    assert result.status == base.EMPTY_UNVERIFIED, (
        "a source that cannot prove it is answering must not claim a real zero"
    )


def test_an_unknown_health_does_not_trust_an_empty():
    for status in (base.UNKNOWN, base.DOWN, base.NEEDS_CREDENTIALS):
        assert base.Health(status).trusts_empty is False
    assert base.Health(base.UP).trusts_empty is True


def test_health_is_checked_once_per_window_not_once_per_query():
    source = FakeSource({"token": "x"}, hits=[], status=base.UP)
    for _ in range(5):
        source.search(base.Selector("domain", "a.com"))
    assert source.health_calls == 1, "a slow canary must not run on every query"


def test_forcing_a_health_check_bypasses_the_cache():
    source = FakeSource({"token": "x"}, status=base.UP)
    source.cached_health()
    source.cached_health(force=True)
    assert source.health_calls == 2


# --- configuration --------------------------------------------------------


def test_a_connector_without_its_credentials_is_not_configured():
    assert FakeSource({}).configured() is False
    assert FakeSource({"token": "x"}).configured() is True


def test_an_unconfigured_connector_says_what_is_missing():
    health = FakeSource({}).health()
    assert health.status == base.NEEDS_CREDENTIALS
    assert health.trusts_empty is False


def test_a_connector_refuses_a_selector_type_it_does_not_take():
    source = FakeSource({"token": "x"})
    assert source.search(base.Selector("package", "com.a.b")).status == base.FAILED


# --- the registry ---------------------------------------------------------


def test_the_shipped_connectors_are_registered():
    ids = set(connect.available())
    assert {"dns", "crtsh"} <= ids


def test_the_registry_lists_only_configured_connectors_for_coverage():
    accepts = connect.accepts_map()
    assert accepts["dns"] == {"domain"}
    assert accepts["crtsh"] == {"domain", "keyword"}


def test_a_connector_claiming_an_unknown_selector_type_cannot_register():
    with pytest.raises(ValueError, match="unknown selector types"):
        @registry.register
        class Bad(base.Connector):
            id = "bad-selector"
            supports = frozenset({"telepathy"})


def test_a_connector_claiming_an_unknown_observation_type_cannot_register():
    with pytest.raises(ValueError, match="unknown observation types"):
        @registry.register
        class Bad(base.Connector):
            id = "bad-observation"
            supports = frozenset({"domain"})
            produces = frozenset({"vibes"})


def test_two_connectors_cannot_share_an_id():
    with pytest.raises(ValueError, match="two connectors claim"):
        @registry.register
        class Clash(base.Connector):
            id = "dns"
            supports = frozenset({"domain"})


def test_an_unknown_connector_id_returns_nothing():
    assert connect.get("no-such-source") is None


def test_every_registered_connector_describes_itself_completely():
    for row in connect.describe_all():
        assert row["id"] and row["name"] and row["kind"]
        assert row["supports"] and row["produces"]
        assert row["risk"] in ("low", "medium", "high")
        assert isinstance(row["can_verify_empty"], bool)


# --- the DNS connector ----------------------------------------------------


def test_dns_treats_an_inconclusive_lookup_as_not_knowing(monkeypatch):
    from nepcti import dnsq
    from nepcti.connect import dns_source

    source = dns_source.DnsConnector()

    def timing_out(name, rtype):
        return dnsq.Answer(name=name, rtype=rtype, status=dnsq.TIMEOUT, records=[])

    monkeypatch.setattr(source._resolver, "query", timing_out)
    result = source.search(base.Selector("domain", "a.com"))
    assert result.status == base.EMPTY_UNVERIFIED


def test_dns_treats_a_missing_name_as_a_real_absence(monkeypatch):
    from nepcti import dnsq
    from nepcti.connect import dns_source

    source = dns_source.DnsConnector()

    def no_domain(name, rtype):
        return dnsq.Answer(name=name, rtype=rtype, status=dnsq.NO_DOMAIN, records=[])

    monkeypatch.setattr(source._resolver, "query", no_domain)
    result = source.search(base.Selector("domain", "nothing-here.example"))
    assert result.status == base.EMPTY_VERIFIED, (
        "a generated lookalike that does not exist is the normal useful answer"
    )


# --- crt.sh ---------------------------------------------------------------


def test_crtsh_treats_a_non_json_body_as_a_failure_never_an_empty(monkeypatch):
    from nepcti.connect import crtsh

    source = crtsh.CrtShConnector()
    monkeypatch.setattr(source, "_fetch",
                        lambda term: (None, "the response was not JSON"))
    result = source.search(base.Selector("domain", "a.com"))
    assert result.status == base.FAILED
    assert result.status not in (base.EMPTY_VERIFIED, base.EMPTY_UNVERIFIED)


def test_crtsh_reports_an_empty_as_unverified_when_its_canary_is_down(monkeypatch):
    from nepcti.connect import crtsh

    source = crtsh.CrtShConnector()
    monkeypatch.setattr(source, "_fetch", lambda term: ([], ""))
    result = source.search(base.Selector("domain", "a.com"))
    assert result.status == base.EMPTY_UNVERIFIED


def test_crtsh_splits_subject_alternative_names_and_drops_the_wildcard(monkeypatch):
    from nepcti.connect import crtsh

    source = crtsh.CrtShConnector()
    records = [{"name_value": "nabilbank.com.np\nwww.nabilbank.com.np\n*.nabilbank.com.np",
                "not_before": "2024-06-14T00:00:00", "id": 1,
                "issuer_name": "C=GB, O=Sectigo Limited"}]
    monkeypatch.setattr(source, "_fetch", lambda term: (records, ""))
    result = source.search(base.Selector("domain", "nabilbank.com.np"))
    values = {o.value for o in result.observations}
    assert values == {"nabilbank.com.np", "www.nabilbank.com.np"}
    assert any(o.extra["wildcard"] for o in result.observations)
    assert all(o.first_seen.startswith("2024-06-14") for o in result.observations)


def test_crtsh_discards_a_hostile_name_in_a_certificate(monkeypatch):
    from nepcti.connect import crtsh

    source = crtsh.CrtShConnector()
    records = [{"name_value": "good.com\nnot a host\n-bad.com\n\u0007evil.com",
                "not_before": "2024-01-01T00:00:00", "id": 2}]
    monkeypatch.setattr(source, "_fetch", lambda term: (records, ""))
    result = source.search(base.Selector("domain", "good.com"))
    assert {o.value for o in result.observations} == {"good.com"}


def test_crtsh_rate_limiting_is_its_own_status(monkeypatch):
    from nepcti.connect import crtsh

    source = crtsh.CrtShConnector()
    monkeypatch.setattr(source, "_fetch", lambda term: (None, "rate limited"))
    assert source.search(base.Selector("domain", "a.com")).status == base.RATE_LIMITED
