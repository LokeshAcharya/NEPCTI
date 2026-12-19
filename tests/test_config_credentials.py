"""Where a source's credential comes from, and what is never shown.

Before this existed there was nowhere to put one. `Config` carried no
`connectors` field, `load` ignored a `connectors` section, and the single
caller read it through `getattr(cfg, "connectors", {})`, which always returned
an empty dict. A key written into the config file was therefore ignored in
silence and every keyed source stayed unconfigured, including on the one
screen an operator would use to check.
"""
import json

import pytest

from nepcti import config as config_module


@pytest.fixture
def written(tmp_path):
    def write(main, secrets=None):
        base = json.loads(
            (config_module.ROOT / "config" / "nepcti.json").read_text())
        base.update(main)
        (tmp_path / "nepcti.json").write_text(json.dumps(base))
        if secrets is not None:
            (tmp_path / "credentials.json").write_text(json.dumps(secrets))
        return tmp_path / "nepcti.json"
    return write


def test_a_section_in_the_main_config_is_loaded(written):
    cfg = config_module.load(written(
        {"connectors": {"search": {"base_url": "http://local:8888"}}}))
    assert cfg.connectors["search"]["base_url"] == "http://local:8888"


def test_nothing_configured_is_an_empty_dict_not_a_crash(written):
    assert config_module.load(written({})).connectors == {}


def test_a_credentials_file_beside_it_is_overlaid(written):
    """So the main config stays safe to copy, paste into an appendix or hand
    to a supervisor."""
    path = written({"connectors": {"hibp_domain": {"timeout": 20}}},
                   {"connectors": {"hibp_domain": {"api_key": "SECRET"}}})
    loaded = config_module.load(path).connectors["hibp_domain"]
    assert loaded["api_key"] == "SECRET"
    assert loaded["timeout"] == 20, "the overlay must not replace its neighbour"


def test_a_credentials_file_may_omit_the_wrapper(written):
    path = written({}, {"hibp_domain": {"api_key": "SECRET"}})
    assert config_module.load(path).connectors["hibp_domain"]["api_key"] == "SECRET"


def test_an_unreadable_credentials_file_stops_the_run(written, tmp_path):
    """The alternative is a source reporting an empty answer when it was never
    asked, which is the failure this whole project is built against."""
    path = written({})
    (tmp_path / "credentials.json").write_text("{not json")
    with pytest.raises(ValueError) as caught:
        config_module.load(path)
    assert "not valid JSON" in str(caught.value)


def test_the_environment_wins_and_leaves_no_key_on_disk(written, monkeypatch):
    path = written({"connectors": {"search": {"base_url": "http://from-file"}}},
                   {"connectors": {"hibp_domain": {"api_key": "FROM-FILE"}}})
    monkeypatch.setenv("NEPCTI_SEARCH_BASE_URL", "http://from-env")
    monkeypatch.setenv("NEPCTI_HIBP_DOMAIN_API_KEY", "FROM-ENV")
    cfg = config_module.load(path)
    assert cfg.connectors["search"]["base_url"] == "http://from-env"
    assert cfg.connectors["hibp_domain"]["api_key"] == "FROM-ENV"


def test_the_longest_source_name_wins_when_two_could_match(written, monkeypatch):
    """`hibp_domain` and a hypothetical `hibp` would otherwise be ambiguous,
    and the wrong split files the value under a source that does not exist."""
    path = written({"connectors": {"hibp": {}, "hibp_domain": {}}})
    monkeypatch.setenv("NEPCTI_HIBP_DOMAIN_API_KEY", "LONGER")
    cfg = config_module.load(path)
    assert cfg.connectors["hibp_domain"]["api_key"] == "LONGER"
    # `hibp` was declared empty and the environment did not fill it, so it is
    # dropped rather than carried as a source with nothing in it.
    assert cfg.connectors.get("hibp", {}) == {}


def test_an_environment_variable_can_name_a_source_no_file_mentions(
        written, monkeypatch):
    monkeypatch.setenv("NEPCTI_SEARCH_BASE_URL", "http://only-in-env")
    cfg = config_module.load(written({}))
    assert cfg.connectors["search"]["base_url"] == "http://only-in-env"


def test_an_unrelated_environment_variable_is_ignored(written, monkeypatch):
    monkeypatch.setenv("NEPCTI_NOT_A_SOURCE_AT_ALL", "x")
    monkeypatch.setenv("HOME_MADE_UP", "y")
    assert config_module.load(written({})).connectors == {}


def test_a_secret_is_reported_by_length_and_never_by_value():
    """A key's presence and length are what an operator needs to confirm they
    pasted the whole thing. The value is not what they are checking."""
    shown = config_module.redacted({
        "hibp_domain": {"api_key": "SECRET-VALUE-1234", "timeout": 20},
        "search": {"base_url": "http://local:8888"}})
    assert shown["hibp_domain"]["api_key"] == "set, 17 characters"
    assert "SECRET" not in json.dumps(shown)
    assert shown["hibp_domain"]["timeout"] == 20
    assert shown["search"]["base_url"] == "http://local:8888"


def test_every_name_that_reads_as_a_secret_is_hidden():
    for key in ("api_key", "API_TOKEN", "client_secret", "password",
                "credential_blob"):
        shown = config_module.redacted({"x": {key: "VALUE"}})
        assert shown["x"][key].startswith("set, "), key


def test_a_configured_source_reports_itself_ready(written):
    from nepcti.connect import searxng

    cfg = config_module.load(written(
        {"connectors": {"search": {"base_url": "http://local:8888"}}}))
    connector = searxng.SearxngConnector(cfg.connectors["search"])
    assert connector.configured() is True
    assert searxng.SearxngConnector({}).configured() is False


def test_the_example_file_copied_unchanged_loads_cleanly(tmp_path):
    """What an operator will actually do first. Without the comment rule the
    example's `_where` annotations were handed to each connector as settings
    and printed on the `nepcti source` screen as though they were
    configuration."""
    import shutil

    base = json.loads((config_module.ROOT / "config" / "nepcti.json").read_text())
    (tmp_path / "nepcti.json").write_text(json.dumps(base))
    shutil.copy(config_module.ROOT / "config" / "credentials.example.json",
                tmp_path / "credentials.json")
    loaded = config_module.load(tmp_path / "nepcti.json").connectors
    assert loaded, "the example names some sources"
    for source, values in loaded.items():
        assert not [k for k in values if k.startswith("_")], (source, values)
        assert values.get("api_key", "") == "", "the example ships with no key filled in"


def test_a_key_that_is_present_but_empty_says_not_set():
    shown = config_module.redacted({"leaksite": {"api_key": ""}})
    assert shown["leaksite"]["api_key"] == "not set"


def test_a_bare_value_where_an_object_belongs_raises(written):
    """`"search": "http://x"` instead of `"search": {"base_url": "http://x"}`
    is the obvious mistake, and skipping it in silence left the source saying
    it needed configuration while the operator read the line they just wrote."""
    with pytest.raises(ValueError) as caught:
        config_module.load(written({"connectors": {"search": "http://x"}}))
    message = str(caught.value)
    assert "must be an object" in message
    assert "search" in message, "the message has to name the source"


def test_a_source_whose_every_key_was_a_comment_is_not_configured(written):
    cfg = config_module.load(written(
        {"connectors": {"search": {"_note": "remember to fill this in"}}}))
    assert "search" not in cfg.connectors


def test_an_unmatched_variable_is_reported(monkeypatch):
    """SearXNG's id is `search`, so the obvious `NEPCTI_SEARXNG_BASE_URL`
    matches nothing. Dropping it in silence leaves an operator certain they
    configured a source that was never told anything."""
    monkeypatch.setenv("NEPCTI_SEARXNG_BASE_URL", "http://typo")
    assert "NEPCTI_SEARXNG_BASE_URL" in config_module.unmatched_environment()
    monkeypatch.setenv("NEPCTI_SEARCH_BASE_URL", "http://right")
    assert "NEPCTI_SEARCH_BASE_URL" not in config_module.unmatched_environment()
