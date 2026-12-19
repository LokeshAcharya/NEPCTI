"""Learning mode and shadow mode."""

import gzip
import json
from pathlib import Path

import pytest

from nepcti import audit, config as config_module, ingest, observe
from nepcti import review, safety, store, trust

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()

BIND = ("24-Nov-2026 09:12:33.123 client @0x7f1 10.12.1.22#51234 "
        "(example.org): query: example.org IN A + (10.12.0.1)")
DNSMASQ = "Nov 24 09:12:33 dnsmasq[910]: query[A] example.org from 10.12.1.23"
UNBOUND = "info: 10.12.1.24 example.org. A IN"
SQUID = ("1764000000.123 120 10.12.1.40 TCP_MISS/200 512 CONNECT "
         "example.org:443 - HIER_DIRECT/1.1.1.1 -")
SQUID_GET = ("1764000000.123 120 10.12.1.41 TCP_MISS/200 512 GET "
             "http://example.org/path - HIER_DIRECT/1.1.1.1 text/html")
PLAIN = "example.org"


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
    observe.init_schema(conn)
    return conn


def write_log(tmp_path, lines, name="query.log", compress=False):
    path = tmp_path / name
    text = "\n".join(lines) + "\n"
    if compress:
        path = tmp_path / (name + ".gz")
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            handle.write(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path


# --- reading log lines ------------------------------------------------------

@pytest.mark.parametrize("line,client", [
    (BIND, "10.12.1.22"),
    (DNSMASQ, "10.12.1.23"),
    (UNBOUND, "10.12.1.24"),
    (SQUID, "10.12.1.40"),
    (SQUID_GET, "10.12.1.41"),
    (PLAIN, ""),
])
def test_every_log_shape_yields_the_hostname(line, client):
    host, found = observe.host_from_line(line)
    assert host == "example.org"
    assert found == client


@pytest.mark.parametrize("line", [
    "", "   ", "# a comment", "no-dots-here", "just some prose with no host",
    "query: ", "query[A] from 10.0.0.1", "info:",
])
def test_lines_with_no_usable_name_are_skipped(line):
    assert observe.host_from_line(line)[0] == ""


@pytest.mark.parametrize("line", [
    "query: evil.com\nlaxmisunrise-nid-sample.vercel.app IN A",
    "query: ../../etc/passwd IN A",
    "query: EVIL.COM IN A",
    "query: evil.com\x00 IN A",
    "query: " + "x" * 9000 + ".com IN A",
])
def test_a_hostile_log_line_cannot_inject_a_name(line):
    host, _ = observe.host_from_line(line)
    if host:
        assert safety.is_valid_hostname(host)
        assert "\n" not in host and "\x00" not in host
        assert host == host.lower()


def test_an_uppercase_name_is_recorded_once(db, tmp_path):
    path = write_log(tmp_path, [
        "query: Example.ORG IN A", "query: example.org IN A",
    ])
    observe.learn(db, path)
    rows = db.execute("SELECT host, queries FROM observed").fetchall()
    assert [(row["host"], row["queries"]) for row in rows] == [("example.org", 2)]


def test_a_gzipped_log_is_read(db, tmp_path):
    path = write_log(tmp_path, [BIND], compress=True)
    assert observe.learn(db, path)["hosts"] == 1


def test_counts_and_clients_accumulate_across_runs(db, tmp_path):
    first = write_log(tmp_path, [BIND, DNSMASQ], name="a.log")
    second = write_log(tmp_path, [UNBOUND], name="b.log")
    observe.learn(db, first, source="resolver-a")
    observe.learn(db, second, source="resolver-b")
    row = db.execute("SELECT * FROM observed WHERE host = 'example.org'").fetchone()
    assert row["queries"] == 3
    assert row["clients"] == 3
    assert "resolver-a" in row["sources"] and "resolver-b" in row["sources"]


def test_reading_a_log_stays_within_its_line_budget(db, tmp_path):
    path = write_log(tmp_path, [f"query: host{i}.example IN A" for i in range(50)])
    result = observe.learn(db, path, max_lines=10)
    assert result["lines"] == 11
    assert result["hosts"] <= 10


def test_learning_trusts_nothing(db, tmp_path):
    """Seeing a name is not a reason to permit it."""
    path = write_log(tmp_path, ["query: laxmisunrise-nid-sample.vercel.app IN A"])
    before = db.execute("SELECT COUNT(*) AS n FROM allowlist").fetchone()["n"]
    observe.learn(db, path)
    after = db.execute("SELECT COUNT(*) AS n FROM allowlist").fetchone()["n"]
    assert before == after


# --- classifying ------------------------------------------------------------

def test_names_are_grouped_so_the_unknown_column_is_readable(db, tmp_path):
    path = write_log(tmp_path, [
        "query: nabilbank.com IN A",
        "query: windowsupdate.com IN A",
        "query: ocsp.digicert.com IN A",
        "query: cdn.jsdelivr.net IN A",
        "query: portal.some-vendor.example IN A",
        "query: laxmisunrise-nid-sample.vercel.app IN A",
    ])
    observe.learn(db, path)
    report = observe.summary(db)
    groups = report["groups"]
    assert groups["official"]["hosts"] == 1
    assert "operating system and software updates" in groups
    assert "certificate and revocation checks" in groups
    assert "cdn" in groups
    unknown = {row["host"] for row in report["unknown"]}
    assert "portal.some-vendor.example" in unknown
    assert "laxmisunrise-nid-sample.vercel.app" in unknown
    assert "nabilbank.com" not in unknown


def test_a_subdomain_of_an_official_domain_counts_as_official(db, tmp_path):
    path = write_log(tmp_path, ["query: ebanking.nabilbank.com IN A"])
    observe.learn(db, path)
    assert observe.summary(db)["groups"]["official"]["hosts"] == 1


def test_an_already_trusted_name_moves_out_of_unknown(db, tmp_path):
    path = write_log(tmp_path, ["query: portal.some-vendor.example IN A"])
    observe.learn(db, path)
    assert observe.summary(db)["groups"]["unknown"]["hosts"] == 1
    trust.add(db, "some-vendor.example", subtree=True, source="test", actor="test")
    groups = observe.summary(db)["groups"]
    assert groups.get("unknown", {"hosts": 0})["hosts"] == 0
    assert groups["already trusted"]["hosts"] == 1


def test_being_on_the_infrastructure_list_does_not_trust_a_name(db, tmp_path):
    """The list groups the review; it does not permit anything."""
    path = write_log(tmp_path, ["query: windowsupdate.com IN A"])
    observe.learn(db, path)
    assert trust.is_legitimate(db, "windowsupdate.com") is None
    assert trust.is_permitted(db, "windowsupdate.com", "payment_workstation") is None


# --- promotion --------------------------------------------------------------

def test_promotion_is_recorded_and_scoped_to_one_class(db):
    result = observe.promote(db, "api.smsgateway.example", "payment_workstation",
                             actor="bank-it", reason="OTP delivery")
    assert result["scope"] == "payment_workstation"
    assert result["subtree"] is True
    assert trust.is_permitted(db, "api.smsgateway.example", "payment_workstation")
    assert trust.is_permitted(db, "api.smsgateway.example", "corporate") is None
    assert trust.is_legitimate(db, "api.smsgateway.example") is None

    entry = audit.listing(db, host="api.smsgateway.example", action="promote")[0]
    assert entry["actor"] == "bank-it"
    assert "OTP" in entry["reason"]


def test_an_unusable_name_cannot_be_promoted(db):
    for bad in ("evil.com\ninjected", "", "no-dot", "../etc/passwd"):
        with pytest.raises(safety.UnsafeValue):
            observe.promote(db, bad, "payment_workstation", actor="test")


# --- shadow mode ------------------------------------------------------------

def test_shadow_enforces_nothing(db, tmp_path):
    path = write_log(tmp_path, ["query: laxmisunrise-nid-sample.vercel.app IN A"])
    observe.learn(db, path)
    before = {
        table: db.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
        for table in ("allowlist", "indicators", "audit", "verdicts")
    }
    observe.shadow(db, "corporate")
    after = {
        table: db.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
        for table in ("allowlist", "indicators", "audit", "verdicts")
    }
    assert before == after


def test_shadow_separates_real_threats_from_the_learning_backlog(db, tmp_path):
    """Three groups, because they need three different responses."""
    path = write_log(tmp_path, [
        "query: laxmisunrise-nid-sample.vercel.app IN A",
        "query: laxmisunrise-nid-sample.vercel.app IN A",
        "query: windowsupdate.com IN A",
        "query: portal.some-vendor.example IN A",
    ])
    observe.learn(db, path)

    corporate = observe.shadow(db, "corporate")
    blocked = {item["host"] for item in corporate["would_block"]}
    assert "laxmisunrise-nid-sample.vercel.app" in blocked
    assert "windowsupdate.com" not in blocked
    assert corporate["counts"]["not_permitted"] == 0
    assert corporate["traffic_at_risk"] == 2

    strict = observe.shadow(db, "payment_workstation")
    not_permitted = {item["host"] for item in strict["not_permitted"]}
    assert "windowsupdate.com" in not_permitted
    assert "portal.some-vendor.example" in not_permitted
    # A confirmed indicator is a block on its own merits, not a missing entry.
    assert "laxmisunrise-nid-sample.vercel.app" not in not_permitted


def test_promoting_a_name_takes_it_out_of_the_shadow_backlog(db, tmp_path):
    path = write_log(tmp_path, ["query: portal.some-vendor.example IN A"])
    observe.learn(db, path)
    before = observe.shadow(db, "payment_workstation")["counts"]["not_permitted"]
    observe.promote(db, "portal.some-vendor.example", "payment_workstation",
                    actor="test", reason="vendor portal")
    after = observe.shadow(db, "payment_workstation")["counts"]["not_permitted"]
    assert after == before - 1


def test_shadow_reports_the_traffic_behind_a_block(db, tmp_path):
    path = write_log(tmp_path, ["query: laxmisunrise-nid-sample.vercel.app IN A"] * 7)
    observe.learn(db, path)
    report = observe.shadow(db, "corporate")
    item = next(i for i in report["would_block"]
                if i["host"] == "laxmisunrise-nid-sample.vercel.app")
    assert item["queries"] == 7
    assert item["reason"]
    assert report["traffic_at_risk"] == 7


def test_a_trusted_name_is_not_in_any_shadow_group(db, tmp_path):
    path = write_log(tmp_path, ["query: laxmisunrise-nid-sample.vercel.app IN A"])
    observe.learn(db, path)
    review.reject(db, "laxmisunrise-nid-sample.vercel.app", actor="test",
                  reason="taken down", add_to_trust=True)
    report = observe.shadow(db, "corporate")
    everything = (report["would_block"] + report["would_alert"]
                  + report["not_permitted"])
    assert "laxmisunrise-nid-sample.vercel.app" not in {item["host"] for item in everything}


def test_an_unknown_asset_class_is_refused(db):
    with pytest.raises(ValueError):
        observe.shadow(db, "not_a_class")


def test_shadow_on_an_empty_log_says_nothing_would_happen(db):
    report = observe.shadow(db, "corporate")
    assert report["examined"] == 0
    assert report["counts"] == {"would_block": 0, "would_alert": 0,
                                "not_permitted": 0}


@pytest.mark.parametrize("line,client", [
    (BIND + "\n", "10.12.1.22"),
    (DNSMASQ + "\n", "10.12.1.23"),
    (UNBOUND + "\r\n", "10.12.1.24"),
    ("  " + DNSMASQ + "  \t\n", "10.12.1.23"),
])
def test_a_line_as_it_comes_from_a_file_parses_the_same(line, client):
    """A trailing newline became a "?" glued to the last token, because
    strip_control replaces rather than removes. Lines arrive from files with
    newlines on them, so this is the normal case, not an edge case."""
    host, found = observe.host_from_line(line)
    assert host == "example.org"
    assert found == client
