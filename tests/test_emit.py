import os
"""Output format tests.

Two kinds. First, that nothing dangerous can be written: a hostile name must
never reach a file, and an official or trusted name must stop the whole write.
Second, that what is written is actually valid for the system meant to read it.

BIND's own named-checkzone is used when it is installed. It is not installed
here, so the always-running check is a strict structural validator written for
this project. It is not a substitute for BIND, and the test that uses BIND is
marked skipped rather than quietly passed.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from nepcti import config as config_module, emit, ingest, review, safety, store, trust
from nepcti.emit import mailgw, pinning, proxy, sharing, siem, zones

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()

HOSTILE_NAMES = [
    "evil.com\nlaxmisunrise-nid-sample.vercel.app CNAME .",
    "evil.com; CNAME .",
    "evil.com IN NS attacker.example.",
    "evil.com reason=forged cs1=block",
    "evil .com",
    "../../etc/passwd",
    "EVIL.COM",
]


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
    return conn


@pytest.fixture
def entries(db):
    return emit.guard(db, emit.selection(db))


# --- what may leave the process --------------------------------------------

def test_only_confirmed_indicators_are_in_the_blocking_set(db, entries):
    blocking = {entry.host for entry in emit.blocks(entries)}
    expected = {
        row["host"] for row in db.execute(
            "SELECT host FROM indicators WHERE to_ids = 1 AND status IN "
            "('active', 'stale')"
        )
    }
    assert blocking == expected
    assert blocking


def test_a_generated_lookalike_never_reaches_the_blocking_set(db, entries):
    generated = {entry.host for entry in entries if entry.source == "generated"}
    blocking = {entry.host for entry in emit.blocks(entries)}
    assert not generated & blocking


def test_no_official_domain_appears_in_any_output(db, entries):
    official = {row["domain"] for row in db.execute("SELECT domain FROM official_domains")}
    assert not official & {entry.host for entry in entries}


def test_a_trusted_name_is_dropped_from_the_selection(db):
    host = "citizensbank--vpn.sample.example.com"
    review.confirm(db, host, "suspicious", actor="test")
    assert host in {entry.host for entry in emit.selection(db)}
    trust.add(db, host, source="test", actor="test", note="the bank's own service")
    assert host not in {entry.host for entry in emit.selection(db)}


def test_an_official_domain_in_the_selection_stops_everything(db, tmp_path):
    """Emission fails closed, and leaves no half-written set behind."""
    bad = emit.Entry(host="nabilbank.com", action=emit.BLOCK)
    with pytest.raises(emit.EmitRefused) as error:
        emit.guard(db, [bad])
    assert "official domain" in str(error.value)
    assert not list(tmp_path.glob("out/**/*"))


@pytest.mark.parametrize("host", HOSTILE_NAMES)
def test_a_hostile_name_is_refused_by_every_text_format(host):
    entry = emit.Entry(host=host, action=emit.BLOCK, label="phishing",
                       reason="test", confidence="high")
    for writer in (zones.rpz, zones.plain, zones.hosts_file, zones.dnsmasq,
                   zones.unbound, proxy.squid_dstdomain, proxy.pac,
                   mailgw.postfix_access, mailgw.rspamd_multimap,
                   siem.wazuh_cdb, siem.splunk_lookup, sharing.stix_bundle):
        with pytest.raises(safety.UnsafeValue):
            writer([entry])


def test_a_hostile_reason_cannot_escape_a_zone_comment():
    entry = emit.Entry(host="evil.example", action=emit.BLOCK,
                       reason="x\nlaxmisunrise-nid-sample.vercel.app CNAME .")
    text = zones.rpz([entry])
    for line in text.splitlines():
        if "laxmisunrise-nid-sample.vercel.app" in line:
            assert line.lstrip().startswith(";")


def test_a_hostile_reason_cannot_forge_a_cef_event():
    entry = emit.Entry(host="evil.example", action=emit.BLOCK, label="phishing",
                       reason="a=b\nCEF:0|forged|x|1|1|1|1|dhost=bank.example")
    text = siem.cef([entry])
    events = [line for line in text.splitlines() if line.startswith("CEF:")]
    assert len(events) == 1
    assert "\\=" in events[0]


def test_a_hostile_reason_cannot_break_a_postfix_map():
    """A map key is the first field on a line, so the test is that the injected
    name never becomes one. The newline is neutralised, so the text stays
    harmlessly inside the REJECT message on the line it belongs to."""
    entry = emit.Entry(host="evil.example", action=emit.BLOCK,
                       reason="x\nbank.example OK")
    text = mailgw.postfix_access([entry])
    assert "\n" not in text.split("REJECT")[1].split("\n")[0]
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        assert not line.startswith("bank.example")
    assert len([l for l in text.splitlines() if not l.startswith("#") and l]) == 1


# --- the zone file is valid -------------------------------------------------

def parse_zone(text: str) -> dict:
    """A strict structural check of a zone file, used when BIND is absent."""
    problems = []
    soa, ns, records = 0, 0, 0
    ttl = None
    depth = 0
    serial_value = None

    for number, line in enumerate(text.splitlines(), start=1):
        if any(char in line for char in "\r\x00\x1b"):
            problems.append(f"line {number} contains a control character")
        body = line.split(";", 1)[0].strip()
        if not body:
            continue
        depth_before = depth
        depth += body.count("(") - body.count(")")
        if depth < 0:
            problems.append(f"line {number} closes a group that was not open")
        if body.startswith("$TTL"):
            parts = body.split()
            if len(parts) != 2 or not parts[1].isdigit():
                problems.append(f"line {number} has a bad $TTL")
            else:
                ttl = int(parts[1])
            continue
        tokens = body.split()
        if "SOA" in tokens:
            soa += 1
            continue
        if serial_value is None and depth > 0 and tokens and tokens[0].isdigit():
            serial_value = int(tokens[0])
            continue
        if "NS" in tokens:
            ns += 1
            continue
        if "CNAME" in tokens:
            records += 1
            owner = tokens[0]
            target = tokens[tokens.index("CNAME") + 1]
            if target != ".":
                problems.append(f"line {number} points somewhere, expected a dot")
            bare = owner[2:] if owner.startswith("*.") else owner
            if not safety.is_valid_hostname(bare):
                problems.append(f"line {number} has an unusable owner name")
            continue
        if depth == 0 and depth_before == 0:
            problems.append(f"line {number} is not a record this parser knows")

    if depth != 0:
        problems.append("a group was left open")
    if soa != 1:
        problems.append(f"{soa} SOA records, expected exactly 1")
    if ns < 1:
        problems.append("no NS record")
    if ttl is None:
        problems.append("no $TTL")
    if serial_value is None:
        problems.append("no serial found")
    elif serial_value > emit.MAX_SERIAL:
        problems.append(f"serial {serial_value} does not fit in 32 bits")
    return {"problems": problems, "records": records, "serial": serial_value}


def test_the_generated_zone_is_structurally_valid(entries):
    result = parse_zone(zones.rpz(entries))
    assert result["problems"] == []
    assert result["records"] == len(emit.blocks(entries)) * 2


def test_the_serial_fits_in_a_32_bit_field():
    import datetime as dt

    for hour in range(24):
        value = emit.serial(dt.datetime(2026, 12, 31, hour, 59, 59))
        assert len(value) == 10
        assert int(value) <= emit.MAX_SERIAL


def test_an_empty_zone_is_still_valid(db):
    assert parse_zone(zones.rpz([]))["problems"] == []


def test_a_bad_zone_name_is_refused(entries):
    for bad in ("not a zone", "rpz.local\nmore", ""):
        with pytest.raises(safety.UnsafeValue):
            zones.rpz(entries, zone=bad)


@pytest.mark.skipif(
    shutil.which("named-checkzone") is None,
    reason="named-checkzone is not installed; install bind9-utils to run this",
)
def test_bind_accepts_the_generated_zone(entries, tmp_path):
    path = tmp_path / "nepcti.rpz"
    path.write_text(zones.rpz(entries), encoding="utf-8")
    result = subprocess.run(
        ["named-checkzone", "rpz.nepcti.local", str(path)],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr


# --- the other formats are valid -------------------------------------------

def test_the_stix_bundle_is_valid_json_and_stable(entries):
    first = json.loads(sharing.stix_bundle(entries))
    assert first["type"] == "bundle"
    indicators = [o for o in first["objects"] if o["type"] == "indicator"]
    assert len(indicators) == len(entries)
    for indicator in indicators:
        assert indicator["pattern"].startswith("[domain-name:value = '")
        assert indicator["id"].startswith("indicator--")
        assert indicator["spec_version"] == "2.1"
    second = json.loads(sharing.stix_bundle(entries))
    assert {o["id"] for o in first["objects"]} == {o["id"] for o in second["objects"]}


def test_the_misp_feed_has_a_manifest_an_event_and_hashes(entries):
    files = sharing.misp_feed(entries)
    assert "manifest.json" in files
    assert "hashes.csv" in files
    manifest = json.loads(files["manifest.json"])
    assert manifest
    for event_uuid, meta in manifest.items():
        assert f"{event_uuid}.json" in files
        event = json.loads(files[f"{event_uuid}.json"])["Event"]
        assert event["uuid"] == event_uuid
        assert event["published"] is False
        assert event["Attribute"]
        assert meta["info"] == event["info"]
    digests = [row.split(",")[0] for row in files["hashes.csv"].splitlines() if row]
    assert len(digests) == len(entries)
    assert all(len(digest) == 64 for digest in digests)


def test_to_ids_in_the_feed_matches_the_blocking_set(entries):
    files = sharing.misp_feed(entries)
    flagged = set()
    for name, content in files.items():
        if not name.endswith(".json") or name == "manifest.json":
            continue
        for attribute in json.loads(content)["Event"]["Attribute"]:
            if attribute["to_ids"]:
                flagged.add(attribute["value"])
    assert flagged == {entry.host for entry in emit.blocks(entries)}


def test_the_ecs_output_is_one_json_object_per_line(entries):
    lines = [line for line in siem.ecs(entries).splitlines() if line]
    assert len(lines) == len(entries)
    for line in lines:
        row = json.loads(line)
        assert row["threat"]["indicator"]["type"] == "domain-name"
        assert row["event"]["provider"] == "nepcti"


def test_the_splunk_lookup_parses_as_csv(entries):
    import csv
    import io

    rows = list(csv.DictReader(io.StringIO(siem.splunk_lookup(entries))))
    assert len(rows) == len(entries)
    assert rows[0]["domain"]
    assert rows[0]["action"] in ("block", "alert")


def test_every_cef_event_is_one_line_with_eight_header_fields(entries):
    for line in siem.cef(entries).splitlines():
        if not line.startswith("CEF:"):
            continue
        assert len(line.split("|", 7)) == 8


def test_the_pac_file_sends_blocked_names_to_a_dead_port(entries):
    text = proxy.pac(entries)
    assert "FindProxyForURL" in text
    assert "PROXY 127.0.0.1:1" in text
    for entry in emit.blocks(entries):
        assert f'"{entry.host}": 1' in text
    with pytest.raises(safety.UnsafeValue):
        proxy.pac(entries, sink="evil.example")


def test_a_platform_host_is_never_reduced_to_its_parent_domain(db, entries):
    """vercel.app is legitimate. Rejecting mail from it would be an outage."""
    text = mailgw.sender_domains(entries)
    listed = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert "vercel.app" not in listed
    assert "jimdofree.com" not in listed
    assert "workers.dev" not in listed
    assert "laxmisunrise-nid-sample.vercel.app" in listed


def test_the_hosts_file_only_sinks_to_a_null_address(entries):
    assert zones.hosts_file(entries, "0.0.0.0").count("0.0.0.0\t") == \
        len(emit.blocks(entries))
    with pytest.raises(safety.UnsafeValue):
        zones.hosts_file(entries, "203.0.113.5")


def test_the_app_allowlist_lists_official_domains_only(db):
    payload = json.loads(pinning.app_allowlist(db))
    listed = {
        domain for institution in payload["institutions"]
        for domain in institution["domains"]
    }
    official = {row["domain"] for row in db.execute("SELECT domain FROM official_domains")}
    assert listed == official
    assert payload["domain_count"] == len(official)


def test_institutions_without_a_domain_are_reported(db):
    text = pinning.missing_official_domains(db)
    assert "MF50" in text  # Sanjeevani has no official domain in the target list


# --- writing to disk --------------------------------------------------------

def test_write_all_produces_a_manifest_with_digests(db, tmp_path):
    out = tmp_path / "out"
    payload = emit.write_all(db, out)
    assert payload["counts"]["block"] == 4
    assert (out / "manifest.json").exists()
    for item in payload["files"]:
        path = out / item["file"]
        assert path.exists()
        assert path.stat().st_size == item["bytes"]
    stored = json.loads((out / "manifest.json").read_text())
    assert len(stored["files"]) == len(payload["files"])


@pytest.mark.skipif(os.name == "nt", reason="Unix permission bits do not exist on Windows")
def test_written_files_are_not_world_readable(db, tmp_path):
    out = tmp_path / "out"
    emit.write_all(db, out)
    for path in out.rglob("*"):
        if path.is_file() and path.name != "manifest.json":
            assert path.stat().st_mode & 0o007 == 0, path


def test_confirmed_only_leaves_out_the_generated_names(db, tmp_path):
    payload = emit.write_all(db, tmp_path / "out", include_variants=False)
    assert payload["counts"]["block"] == 4
    assert all(
        entry.source != "generated"
        for entry in emit.selection(db, include_variants=False)
    )


# --- integration recipes ----------------------------------------------------

def test_every_recipe_names_the_files_it_needs(tmp_path):
    from nepcti import integrate

    for recipe in integrate.recipes(tmp_path / "out"):
        assert recipe["name"] and recipe["what"] and recipe["verify"]
        assert recipe["steps"], recipe["name"]
        for path in recipe["files"]:
            assert (tmp_path / "out").as_posix() in path


def test_the_recipes_point_at_files_emit_actually_writes(db, tmp_path):
    from nepcti import integrate

    out = tmp_path / "out"
    emit.write_all(db, out)
    written = {path.as_posix() for path in out.rglob("*") if path.is_file()}
    for recipe in integrate.recipes(out):
        for path in recipe["files"]:
            assert path in written, f"{recipe['name']} points at a missing {path}"


def test_a_siem_address_is_validated_before_use():
    from nepcti import integrate

    assert integrate.valid_destination("10.0.0.1", 514)[2] == ""
    assert integrate.valid_destination("siem.example", "514")[2] == ""
    for host, port in (("", 514), ("evil.com\ninjected", 514), ("10.0.0.1", 0),
                       ("10.0.0.1", 70000), ("10.0.0.1", "x"), ("x" * 300, 514)):
        assert integrate.valid_destination(host, port)[2] != ""
