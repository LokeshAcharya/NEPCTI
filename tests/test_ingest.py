import json
from pathlib import Path

import pytest

from nepcti import config as config_module
from nepcti import ingest, store

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    if not (RESEARCH / "misp_out").exists():
        pytest.skip(f"research data not found at {RESEARCH}")
    tmp = tmp_path_factory.mktemp("nepcti")
    config_path = tmp / "nepcti.json"
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp / "nepcti.db")
    payload["out_dir"] = str(tmp / "out")
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    cfg = config_module.load(config_path)
    conn = store.init_db(cfg.db_path)
    ingest.ingest_all(conn, cfg.research_dir)
    return cfg, conn


def test_counts_match_the_thesis(loaded):
    cfg, conn = loaded
    counts = store.table_counts(conn)
    mismatches = {
        key: (counts.get(key), want)
        for key, want in cfg.expected_counts.items()
        if counts.get(key) != want
    }
    assert not mismatches, f"got (actual, expected): {mismatches}"


def test_the_four_detection_indicators_are_the_expected_hosts(loaded):
    _, conn = loaded
    rows = conn.execute(
        "SELECT host FROM indicators WHERE to_ids = 1 ORDER BY host"
    ).fetchall()
    assert [row["host"] for row in rows] == [
        "laxmi-sunrise-nid-update-sample.vercel.app",
        "laxmisunrise-nid-sample.vercel.app",
        "oschadbank.sample-ua.workers.dev",
        "sunrise-mailllbs-sample.jimdofree.com",
    ]


def test_official_domains_carry_a_skeleton(loaded):
    _, conn = loaded
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM official_domains WHERE skeleton IS NULL OR skeleton = ''"
    ).fetchone()
    assert row["n"] == 0


def test_every_official_domain_is_on_the_allowlist(loaded):
    _, conn = loaded
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM official_domains o "
        "LEFT JOIN allowlist a ON a.domain = o.domain WHERE a.domain IS NULL"
    ).fetchone()
    assert row["n"] == 0


def test_confirmed_phishing_hosts_are_not_on_the_allowlist(loaded):
    _, conn = loaded
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM indicators i "
        "JOIN allowlist a ON a.domain = i.host WHERE i.kind = 'indicator'"
    ).fetchone()
    assert row["n"] == 0


def test_labels_are_a_subset_of_candidates(loaded):
    _, conn = loaded
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM labels l "
        "LEFT JOIN candidates c ON c.host = l.host WHERE c.host IS NULL"
    ).fetchone()
    assert row["n"] == 0
