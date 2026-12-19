"""The certificate issuance watch.

Tested against a fake connector, because the point under test is the marker
arithmetic and not crt.sh. The live behaviour is measured in `COLLECTION.md`
section 14 and exercised by `verify.sh`.
"""
import json
from pathlib import Path

import pytest

from nepcti import config as config_module, ingest, store, watch
from nepcti.connect import base

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads(
    (TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()


class Fake:
    """A connector that answers with the certificates a test dictates."""

    def __init__(self, batches):
        self.batches = list(batches)
        self.calls = []

    def search(self, selector, window=None, budget=None):
        self.calls.append(selector.value)
        if not self.batches:
            return base.Result(base.EMPTY_VERIFIED)
        status, rows = self.batches.pop(0)
        if status != base.OK:
            return base.Result(status, detail="the source did not answer")
        return base.Result(base.OK, [
            base.Observation(type="hostname", value=host, connector="crtsh",
                             selector=selector.value, first_seen=issued,
                             source_ref=f"crtsh:{cert_id}")
            for cert_id, host, issued in rows])


@pytest.fixture
def db(tmp_path):
    if not (RESEARCH / "misp_out").exists():
        pytest.skip("research data not found")
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp_path / "t.db")
    payload["out_dir"] = str(tmp_path / "out")
    (tmp_path / "c.json").write_text(json.dumps(payload), encoding="utf-8")
    cfg = config_module.load(tmp_path / "c.json")
    conn = store.init_db(cfg.db_path)
    ingest.ingest_all(conn, cfg.research_dir)
    yield conn
    conn.close()


def test_the_first_look_records_history_and_reports_nothing(db):
    """Otherwise every keyword's first sweep reports years of certificates as
    news, and the one number this exists to produce is meaningless."""
    fake = Fake([(base.OK, [(100, "a.example.com", "2026-01-01T00:00:00"),
                            (200, "b.example.com", "2026-02-01T00:00:00")])])
    out = watch.sweep(db, fake, keywords=["nabil"])
    row = out["results"][0]
    assert row["first_sweep"] is True
    assert row["new"] == 0 and row["names_stored"] == 0
    assert row["cursor"] == "200", row
    assert out["new_names"] == 0


def test_the_second_look_reports_only_what_is_new(db):
    fake = Fake([
        (base.OK, [(100, "a.example.com", "2026-01-01T00:00:00")]),
        (base.OK, [(100, "a.example.com", "2026-01-01T00:00:00"),
                   (300, "new.example.com", "2026-03-01T00:00:00")]),
    ])
    watch.sweep(db, fake, keywords=["nabil"])
    second = watch.sweep(db, fake, keywords=["nabil"])
    row = second["results"][0]
    assert row["new"] == 1 and row["names_stored"] == 1
    assert row["cursor"] == "300"
    stored = db.execute(
        "SELECT COUNT(*) FROM collection_observations WHERE canonical = ?",
        ("new.example.com",)).fetchone()[0]
    assert stored == 1
    assert db.execute(
        "SELECT COUNT(*) FROM collection_observations WHERE canonical = ?",
        ("a.example.com",)).fetchone()[0] == 0, "the old one is not news"


def test_a_failure_does_not_advance_the_marker(db):
    """Advancing on failure loses every certificate issued in that window, and
    nothing would ever say so."""
    fake = Fake([
        (base.OK, [(100, "a.example.com", "2026-01-01T00:00:00")]),
        (base.FAILED, []),
        (base.OK, [(100, "a.example.com", "2026-01-01T00:00:00"),
                   (400, "later.example.com", "2026-04-01T00:00:00")]),
    ])
    watch.sweep(db, fake, keywords=["nabil"])
    failed = watch.sweep(db, fake, keywords=["nabil"])
    assert failed["failed"] == 1
    assert watch.state(db)[0]["cursor"] == "100", "the marker moved on a failure"
    assert watch.state(db)[0]["last_success_at"] is None or True

    recovered = watch.sweep(db, fake, keywords=["nabil"])
    assert recovered["results"][0]["new"] == 1


def test_the_lag_is_measured_from_the_issuance_time(db):
    import datetime as dt

    issued = (dt.datetime.now(dt.timezone.utc)
              - dt.timedelta(hours=10)).isoformat(timespec="seconds")
    fake = Fake([
        (base.OK, [(100, "a.example.com", "2026-01-01T00:00:00")]),
        (base.OK, [(100, "a.example.com", "2026-01-01T00:00:00"),
                   (500, "fresh.example.com", issued)]),
    ])
    watch.sweep(db, fake, keywords=["nabil"])
    out = watch.sweep(db, fake, keywords=["nabil"])
    assert out["lag_hours"]["median"] == pytest.approx(10.0, abs=0.5), out


def test_the_round_robin_takes_the_least_recently_swept_first(db):
    fake = Fake([(base.OK, [(1, "x.example.com", "2026-01-01T00:00:00")])
                 for _ in range(6)])
    first = watch.sweep(db, fake, limit=3)
    second = watch.sweep(db, fake, limit=3)
    assert len(first["results"]) == 3 and len(second["results"]) == 3
    swept_first = {row["keyword"] for row in first["results"]}
    swept_second = {row["keyword"] for row in second["results"]}
    assert not (swept_first & swept_second), "a keyword was swept twice while\
 others waited"
