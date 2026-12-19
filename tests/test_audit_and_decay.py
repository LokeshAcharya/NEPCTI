import datetime as dt
import json
from pathlib import Path

import pytest

from nepcti import audit, config as config_module, decay, ingest
from nepcti import review, rules, store, trust

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()

CONFIRMED_PHISHING = "laxmisunrise-nid-sample.vercel.app"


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


# --- the audit log ----------------------------------------------------------

def test_the_old_overrides_table_is_gone_and_audit_exists(db):
    tables = {
        row["name"]
        for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    assert "audit" in tables
    assert "overrides" not in tables


def test_trusting_a_blocked_name_is_recorded_as_an_exception(db):
    host = "nabilbank-kyc-update.com"
    assert rules.evaluate(db, host).action == "block"

    result = review.trust_domain(db, host, actor="analyst",
                                 reason="bank says it is their campaign site")
    assert "R08" in result["overridden"]

    entries = audit.exceptions(db)
    assert entries
    entry = entries[0]
    assert entry["host"] == host
    assert entry["actor"] == "analyst"
    assert "R08" in entry["rules_overridden"]
    assert "campaign" in entry["reason"]


def test_the_audit_log_is_not_edited_or_erased(db):
    host = "nabilbank-kyc-update.com"
    review.trust_domain(db, host, actor="analyst", reason="first call")
    trust.remove(db, host, actor="analyst", note="changed my mind")

    actions = [row["action"] for row in audit.listing(db, host=host)]
    assert audit.TRUST_ADD in actions
    assert audit.TRUST_REMOVE in actions
    # The original exception survives the removal.
    assert any(row["rules_overridden"] for row in audit.listing(db, host=host))


def test_audit_strips_control_characters_from_free_text(db):
    audit.record(db, "analyst\x1b[31m", "confirm", host="example.com",
                 reason="line one\nline two")
    entry = audit.listing(db, host="example.com")[0]
    assert "\x1b" not in entry["actor"]
    assert "\n" not in entry["reason"]


# --- analyst decisions ------------------------------------------------------

def test_confirm_stores_an_indicator_and_records_what_the_engine_thought(db):
    host = "nabilbank-kyc-update.com"
    result = review.confirm(db, host, "phishing", actor="analyst",
                            confidence="high", reason="credential form")
    assert result["flagged_for_detection"] is True
    assert result["engine_said"] == "block"

    row = db.execute("SELECT * FROM indicators WHERE host = ?", (host,)).fetchone()
    assert row["label"] == "phishing"
    assert row["to_ids"] == 1
    assert row["status"] == decay.ACTIVE
    assert row["expires_at"]

    entry = audit.listing(db, host=host, action=audit.CONFIRM)[0]
    assert json.loads(entry["detail"])["engine_rules"]


def test_only_phishing_is_flagged_for_automated_blocking(db):
    review.confirm(db, "esewa99.example.com", "brand_abuse", actor="analyst")
    row = db.execute("SELECT to_ids FROM indicators WHERE host = ?",
                     ("esewa99.example.com",)).fetchone()
    assert row["to_ids"] == 0


def test_reject_retires_the_indicator_but_keeps_the_rules_on_record(db):
    host = CONFIRMED_PHISHING
    result = review.reject(db, host, actor="analyst", reason="taken down, no longer live")
    assert "R01" in result["rules_overruled"]

    row = db.execute("SELECT status, to_ids FROM indicators WHERE host = ?",
                     (host,)).fetchone()
    assert row["status"] == decay.RETIRED
    assert row["to_ids"] == 0
    assert rules.evaluate(db, host).action != "block"

    entry = audit.listing(db, host=host, action=audit.REJECT)[0]
    assert "R01" in entry["rules_overridden"]


def test_reject_can_add_the_name_to_the_trusted_list(db):
    host = "citizensbank--vpn.sample.example.com"
    assert rules.evaluate(db, host).action == "block"
    review.reject(db, host, actor="bank-it", reason="the bank's own Wildix service",
                  add_to_trust=True, subtree=False)
    verdict = rules.evaluate(db, host)
    assert verdict.action == "allow"
    assert verdict.trusted
    assert verdict.suppressed


def test_the_review_queue_puts_blocks_before_alerts(db):
    items = review.queue(db, limit=20)
    actions = [item["action"] for item in items]
    assert actions
    assert actions == sorted(actions, key=lambda a: 0 if a == "block" else 1)
    assert all(item["rules"] for item in items)


# --- ageing -----------------------------------------------------------------

def test_expiries_are_filled_from_the_label(db):
    filled = decay.set_expiries(db, BASE_CONFIG["indicator_ttl_days"])
    assert filled > 0
    row = db.execute(
        "SELECT expires_at FROM indicators WHERE host = ?", (CONFIRMED_PHISHING,)
    ).fetchone()
    assert row["expires_at"]


def test_an_overdue_indicator_goes_stale_but_is_still_enforced(db):
    host = CONFIRMED_PHISHING
    long_ago = (dt.datetime.now() - dt.timedelta(days=400)).isoformat()
    db.execute("UPDATE indicators SET expires_at = ? WHERE host = ?", (long_ago, host))
    db.commit()

    result = decay.apply_ageing(db, actor="scheduler")
    assert result["moved_to_stale"] >= 1

    row = db.execute("SELECT status FROM indicators WHERE host = ?", (host,)).fetchone()
    assert row["status"] == decay.STALE

    verdict = rules.evaluate(db, host)
    assert verdict.action == "block", "a stale indicator must keep blocking"
    assert any("re-verification" in f.reason for f in verdict.findings)

    assert audit.listing(db, host=host, action=audit.EXPIRE)


def test_a_retired_indicator_stops_being_enforced(db):
    host = CONFIRMED_PHISHING
    db.execute("UPDATE indicators SET status = ? WHERE host = ?", (decay.RETIRED, host))
    db.commit()
    verdict = rules.evaluate(db, host)
    assert "R01" not in verdict.rule_ids()


def test_reverify_brings_a_stale_indicator_back_or_retires_it(db):
    host = CONFIRMED_PHISHING
    db.execute("UPDATE indicators SET status = ? WHERE host = ?", (decay.STALE, host))
    db.commit()

    assert decay.reverify(db, host, "analyst", still_live=True)["status"] == decay.ACTIVE
    row = db.execute("SELECT status, last_verified, expires_at FROM indicators "
                     "WHERE host = ?", (host,)).fetchone()
    assert row["status"] == decay.ACTIVE
    assert row["last_verified"]
    assert row["expires_at"]

    assert decay.reverify(db, host, "analyst", still_live=False)["status"] == decay.RETIRED
    assert audit.listing(db, host=host, action=audit.REVERIFY)


def test_ttl_comes_from_the_label_and_the_watchlist_lives_longest(db):
    table = BASE_CONFIG["indicator_ttl_days"]
    assert decay.ttl_days("suspicious", None, table) == 45
    assert decay.ttl_days("phishing", None, table) == 90
    assert decay.ttl_days("brand_abuse", None, table) == 180
    assert decay.ttl_days("anything", "watchlist", table) == 365
    assert decay.ttl_days(None, None, table) == table["default"]
