"""What changed since last time, which is what makes this a service."""

import datetime as dt
import pytest

from nepcti import dnsq, enrich, news, normalise, requirements as R, store
from nepcti.connect import base


@pytest.fixture
def db(tmp_path):
    conn = store.init_db(tmp_path / "t.db")
    yield conn
    conn.close()


class FakeResolver:
    usable = True

    def __init__(self, per_name=None, default=dnsq.NO_RECORD):
        self.per_name = per_name or {}
        self.default = default

    def _answer(self, name, rtype):
        status, records = self.per_name.get((name, rtype), (self.default, []))
        return dnsq.Answer(name=name, rtype=rtype, status=status, records=records)

    def query(self, n, r):
        return self._answer(n, r)

    def addresses(self, n):
        return self._answer(n, "A")

    def mx(self, n):
        return self._answer(n, "MX")

    def txt(self, n):
        return self._answer(n, "TXT")


def store_host(conn, host, run_id="r1"):
    return normalise.record(
        conn,
        base.Observation(type="hostname", value=host, connector="gate",
                         selector=host),
        run_id=run_id,
    )


# --- which way a verdict moved -------------------------------------------


def test_a_first_verdict_is_not_an_escalation():
    """Counting it as one reported every new name as having got worse."""
    assert news.moved("", enrich.BEC_PREPARATION) is None
    assert news.moved("", enrich.PARKED) is None


def test_gaining_a_mail_exchanger_is_an_escalation():
    assert news.moved(enrich.PARKED, enrich.BEC_PREPARATION) == 1


def test_quietening_down_is_recorded_as_such():
    assert news.moved(enrich.BEC_PREPARATION, enrich.PARKED) == -1


def test_a_move_within_one_priority_is_sideways():
    assert news.moved(enrich.PARKED, enrich.BULK_PARKING) == 0


# --- the history ----------------------------------------------------------


def test_a_change_of_verdict_is_recorded(db):
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver())
    enrich.enrich(db, FakeResolver(per_name={("a.com", "MX"):
                                             (dnsq.OK, [(10, "mx.x.net")])}),
                  only_new=False)
    rows = db.execute(
        "SELECT previous_class, class FROM verdict_history ORDER BY id"
    ).fetchall()
    assert [(r["previous_class"], r["class"]) for r in rows] == [
        (None, enrich.PARKED), (enrich.PARKED, enrich.BEC_PREPARATION)]


def test_two_changes_inside_one_second_are_both_kept(db):
    """A composite key on (obs_id, at) discarded the second one silently."""
    obs = store_host(db, "a.com")
    enrich.enrich(db, FakeResolver())
    db.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
               ('{"resolves": "present", "mail": "present", '
                '"triage": {"class": "parked", "priority": "low"}}', obs["id"]))
    db.commit()
    enrich.verdict_for(db, obs["id"])
    enrich.verdict_for(db, obs["id"])
    count = db.execute("SELECT COUNT(*) AS n FROM verdict_history").fetchone()["n"]
    assert count >= 2, "a second change in the same second must still be kept"


def test_an_unchanged_verdict_writes_no_history(db):
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver())
    before = db.execute("SELECT COUNT(*) AS n FROM verdict_history").fetchone()["n"]
    enrich.enrich(db, FakeResolver(), only_new=False)
    after = db.execute("SELECT COUNT(*) AS n FROM verdict_history").fetchone()["n"]
    assert after == before


# --- the report -----------------------------------------------------------


def test_a_name_that_starts_accepting_mail_is_the_headline(db):
    for host in ("urgent.com", "quiet.com"):
        store_host(db, host)
    enrich.enrich(db, FakeResolver())
    enrich.enrich(db, FakeResolver(per_name={("urgent.com", "MX"):
                                             (dnsq.OK, [(10, "mx.attacker.net")])}),
                  only_new=False)

    report = news.report(db, hours=24)
    assert "1 thing needs a decision" == report["headline"]
    assert [item["host"] for item in report["urgent"]] == ["urgent.com"]
    assert report["urgent"][0]["from"] == enrich.PARKED
    assert report["urgent"][0]["to"] == enrich.BEC_PREPARATION
    assert report["urgent"][0]["exchangers"] == ["mx.attacker.net"]


def test_one_urgent_thing_is_not_called_things(db):
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver())
    enrich.enrich(db, FakeResolver(per_name={("a.com", "MX"):
                                             (dnsq.OK, [(10, "m.x")])}),
                  only_new=False)
    assert "things" not in news.report(db, hours=24)["headline"]


def test_a_name_appears_once_however_many_ways_it_qualifies(db):
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver())
    enrich.enrich(db, FakeResolver(per_name={("a.com", "MX"):
                                             (dnsq.OK, [(10, "m.x")])}),
                  only_new=False)
    hosts = [item["host"] for item in news.report(db, hours=24)["urgent"]]
    assert hosts == ["a.com"]


def test_nothing_new_and_nobody_looked_are_different_statements(db):
    """The distinction this whole project refuses to lose."""
    quiet = news.report(db, hours=1)
    assert quiet["coverage"]["looked"] is False
    assert "nothing was asked" in quiet["headline"]

    db.execute(
        """INSERT INTO query_log (run_id, requirement_ids, connector,
               selector_type, selector_value, status, started_at)
           VALUES ('r1', '', 'dns', 'domain', 'a.com', 'empty_verified', ?)""",
        (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),),
    )
    db.commit()
    looked = news.report(db, hours=1)
    assert looked["coverage"]["looked"] is True
    assert "nothing changed, across 1 query" in looked["headline"]


def test_an_unsettled_window_is_not_reported_as_a_clean_zero(db):
    db.execute(
        """INSERT INTO query_log (run_id, requirement_ids, connector,
               selector_type, selector_value, status, started_at)
           VALUES ('r1', '', 'crtsh', 'domain', 'a.com', 'empty_unverified', ?)""",
        (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),),
    )
    db.commit()
    report = news.report(db, hours=1)
    assert report["coverage"]["unproven"] == 1


def test_infrastructure_never_appears_in_the_news(db):
    store_host(db, "a.com")
    enrich.enrich(db, FakeResolver(per_name={
        ("a.com", "A"): (dnsq.OK, ["1.2.3.4"]),
        ("a.com", "NS"): (dnsq.OK, ["ns1.parking.net"]),
    }))
    report = news.report(db, hours=24)
    hosts = {item["host"] for item in report["arrivals"]}
    hosts |= {item["host"] for item in report["first_verdicts"]}
    assert "ns1.parking.net" not in hosts


def test_the_window_defaults_to_the_run_before_last(db):
    now = dt.datetime.now(dt.timezone.utc)
    for offset, run in ((3, "old"), (2, "middle"), (1, "latest")):
        db.execute(
            """INSERT INTO collection_runs (id, started_at, finished_at, status,
                   requirements, planned, issued, observations)
               VALUES (?, ?, ?, 'ok', '', 0, 0, 0)""",
            (run, (now - dt.timedelta(hours=offset)).isoformat(timespec="seconds"),
             (now - dt.timedelta(hours=offset)).isoformat(timespec="seconds")),
        )
    db.commit()
    point = news.since_for(db)
    assert point.startswith((now - dt.timedelta(hours=2)).isoformat()[:13])


# --- the scheduler --------------------------------------------------------


def test_a_daily_requirement_is_due_after_a_day_not_after_a_day_and_a_half(db):
    """Due was asked of the staleness tolerance, so daily meant 37 hours."""
    R.load_pack(db, "requirements/nepal-financial", actor="t")
    R.set_enabled(db, "IR-01", True, actor="t")
    now = dt.datetime.now(dt.timezone.utc)

    def state(hours):
        db.execute("UPDATE requirements SET last_run_at = ? WHERE id = 'IR-01'",
                   ((now - dt.timedelta(hours=hours)).isoformat(),))
        db.commit()
        row = [r for r in R.listing(db) if r["id"] == "IR-01"][0]
        return R.is_due(row), R._is_stale(row)

    assert state(12) == (False, False)
    assert state(23) == (False, False)
    assert state(25) == (True, False), "a day has passed, so it is due"
    assert state(30) == (True, False), "due, and not yet late"
    assert state(40) == (True, True), "now it is genuinely late"


def test_a_requirement_that_runs_on_time_is_never_also_stale(db):
    R.load_pack(db, "requirements/nepal-financial", actor="t")
    R.set_enabled(db, "IR-01", True, actor="t")
    now = dt.datetime.now(dt.timezone.utc)
    db.execute("UPDATE requirements SET last_run_at = ? WHERE id = 'IR-01'",
               ((now - dt.timedelta(hours=24.5)).isoformat(),))
    db.commit()
    row = [r for r in R.listing(db) if r["id"] == "IR-01"][0]
    assert R.is_due(row) is True
    assert R._is_stale(row) is False


def test_a_manual_requirement_is_never_due_on_its_own(db):
    row = {"schedule": "manual", "last_run_at": None}
    assert R.is_due(row) is False


def test_a_requirement_that_has_never_run_is_due(db):
    row = {"schedule": "daily", "last_run_at": None}
    assert R.is_due(row) is True


# --- the timestamp bug ----------------------------------------------------


def test_sources_disagree_about_timestamps_so_the_column_does_not(db):
    """crt.sh gives a space and no timezone; RDAP gives a Z."""
    for value, given in (("cert.com", "2026-11-25 23:00:00"),
                         ("rdap.com", "2004-02-06T05:00:00Z")):
        normalise.record(db, base.Observation(
            type="hostname", value=value, connector="c", first_seen=given))
    stored = {r["canonical"]: r["first_seen"] for r in db.execute(
        "SELECT canonical, first_seen FROM collection_observations")}
    assert stored["cert.com"] == "2026-11-25T23:00:00+00:00"
    assert stored["rdap.com"] == "2004-02-06T05:00:00+00:00"


def test_a_certificate_seen_later_the_same_day_is_inside_the_window():
    """A space sorts before a T, so this read as older than the boundary."""
    boundary = "2026-11-24T02:38:34+00:00"
    assert news._inside("2026-11-24 23:00:00", boundary) is True
    assert news._inside("2026-11-24 05:00:00", boundary) is True
    assert news._inside("2026-11-24T23:00:00+00:00", boundary) is True


def test_something_before_the_boundary_stays_outside():
    boundary = "2026-11-24T02:38:34+00:00"
    assert news._inside("2026-11-24 01:00:00", boundary) is False
    assert news._inside("2026-11-20T10:00:00+00:00", boundary) is False


def test_an_undateable_name_is_shown_rather_than_hidden():
    """Whoever cannot be dated is exactly who should be looked at."""
    assert news._inside("", "2026-11-24T02:38:34+00:00") is True
    assert news._inside("not a date", "2026-11-24T02:38:34+00:00") is True


def test_a_name_from_a_certificate_appears_in_what_is_new(db):
    """The whole point of the report, and it was being dropped."""
    now = dt.datetime.now(dt.timezone.utc)
    inside = (now - dt.timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    normalise.record(db, base.Observation(
        type="hostname", value="laxmi-nid.example", connector="crtsh",
        first_seen=inside))
    db.commit()
    hosts = [item["host"] for item in news.arrivals(db, news.since_for(db, hours=24))]
    assert "laxmi-nid.example" in hosts


def test_one_query_is_not_called_queries(db):
    db.execute(
        """INSERT INTO query_log (run_id, requirement_ids, connector,
               selector_type, selector_value, status, started_at)
           VALUES ('r1', '', 'dns', 'domain', 'a.com', 'empty_verified', ?)""",
        (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),),
    )
    db.commit()
    headline = news.report(db, hours=1)["headline"]
    assert "1 query" in headline and "queries" not in headline


def test_the_arrival_limit_is_still_respected(db):
    now = dt.datetime.now(dt.timezone.utc)
    for index in range(12):
        normalise.record(db, base.Observation(
            type="hostname", value=f"host{index}.example", connector="c",
            first_seen=(now - dt.timedelta(minutes=index)).isoformat()))
    db.commit()
    got = news.arrivals(db, news.since_for(db, hours=24), limit=5)
    assert len(got) == 5
