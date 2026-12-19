"""API tests. The two properties that matter most are that it cannot be driven
from a browser session, and that no token can change anything."""

import json
import re
from pathlib import Path

import pytest

from nepcti import config as config_module, ingest, store
from nepcti.web import api as web_api
from nepcti.web import create_app
from nepcti.web import security as web_security

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()

USER = "analyst"
PASSWORD = "a-long-enough-passphrase"

WRITE_PATHS = [
    ("/api/verdict", "post"),
    ("/api/confirm", "post"),
    ("/api/trust", "post"),
    ("/api/policy", "post"),
    ("/api/indicators", "post"),
]


@pytest.fixture
def app(tmp_path, monkeypatch):
    if not (RESEARCH / "misp_out").exists():
        pytest.skip(f"research data not found at {RESEARCH}")
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp_path / "nepcti.db")
    payload["out_dir"] = str(tmp_path / "out")
    config_path = tmp_path / "nepcti.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setenv("NEPCTI_SECRET_KEY", "test-key")

    cfg = config_module.load(config_path)
    conn = store.init_db(cfg.db_path)
    web_security.init_schema(conn)
    web_api.init_schema(conn)
    ingest.ingest_all(conn, cfg.research_dir)
    web_security.set_password(conn, USER, PASSWORD)
    token = web_api.create_token(conn, "test-client")
    conn.close()

    web_security._attempts_by_address.clear()
    web_api._calls.clear()
    application = create_app(config_path)
    application.config.update(TESTING=True)
    application.config["TEST_TOKEN"] = token
    return application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def auth(app):
    return {"Authorization": f"Bearer {app.config['TEST_TOKEN']}"}


# --- authentication ---------------------------------------------------------

def test_no_token_is_refused(client):
    response = client.post("/api/verdict", json={"host": "example.org"})
    assert response.status_code == 401
    assert "bearer token" in response.get_json()["error"].lower()


def test_a_wrong_token_is_refused(client):
    response = client.post(
        "/api/verdict", json={"host": "example.org"},
        headers={"Authorization": "Bearer nepcti_not-a-real-token"},
    )
    assert response.status_code == 401


def test_a_valid_token_works(client, auth):
    response = client.get("/api/health", headers=auth)
    assert response.status_code == 200
    assert response.get_json()["token"] == "test-client"


def test_a_browser_session_does_not_authenticate_the_api(client):
    """Otherwise any page the analyst visits could drive the API from their
    browser, which is cross-site request forgery with extra steps."""
    page = client.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    client.post("/login", data={
        "csrf_token": token, "username": USER, "password": PASSWORD,
    })
    assert client.get("/check").status_code == 200  # the session does work

    response = client.post("/api/verdict", json={"host": "example.org"})
    assert response.status_code == 401


def test_a_revoked_token_stops_working(app, client, auth):
    assert client.get("/api/health", headers=auth).status_code == 200
    conn = store.connect(app.config["NEPCTI"].db_path)
    assert web_api.revoke_token(conn, "test-client") == 1
    conn.close()
    assert client.get("/api/health", headers=auth).status_code == 401


def test_only_the_digest_of_a_token_is_stored(app):
    token = app.config["TEST_TOKEN"]
    conn = store.connect(app.config["NEPCTI"].db_path)
    row = conn.execute(
        "SELECT token_hash FROM api_tokens WHERE name = 'test-client'"
    ).fetchone()
    conn.close()
    assert token not in row["token_hash"]
    assert len(row["token_hash"]) == 64


def test_creating_a_token_twice_replaces_it(app):
    conn = store.connect(app.config["NEPCTI"].db_path)
    first = web_api.create_token(conn, "rotating")
    second = web_api.create_token(conn, "rotating")
    conn.close()
    assert first != second


def test_a_token_needs_a_name():
    conn = store.connect(":memory:")
    web_api.init_schema(conn)
    with pytest.raises(ValueError):
        web_api.create_token(conn, "   ")


# --- read only --------------------------------------------------------------

@pytest.mark.parametrize("path,method", WRITE_PATHS)
def test_the_api_exposes_no_way_to_change_anything(client, auth, path, method):
    """Every state-changing path either does not exist or is not a write.

    /api/verdict is a POST because a hostname goes in a body rather than a URL,
    but it stores nothing.
    """
    response = getattr(client, method)(path, json={}, headers=auth)
    assert response.status_code in (400, 404, 405), (path, response.status_code)


def test_a_verdict_call_changes_no_stored_state(app, client, auth):
    conn = store.connect(app.config["NEPCTI"].db_path)
    before = {
        table: conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
        for table in ("indicators", "allowlist", "audit", "verdicts", "labels")
    }
    conn.close()
    client.post("/api/verdict", json={"host": "nabilbank-kyc-update.com"},
                headers=auth)
    conn = store.connect(app.config["NEPCTI"].db_path)
    after = {
        table: conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
        for table in ("indicators", "allowlist", "audit", "verdicts", "labels")
    }
    conn.close()
    assert before == after


# --- the answers ------------------------------------------------------------

def test_a_verdict_carries_the_action_and_the_reasons(client, auth):
    response = client.post(
        "/api/verdict",
        json={"host": "connectipss-sample.dpdns.org", "asset_class": "corporate"},
        headers=auth,
    )
    payload = response.get_json()
    assert payload["action"] == "block"
    assert payload["host"] == "connectipss-sample.dpdns.org"
    assert "R07" in [finding["rule"] for finding in payload["findings"]]
    assert all(finding["reason"] for finding in payload["findings"])


def test_an_official_domain_comes_back_allowed(client, auth):
    payload = client.post("/api/verdict", json={"host": "nabilbank.com"},
                          headers=auth).get_json()
    assert payload["action"] == "allow"
    assert payload["trusted"] is True


def test_a_batch_call_answers_each_host(client, auth):
    hosts = ["nabilbank.com", "connectipss-sample.dpdns.org", "example.org"]
    payload = client.post("/api/verdicts", json={"hosts": hosts},
                          headers=auth).get_json()
    assert payload["count"] == 3
    assert [item["host"] for item in payload["results"]] == hosts


def test_a_batch_is_capped(client, auth):
    response = client.post(
        "/api/verdicts",
        json={"hosts": [f"host{i}.example" for i in range(web_api.MAX_BATCH + 1)]},
        headers=auth,
    )
    assert response.status_code == 400


def test_an_unknown_asset_class_is_refused_and_lists_the_real_ones(client, auth):
    response = client.post(
        "/api/verdict", json={"host": "example.org", "asset_class": "nope"},
        headers=auth,
    )
    assert response.status_code == 400
    assert "corporate" in response.get_json()["asset_classes"]


def test_the_indicator_feed_matches_the_emitted_selection(client, auth):
    payload = client.get("/api/indicators?confirmed=1", headers=auth).get_json()
    assert payload["count"] == 4
    assert all(item["action"] == "block" for item in payload["indicators"])
    assert all(item["reason"] for item in payload["indicators"])


def test_the_posture_endpoint_answers_even_with_nothing_audited(client, auth):
    payload = client.get("/api/posture", headers=auth).get_json()
    assert "by_sector" in payload


def test_a_missing_endpoint_answers_json_not_html(client, auth):
    response = client.get("/api/nope", headers=auth)
    assert response.status_code == 404
    assert response.is_json


# --- hostile input ----------------------------------------------------------

@pytest.mark.parametrize("host", [
    "evil.com\ninjected", "../../etc/passwd", "<script>alert(1)</script>",
    "x" * 5000, "", "   ",
])
def test_hostile_hosts_are_answered_or_refused_but_never_crash(client, auth, host):
    response = client.post("/api/verdict", json={"host": host}, headers=auth)
    assert response.status_code in (200, 400)
    if response.status_code == 200:
        assert response.get_json()["action"] in ("allow", "monitor", "alert", "block")


def test_a_non_json_body_is_refused_politely(client, auth):
    response = client.post("/api/verdict", data="not json", headers=auth)
    assert response.status_code == 400
    assert response.is_json


def test_an_oversized_body_is_refused(client, auth):
    response = client.post(
        "/api/verdict", json={"host": "x" * (web_api.MAX_BODY + 1000)}, headers=auth
    )
    assert response.status_code in (400, 413)


# --- headers and limits -----------------------------------------------------

def test_no_cors_header_is_sent(client, auth):
    """A browser on another site must not be able to read these answers."""
    response = client.get("/api/health", headers=auth)
    assert "Access-Control-Allow-Origin" not in response.headers


def test_answers_are_not_cached(client, auth):
    response = client.get("/api/health", headers=auth)
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_the_rate_limit_applies_per_token(client, auth):
    web_api._calls.clear()
    for _ in range(web_api.RATE_LIMIT):
        client.get("/api/health", headers=auth)
    response = client.get("/api/health", headers=auth)
    assert response.status_code == 429
    web_api._calls.clear()


def test_a_token_records_that_it_was_used(app, client, auth):
    client.get("/api/health", headers=auth)
    conn = store.connect(app.config["NEPCTI"].db_path)
    row = conn.execute(
        "SELECT last_used, calls FROM api_tokens WHERE name = 'test-client'"
    ).fetchone()
    conn.close()
    assert row["last_used"]
    assert row["calls"] >= 1
