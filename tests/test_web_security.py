"""Security tests for the console, one per OWASP Top Ten item that applies."""

import json
import re
from pathlib import Path

import pytest

from nepcti import config as config_module, ingest, store
from nepcti.web import create_app
from nepcti.web import security as web_security

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads((TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()

USER = "analyst"
PASSWORD = "a-long-enough-passphrase"

PROTECTED = [
    "/", "/check", "/posture", "/review", "/trust", "/audit",
    "/indicators", "/brands", "/brands/CB03", "/outputs", "/policy", "/tokens",
    "/learning", "/integrations",
]
STATE_CHANGING = [
    ("/review/decide", {"host": "example.org", "choice": "confirm", "label": "suspicious"}),
    ("/trust/add", {"domain": "example.org", "reason": "test", "kind": "legitimate"}),
    ("/trust/remove", {"domain": "example.org", "kind": "legitimate"}),
    ("/logout", {}),
    ("/outputs/write", {}),
    ("/tokens/create", {"name": "x"}),
    ("/tokens/revoke", {"name": "x"}),
    ("/learning/promote", {"host": "x.example", "asset": "corporate", "reason": "r"}),
    ("/integrations/test", {"host": "127.0.0.1", "port": "514"}),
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

    monkeypatch.setenv("NEPCTI_SECRET_KEY", "test-key-not-used-in-production")
    cfg = config_module.load(config_path)
    conn = store.init_db(cfg.db_path)
    web_security.init_schema(conn)
    ingest.ingest_all(conn, cfg.research_dir)
    web_security.set_password(conn, USER, PASSWORD)
    conn.close()

    web_security._attempts_by_address.clear()
    application = create_app(config_path)
    application.config.update(TESTING=True)
    return application


@pytest.fixture
def client(app):
    return app.test_client()


def token_from(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "no CSRF token in the page"
    return match.group(1)


def sign_in(client):
    page = client.get("/login").get_data(as_text=True)
    response = client.post("/login", data={
        "csrf_token": token_from(page), "username": USER, "password": PASSWORD,
    })
    assert response.status_code == 302
    return response


# --- A01 broken access control ---------------------------------------------

@pytest.mark.parametrize("path", PROTECTED)
def test_every_page_needs_a_session(client, path):
    response = client.get(path)
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


@pytest.mark.parametrize("path,data", STATE_CHANGING)
def test_state_changing_routes_need_a_session(client, path, data):
    response = client.post(path, data=data)
    assert response.status_code in (302, 400)
    if response.status_code == 302:
        assert "/login" in response.headers["Location"]


def test_signed_in_user_reaches_the_console(client):
    sign_in(client)
    assert client.get("/check").status_code == 200


# --- A07 authentication -----------------------------------------------------

def test_wrong_password_is_rejected_without_saying_which_half_was_wrong(client):
    page = client.get("/login").get_data(as_text=True)
    response = client.post("/login", data={
        "csrf_token": token_from(page), "username": USER, "password": "wrong-password",
    })
    body = response.get_data(as_text=True)
    assert response.status_code == 401
    assert "do not match" in body
    assert "username" not in body.lower().split("that username")[1][:40]


def test_unknown_user_gets_the_same_message_as_a_wrong_password(client):
    page = client.get("/login").get_data(as_text=True)
    first = client.post("/login", data={
        "csrf_token": token_from(page), "username": "nobody", "password": "x" * 20,
    }).get_data(as_text=True)
    assert "do not match" in first


def test_the_account_locks_after_repeated_failures(client):
    page = client.get("/login").get_data(as_text=True)
    token = token_from(page)
    messages = []
    for _ in range(web_security.MAX_FAILED_LOGINS + 1):
        messages.append(client.post("/login", data={
            "csrf_token": token, "username": USER, "password": "wrong-password",
        }).get_data(as_text=True))
    assert any("Locked" in m or "locked" in m for m in messages)
    # The right password is refused while the lock holds.
    after = client.post("/login", data={
        "csrf_token": token, "username": USER, "password": PASSWORD,
    })
    assert after.status_code == 401


def test_signing_out_revokes_the_session_server_side(client):
    sign_in(client)
    page = client.get("/check").get_data(as_text=True)
    client.post("/logout", data={"csrf_token": token_from(page)})
    response = client.get("/check")
    assert response.status_code == 302


def test_session_cookie_is_httponly_samesite_strict(client):
    response = sign_in(client)
    cookie = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie


def test_an_idle_session_expires(client, app):
    sign_in(client)
    cfg = app.config["NEPCTI"]
    conn = store.connect(cfg.db_path)
    conn.execute("UPDATE web_sessions SET last_seen = '2020-01-01T00:00:00'")
    conn.commit()
    conn.close()
    assert client.get("/check").status_code == 302


def test_passwords_are_hashed_with_scrypt_and_salted(app):
    cfg = app.config["NEPCTI"]
    conn = store.connect(cfg.db_path)
    stored = conn.execute(
        "SELECT password_hash FROM web_users WHERE username = ?", (USER,)
    ).fetchone()["password_hash"]
    conn.close()
    assert stored.startswith("scrypt$")
    assert PASSWORD not in stored
    assert web_security.verify_password(PASSWORD, stored)
    assert not web_security.verify_password("wrong-password", stored)
    assert web_security.hash_password(PASSWORD) != web_security.hash_password(PASSWORD)


def test_short_passwords_are_refused():
    assert web_security.password_problem("short") is not None
    assert web_security.password_problem("a-long-enough-passphrase") is None


# --- A08 CSRF ---------------------------------------------------------------

@pytest.mark.parametrize("path,data", STATE_CHANGING)
def test_a_post_without_a_token_is_refused(client, path, data):
    sign_in(client)
    response = client.post(path, data=data)
    assert response.status_code == 400


@pytest.mark.parametrize("path,data", STATE_CHANGING)
def test_a_post_with_a_wrong_token_is_refused(client, path, data):
    sign_in(client)
    response = client.post(path, data=dict(data, csrf_token="not-the-token"))
    assert response.status_code == 400


# --- A03 injection and output encoding --------------------------------------

def test_a_script_in_the_query_is_escaped(client):
    sign_in(client)
    payload = "<script>alert(1)</script>.com"
    body = client.get("/check", query_string={"q": payload}).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body


def test_a_quote_breaking_attempt_cannot_escape_an_attribute(client):
    sign_in(client)
    body = client.get(
        "/check", query_string={"q": '" onmouseover="alert(1)'}
    ).get_data(as_text=True)
    assert 'onmouseover="alert(1)"' not in body


def test_sql_metacharacters_in_a_name_do_nothing(client, app):
    sign_in(client)
    client.get("/check", query_string={"q": "x'; DROP TABLE indicators; --"})
    cfg = app.config["NEPCTI"]
    conn = store.connect(cfg.db_path)
    assert conn.execute("SELECT COUNT(*) AS n FROM indicators").fetchone()["n"] > 0
    conn.close()


def test_a_homoglyph_name_is_shown_in_punycode_not_as_the_lookalike(client):
    """The readable form is the deception, so it must not be the headline."""
    sign_in(client)
    host = "n" + chr(0x0430) + "bilbank.com"
    body = client.get("/check", query_string={"q": host}).get_data(as_text=True)
    assert "xn--" in body
    assert "Reads on screen as" in body


# --- A05 misconfiguration ---------------------------------------------------

def test_debug_is_off(app):
    assert app.debug is False


def test_security_headers_are_on_every_response(client):
    for response in (client.get("/login"), client.get("/check")):
        headers = response.headers
        assert "default-src 'self'" in headers["Content-Security-Policy"]
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["Referrer-Policy"] == "no-referrer"
        assert headers["Cache-Control"] == "no-store"


def test_the_policy_allows_no_inline_script(client):
    policy = client.get("/login").headers["Content-Security-Policy"]
    assert "unsafe-inline" not in policy
    assert "unsafe-eval" not in policy


def test_no_page_loads_a_third_party_asset(client):
    """No webfont, no CDN: a console must not tell anyone else which bank
    domains an analyst is looking at, and it has to work offline.

    Checks the attributes that actually fetch something. Example URLs inside
    documentation text are not asset loads, so greping the page for https://
    would be the wrong test.
    """
    from html.parser import HTMLParser

    class Assets(HTMLParser):
        FETCHING = {
            "script": ("src",), "img": ("src",), "iframe": ("src",),
            "video": ("src",), "audio": ("src",), "source": ("src",),
            "embed": ("src",), "object": ("data",), "link": ("href",),
        }

        def __init__(self):
            super().__init__()
            self.external = []

        def handle_starttag(self, tag, attrs):
            for key in self.FETCHING.get(tag, ()):
                for name, value in attrs:
                    if name.lower() != key or not value:
                        continue
                    if value.startswith(("http://", "https://", "//")):
                        self.external.append((tag, value))

    sign_in(client)
    for path in PROTECTED + ["/login"]:
        parser = Assets()
        parser.feed(client.get(path).get_data(as_text=True))
        assert parser.external == [], (path, parser.external)


def test_an_oversized_post_is_refused(client):
    sign_in(client)
    page = client.get("/trust").get_data(as_text=True)
    response = client.post("/trust/add", data={
        "csrf_token": token_from(page), "domain": "x" * 200000,
        "reason": "test", "kind": "legitimate",
    })
    assert response.status_code in (400, 413)


# --- A04 insecure design ----------------------------------------------------

def test_a_rejection_without_a_reason_is_refused(client):
    sign_in(client)
    page = client.get("/check", query_string={"q": "nabilbank-kyc-update.com"})
    response = client.post("/review/decide", data={
        "csrf_token": token_from(page.get_data(as_text=True)),
        "host": "nabilbank-kyc-update.com", "choice": "reject", "reason": "",
    })
    assert response.status_code == 400


def test_trusting_a_name_without_a_reason_is_refused(client):
    sign_in(client)
    page = client.get("/trust").get_data(as_text=True)
    response = client.post("/trust/add", data={
        "csrf_token": token_from(page), "domain": "example.org",
        "reason": "", "kind": "legitimate",
    })
    assert response.status_code == 400


def test_an_unknown_label_is_refused(client):
    sign_in(client)
    page = client.get("/review").get_data(as_text=True)
    response = client.post("/review/decide", data={
        "csrf_token": token_from(page), "host": "example.org",
        "choice": "confirm", "label": "definitely_evil", "reason": "x",
    })
    assert response.status_code == 400


def test_an_invalid_domain_cannot_be_trusted(client):
    sign_in(client)
    page = client.get("/trust").get_data(as_text=True)
    response = client.post("/trust/add", data={
        "csrf_token": token_from(page), "domain": "evil.com\ninjected",
        "reason": "trying it on", "kind": "legitimate",
    })
    assert response.status_code == 400


# --- A09 logging ------------------------------------------------------------

def test_sign_in_and_failures_are_logged(client, app):
    page = client.get("/login").get_data(as_text=True)
    token = token_from(page)
    client.post("/login", data={"csrf_token": token, "username": USER,
                                "password": "wrong-password"})
    client.post("/login", data={"csrf_token": token, "username": USER,
                                "password": PASSWORD})
    cfg = app.config["NEPCTI"]
    conn = store.connect(cfg.db_path)
    actions = {
        row["action"]
        for row in conn.execute("SELECT action FROM audit")
    }
    conn.close()
    assert "login" in actions
    assert "login_failed" in actions


def test_a_decision_through_the_console_is_logged_with_the_user(client, app):
    sign_in(client)
    host = "nabilbank-kyc-update.com"
    page = client.get("/check", query_string={"q": host}).get_data(as_text=True)
    client.post("/review/decide", data={
        "csrf_token": token_from(page), "host": host, "choice": "reject",
        "reason": "the bank says this is theirs",
    })
    cfg = app.config["NEPCTI"]
    conn = store.connect(cfg.db_path)
    row = conn.execute(
        "SELECT actor, rules_overridden FROM audit WHERE action = 'reject' "
        "AND host = ?", (host,)
    ).fetchone()
    conn.close()
    assert row["actor"] == USER
    assert "R08" in row["rules_overridden"]


# --- error handling ---------------------------------------------------------

def test_a_missing_page_gives_no_stack_trace(client):
    sign_in(client)
    response = client.get("/no-such-page")
    body = response.get_data(as_text=True)
    assert response.status_code == 404
    assert "Traceback" not in body
    assert "werkzeug" not in body.lower()


# --- the message screen -----------------------------------------------------

def test_writing_outputs_from_the_console_then_reading_the_page_back(client, app):
    """Covers the path that only exists once a manifest is on disk."""
    sign_in(client)
    page = client.get("/outputs").get_data(as_text=True)
    response = client.post("/outputs/write", data={"csrf_token": token_from(page)},
                           follow_redirects=True)
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "for blocking" in body

    again = client.get("/outputs")
    assert again.status_code == 200
    assert "nepcti.rpz" in again.get_data(as_text=True)

    out = app.config["NEPCTI"].out_dir
    assert (out / "manifest.json").exists()
    assert (out / "dns" / "nepcti.rpz").exists()

    conn = store.connect(app.config["NEPCTI"].db_path)
    actions = {row["action"] for row in conn.execute("SELECT action FROM audit")}
    conn.close()
    assert "emit" in actions


def test_a_token_created_in_the_console_is_shown_once_then_not_again(client):
    sign_in(client)
    page = client.get("/tokens").get_data(as_text=True)
    created = client.post("/tokens/create", data={
        "csrf_token": token_from(page), "name": "console-client",
    }, follow_redirects=True).get_data(as_text=True)
    assert "nepcti_" in created
    assert "console-client" in created
    assert "nepcti_" not in client.get("/tokens").get_data(as_text=True)


def test_promoting_a_name_needs_a_reason_and_a_real_asset_class(client):
    sign_in(client)
    page = client.get("/learning").get_data(as_text=True)
    token = token_from(page)
    assert client.post("/learning/promote", data={
        "csrf_token": token, "host": "vendor.example",
        "asset": "corporate", "reason": "",
    }).status_code == 400
    assert client.post("/learning/promote", data={
        "csrf_token": token, "host": "vendor.example",
        "asset": "not_a_class", "reason": "why",
    }).status_code == 400
    assert client.post("/learning/promote", data={
        "csrf_token": token, "host": "evil.com\ninjected",
        "asset": "corporate", "reason": "why",
    }).status_code == 400


# --- integrations -----------------------------------------------------------

def test_the_integrations_page_lists_every_system(client):
    sign_in(client)
    body = client.get("/integrations").get_data(as_text=True)
    for name in ("Wazuh", "Splunk", "Elastic", "BIND", "Squid", "Postfix",
                 "MISP feed", "Checking messages automatically"):
        assert name in body, name
    assert "watch" in body and "pretend" in body and "enforce" in body


def test_a_bad_siem_address_is_refused_before_anything_is_sent(client):
    sign_in(client)
    page = client.get("/integrations").get_data(as_text=True)
    token = token_from(page)
    for host, port in (("", "514"), ("evil.com\ninjected", "514"),
                       ("10.0.0.1", "0"), ("10.0.0.1", "not-a-port"),
                       ("10.0.0.1", "99999")):
        # The message is shown once, on the page the redirect lands on, so it
        # has to be read from that response rather than from a second request.
        body = client.post("/integrations/test", data={
            "csrf_token": token, "host": host, "port": port, "protocol": "udp",
        }, follow_redirects=True).get_data(as_text=True)
        assert ("Give the" in body or "not a usable" in body
                or "must be between" in body), (host, port)


def test_a_test_event_is_logged_either_way(client, app):
    sign_in(client)
    page = client.get("/integrations").get_data(as_text=True)
    client.post("/integrations/test", data={
        "csrf_token": token_from(page), "host": "127.0.0.1",
        "port": "9", "protocol": "udp",
    }, follow_redirects=True)
    conn = store.connect(app.config["NEPCTI"].db_path)
    rows = conn.execute(
        "SELECT actor, reason FROM audit WHERE action = 'siem_test'"
    ).fetchall()
    conn.close()
    assert rows
    assert rows[0]["actor"] == USER


# --- the requirements board -----------------------------------------------

def test_the_requirements_board_renders_with_nothing_loaded(client):
    sign_in(client)
    body = client.get("/requirements").get_data(as_text=True)
    assert "Nothing loaded yet" in body
    assert "nepcti requirement --load" in body


def test_the_board_shows_each_requirement_with_its_state_and_reasons(client, app):
    from nepcti import requirements as R

    conn = store.connect(app.config["NEPCTI"].db_path)
    R.load_pack(conn, "requirements/nepal-financial", actor=USER)
    R.set_enabled(conn, "IR-02", True, actor=USER)
    conn.close()

    sign_in(client)
    body = client.get("/requirements").get_data(as_text=True)
    assert "IR-02" in body and "IR-09" in body
    assert "Is someone preparing to receive mail as us?" in body
    assert "nobody has enabled this requirement yet" in body
    assert "says plainly when no" in body


def test_the_board_explains_both_kinds_of_empty(client, app):
    conn = store.connect(app.config["NEPCTI"].db_path)
    conn.execute(
        """INSERT INTO query_log (run_id, requirement_ids, connector,
               selector_type, selector_value, status, started_at)
           VALUES ('r1', 'IR-02', 'dns', 'domain', 'a.com', 'empty_unverified', '2026-01-01')"""
    )
    conn.commit()
    conn.close()

    sign_in(client)
    body = client.get("/requirements").get_data(as_text=True)
    assert "could not prove it was working" in body
    assert "never cached" in body


def test_the_board_shows_the_triage_classes_and_what_they_mean(client, app):
    from nepcti import normalise
    from nepcti.connect import base

    conn = store.connect(app.config["NEPCTI"].db_path)
    obs = normalise.record(
        conn, base.Observation(type="hostname", value="laxmi-nid.com",
                               connector="probe"))
    conn.execute(
        """UPDATE collection_observations SET enrichment = ?,
               triage_class = 'bec_preparation', triage_priority = 'high'
            WHERE id = ?""",
        ('{"mail": "present", "exchangers": ["mx.attacker.net"], '
         '"triage": {"class": "bec_preparation", "priority": "high", '
         '"meaning": "publishes a mail exchanger: set up to receive mail", '
         '"incomplete": false, "shared_owners": 0}}', obs["id"]),
    )
    conn.commit()
    conn.close()

    sign_in(client)
    # Urgent collection results are shown on the overview since 8 Dec 2026.
    # Since 17 Dec the row shows the plain reason; the internal class name
    # is not shown, and the full meaning is kept as the row's tooltip.
    body = client.get("/").get_data(as_text=True)
    assert "bec_preparation" not in body
    assert "publishes a mail exchanger" in body
    assert "set up to receive mail" in body
    assert "laxmi-nid.com" in body
    assert "mx.attacker.net" in body


def test_the_board_says_how_many_verdicts_rest_on_incomplete_evidence(client, app):
    from nepcti import normalise
    from nepcti.connect import base

    conn = store.connect(app.config["NEPCTI"].db_path)
    obs = normalise.record(
        conn, base.Observation(type="hostname", value="timedout.com",
                               connector="probe"))
    conn.execute(
        "UPDATE collection_observations SET enrichment = ? WHERE id = ?",
        ('{"triage": {"class": "unknown", "priority": "medium", '
         '"meaning": "not enough conclusive evidence to say", '
         '"incomplete": true, "shared_owners": 0}}', obs["id"]),
    )
    conn.commit()
    conn.close()

    sign_in(client)
    body = client.get("/requirements").get_data(as_text=True)
    assert "incomplete evidence" in body
    assert "rather than filed as parked" in body


def test_the_board_distinguishes_a_quiet_week_from_an_unobserved_one(client):
    sign_in(client)
    body = client.get("/requirements").get_data(as_text=True)
    assert "Since last time" in body
    assert "it is an unobserved one" in body


def test_the_board_shows_a_name_that_got_worse(client, app):
    from nepcti import dnsq, enrich, normalise
    from nepcti.connect import base

    class Fixed:
        usable = True

        def __init__(self, per=None):
            self.per = per or {}

        def _a(self, n, r):
            s, rec = self.per.get((n, r), (dnsq.NO_RECORD, []))
            return dnsq.Answer(name=n, rtype=r, status=s, records=rec)

        def query(self, n, r):
            return self._a(n, r)

        def addresses(self, n):
            return self._a(n, "A")

        def mx(self, n):
            return self._a(n, "MX")

        def txt(self, n):
            return self._a(n, "TXT")

    conn = store.connect(app.config["NEPCTI"].db_path)
    normalise.record(conn, base.Observation(type="hostname",
                                            value="laxmi-nid.example",
                                            connector="probe"))
    enrich.enrich(conn, Fixed())
    enrich.enrich(conn, Fixed({("laxmi-nid.example", "MX"):
                               (dnsq.OK, [(10, "mx.attacker.example")])}),
                  only_new=False)
    conn.close()

    sign_in(client)
    body = client.get("/requirements").get_data(as_text=True)
    assert "Got worse" in body
    assert "laxmi-nid.example" in body
    assert "mx.attacker.example" in body


def test_the_board_shows_which_sources_answer_which_requirement(client, app):
    from nepcti import requirements as R

    conn = store.connect(app.config["NEPCTI"].db_path)
    R.load_pack(conn, "requirements/nepal-financial", actor=USER)
    conn.close()

    sign_in(client)
    body = client.get("/requirements").get_data(as_text=True)
    assert "Collection coverage" in body
    assert "no source can answer this" in body
    assert "Installed but unasked" in body


# --- the console rebuilt around requirements ------------------------------

def seed_observation(app, host="laxmi-nid.example.com", with_mail=True):
    """One enriched observation, so the new screens have something to show."""
    from nepcti import dnsq, enrich, normalise
    from nepcti.connect import base

    class Fixed:
        usable = True

        def __init__(self, per=None):
            self.per = per or {}

        def _a(self, n, r):
            s, rec = self.per.get((n, r), (dnsq.NO_RECORD, []))
            return dnsq.Answer(name=n, rtype=r, status=s, records=rec)

        def query(self, n, r):
            return self._a(n, r)

        def addresses(self, n):
            return self._a(n, "A")

        def mx(self, n):
            return self._a(n, "MX")

        def txt(self, n):
            return self._a(n, "TXT")

    conn = store.connect(app.config["NEPCTI"].db_path)
    obs = normalise.record(conn, base.Observation(
        type="hostname", value=host, connector="crtsh", selector=host))
    conn.execute(
        """UPDATE collection_observations SET requirement_ids = '["IR-02"]'
            WHERE id = ?""", (obs["id"],))
    conn.execute(
        """INSERT INTO query_log (run_id, requirement_ids, connector,
               selector_type, selector_value, status, detail, started_at)
           VALUES ('r1', 'IR-02', 'crtsh', 'domain', ?, 'empty_unverified',
                   'the source could not prove it was answering',
                   '2026-11-24T00:00:00+00:00')""", (host,))
    conn.commit()
    per = {(host, "MX"): (dnsq.OK, [(10, "mx.attacker.example")])} \
        if with_mail else {}
    enrich.enrich(conn, Fixed(per))
    conn.close()
    return obs["id"]


def test_the_queue_groups_names_under_the_question_that_asked_for_them(client, app):
    from nepcti import requirements as R

    conn = store.connect(app.config["NEPCTI"].db_path)
    R.load_pack(conn, "requirements/nepal-financial", actor=USER)
    conn.close()
    seed_observation(app)

    sign_in(client)
    body = client.get("/queue").get_data(as_text=True)
    assert "<h1>Review</h1>" in body
    assert "IR-02" in body
    assert "Is someone preparing to receive mail as us?" in body
    assert "laxmi-nid.example.com" in body
    assert "mx.attacker.example" in body


def test_the_queue_can_be_narrowed_to_what_is_urgent(client, app):
    seed_observation(app)
    sign_in(client)
    assert "laxmi-nid.example.com" in \
        client.get("/queue?priority=high").get_data(as_text=True)
    assert "laxmi-nid.example.com" not in \
        client.get("/queue?priority=low").get_data(as_text=True)


def test_a_bad_priority_in_the_url_is_ignored_not_obeyed(client, app):
    seed_observation(app)
    sign_in(client)
    response = client.get("/queue?priority=../../etc/passwd")
    assert response.status_code == 200
    assert "laxmi-nid.example.com" in response.get_data(as_text=True)


def test_an_empty_queue_says_what_to_run(client):
    sign_in(client)
    body = client.get("/queue").get_data(as_text=True)
    assert "Nothing here yet" in body
    assert "nepcti run --due" in body


def test_the_evidence_chain_shows_the_whole_story_on_one_screen(client, app):
    obs_id = seed_observation(app)
    sign_in(client)
    body = client.get(f"/observation/{obs_id}").get_data(as_text=True)
    assert "laxmi-nid.example.com" in body
    assert "Which question asked for it" in body
    assert "IR-02" in body
    assert "What each source said" in body
    assert "crtsh" in body
    assert "What the enrichment found" in body
    assert "bec_preparation" in body


def test_the_evidence_chain_explains_an_unverified_empty(client, app):
    obs_id = seed_observation(app)
    sign_in(client)
    body = client.get(f"/observation/{obs_id}").get_data(as_text=True)
    assert "empty_unverified" in body
    assert "is not a zero" in body


def test_the_evidence_chain_names_what_was_discarded(client, app):
    from nepcti import normalise
    from nepcti.connect import base

    conn = store.connect(app.config["NEPCTI"].db_path)
    obs = normalise.record(conn, base.Observation(
        type="hostname", value="telegram-sourced.example.com",
        connector="telegram",
        extra={"channel": "somechannel", "message_body": "the whole post",
               "author": "Someone"}))
    conn.commit()
    conn.close()

    sign_in(client)
    body = client.get(f"/observation/{obs['id']}").get_data(as_text=True)
    assert "What was deliberately not kept" in body
    assert "message_body" in body
    assert "the whole post" not in body
    assert "Someone" not in body


def test_a_name_nobody_asked_for_says_so_rather_than_hiding_it(client, app):
    obs_id = seed_observation(app, host="unclaimed.example.com")
    conn = store.connect(app.config["NEPCTI"].db_path)
    conn.execute("UPDATE collection_observations SET requirement_ids = '[]' "
                 "WHERE id = ?", (obs_id,))
    conn.commit()
    conn.close()

    sign_in(client)
    body = client.get(f"/observation/{obs_id}").get_data(as_text=True)
    assert "No requirement claims this name" in body


def test_an_unknown_observation_is_a_not_found_not_a_crash(client):
    sign_in(client)
    assert client.get("/observation/obs-doesnotexist").status_code == 404


def test_the_feedback_screen_states_the_baseline_and_what_it_cannot_measure(client):
    sign_in(client)
    body = client.get("/feedback").get_data(as_text=True)
    assert "29" in body
    assert "connectipss-sample.dpdns.org" in body
    assert "What cannot be measured here" in body
    assert "rule_efficacy" in body


def test_the_feedback_window_is_clamped(client):
    sign_in(client)
    for value in ("0", "-5", "100000", "not-a-number"):
        assert client.get(f"/feedback?days={value}").status_code == 200


def nav_url(endpoint: str) -> str:
    """The path for an endpoint, without needing a request context."""
    return {
        "home": "/",
        "requirements_page": "/requirements",
        "check": "/check",
        "decision_queue": "/queue",
        "review_queue": "/review",
        "indicators_page": "/indicators",
        "brands_page": "/brands",
        "trust_list": "/trust",
        "policy_page": "/policy",
        "tokens_page": "/tokens",
        "outputs_page": "/outputs",
        "integrations_page": "/integrations",
        "feedback_page": "/feedback",
        "posture_page": "/posture",
        "learning_page": "/learning",
        "audit_log": "/audit",
    }[endpoint]


def test_the_root_is_the_overview(client):
    """Changed 8 Dec 2026: nobody could tell what had been found, so the root
    is an overview of findings and the lifecycle again."""
    sign_in(client)
    response = client.get("/")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Needs your decision" in body
    assert "Confirmed threats" in body
    assert "Is collection working?" in body


def test_the_navigation_is_six_screens_and_no_more(client):
    """D3: seventeen tabs where the design says six. The count is the test."""
    from html.parser import HTMLParser

    from nepcti.web import nav

    class Tabs(HTMLParser):
        def __init__(self):
            super().__init__()
            self.in_tabs = False
            self.hrefs = []

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "nav" and attrs.get("class") == "tabs":
                self.in_tabs = True
            elif tag == "a" and self.in_tabs and attrs.get("href"):
                self.hrefs.append(attrs["href"])

        def handle_endtag(self, tag):
            if tag == "nav":
                self.in_tabs = False

    sign_in(client)
    parser = Tabs()
    parser.feed(client.get("/requirements").get_data(as_text=True))
    assert len(parser.hrefs) == 6, parser.hrefs
    assert len(nav.SCREENS) == 6
    for href in parser.hrefs:
        assert client.get(href).status_code == 200, href


def test_every_panel_in_the_mapping_is_a_real_page(client):
    """The mapping is data, so a panel naming a dead endpoint would be silent.

    A screen with one panel shows no panel row, so only the screens that have
    a row are checked for their labels. The rest are checked for rendering,
    which is what a dead endpoint would fail.
    """
    from nepcti.web import nav

    sign_in(client)
    for screen in nav.SCREENS:
        for endpoint, label in screen["panels"]:
            response = client.get(nav_url(endpoint))
            assert response.status_code == 200, endpoint
            if len(screen["panels"]) > 1:
                assert label in response.get_data(as_text=True), (endpoint, label)


def test_a_panel_row_shows_its_siblings(client):
    """A screen with several panels has to say so, or they are unreachable."""
    sign_in(client)
    body = client.get("/feedback").get_data(as_text=True)
    assert 'class="panels"' in body
    assert "Our mail exposure" in body
    assert "What our network reaches" in body


def test_every_screen_marks_itself_as_current(client):
    """A tab nobody can see they are on is why seventeen went unnoticed."""
    from nepcti.web import nav

    sign_in(client)
    for screen in nav.SCREENS:
        assert nav.screen_for(screen["endpoint"]) == screen["key"]
    body = client.get("/audit").get_data(as_text=True)
    assert 'aria-current="page"' in body


def test_the_three_decision_states_are_one_page(client):
    """D3: three tabs over one population, measured on 30 November 2026."""
    sign_in(client)
    for path in ("/queue", "/review", "/indicators"):
        body = client.get(path).get_data(as_text=True)
        assert "<h1>Review</h1>" in body, path
        for label in ("Not yet checked", "Confirm or reject", "Decided"):
            assert label in body, (path, label)


def test_the_decide_state_says_how_many_it_is_hiding(client, app):
    """The old screen asked for forty names and said nothing about the rest."""
    sign_in(client)
    body = client.get("/review").get_data(as_text=True)
    assert "Showing" in body or "Nothing is waiting" in body


def test_the_triage_state_says_how_many_it_is_hiding(client, app):
    """Found by probing the live database: the filter read 896 above three
    hundred rows, which is the defect the decide state had just been fixed for.
    """
    from nepcti import normalise
    from nepcti.connect import base

    conn = store.connect(app.config["NEPCTI"].db_path)
    for n in range(310):
        normalise.record(conn, base.Observation(
            type="hostname", value=f"nabil-{n:04d}.example.com",
            connector="crtsh", selector="nabil"))
    conn.commit()
    conn.close()

    sign_in(client)
    body = client.get("/queue").get_data(as_text=True)
    assert "Showing 300 of" in body, "the cap has to be stated"
    assert "Show all" in body

    everything = client.get("/queue?all=1").get_data(as_text=True)
    assert "Showing 300 of" not in everything
    assert "nabil-0309.example.com" in everything


def test_a_decided_count_matches_the_table_under_it(client, app):
    """Found by probing the live database: the state filter showed the
    indicator count above a table of eighty watchlist rows.

    The counts are read from the database rather than written into the test,
    because the fixture already carries the research indicators and a hard
    number here would only assert the fixture.
    """
    import re

    conn = store.connect(app.config["NEPCTI"].db_path)
    for n in range(4):
        conn.execute(
            "INSERT OR REPLACE INTO indicators (host, kind, label, status) "
            "VALUES (?, 'watchlist', 'parked', 'active')",
            (f"parked-{n}.example.com",))
    conn.commit()
    counts = {row["kind"]: row["c"] for row in conn.execute(
        "SELECT kind, COUNT(*) AS c FROM indicators GROUP BY kind")}
    conn.close()
    assert counts.get("watchlist"), "the seeding did not take"

    sign_in(client)
    for kind in ("indicator", "watchlist"):
        body = client.get(f"/indicators?kind={kind}").get_data(as_text=True)
        links = {name: int(count) for name, count in
                 re.findall(r">(Confirmed threats|Watched lookalikes)\s*\((\d+)\)", body)}
        shown = int(re.search(r"<h2>(\d+) shown</h2>", body).group(1))
        assert shown == counts.get(kind, 0), (kind, shown, counts)
        assert links["Confirmed threats"] == counts.get("indicator", 0), links
        assert links["Watched lookalikes"] == counts.get("watchlist", 0), links
        # The state filter counts both kinds, because both have been decided.
        assert f"Decided ({sum(counts.values())})" in body

def test_the_log_screen_has_no_panel_row(client):
    """One panel is not a row of tabs, which is how seventeen happened."""
    sign_in(client)
    body = client.get("/audit").get_data(as_text=True)
    assert 'class="panels"' not in body


def test_the_evidence_chain_shows_what_the_rules_say(client, app):
    """The rules are the part of the chain that can actually act."""
    obs_id = seed_observation(app)
    sign_in(client)
    body = client.get(f"/observation/{obs_id}").get_data(as_text=True)
    assert "What the rules say" in body
    assert "under the current policy" in body
    assert "Only an analyst's confirmation can put a name on a block list" in body


def test_every_new_page_loads_no_third_party_asset(client, app):
    obs_id = seed_observation(app)
    sign_in(client)
    for path in ("/queue", "/feedback", f"/observation/{obs_id}"):
        body = client.get(path).get_data(as_text=True)
        for attribute in ('src="http', "src='http", 'href="http://',
                          'href="https://cdn'):
            assert attribute not in body, (path, attribute)


# --- claims, which are assertions and not evidence --------------------------

def test_a_claim_is_shown_to_a_person_and_marked_as_an_assertion(client, app):
    """The prose arm's output reaches the analyst, and reads as a claim.

    The decision screen renders the claims table only when the prose arm has
    run, because an engine database without it must still render. That branch
    is exercised by every other console test; this one exercises the other.
    """
    import datetime as dt
    import json as jsonlib

    from nepcti.prose import store as prose_store

    conn = store.connect(app.config["NEPCTI"].db_path)
    prose_store.init_schema(conn)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    conn.execute(
        "INSERT INTO prose_items (id, source, source_detail, published_at,"
        " ingested_at, content_hash, ref, status, minimised)"
        " VALUES ('item1','telegram','a_channel',?,?,'hash1',"
        "'t.me/s/a_channel/7','processed',?)",
        (now, now, jsonlib.dumps(["text", "author"])))
    conn.execute(
        "INSERT INTO claims (id, item_id, asset_id, asset_score, claim_type,"
        " reliability, credibility, ambiguous, created_at)"
        " VALUES ('claim1','item1','CB10',0.9,'access_for_sale','D',4,1,?)",
        (now,))
    conn.commit()
    conn.close()

    sign_in(client)
    body = client.get("/review").get_data(as_text=True)
    assert "Claims from channels and leak sites" in body
    assert "not proof" in body
    assert "D4" in body, "the Admiralty grade has to be shown"
    assert "access_for_sale" in body
    assert "shared by" in body, "an ambiguous attribution has to say so"


def test_a_claim_never_reaches_an_output_file(client, app):
    """The hard rule: an assertion earns no place in anything a machine reads."""
    import datetime as dt
    import json as jsonlib

    from nepcti import emit
    from nepcti.prose import store as prose_store

    conn = store.connect(app.config["NEPCTI"].db_path)
    prose_store.init_schema(conn)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    conn.execute(
        "INSERT OR IGNORE INTO prose_items (id, source, source_detail,"
        " ingested_at, content_hash, ref, status, minimised)"
        " VALUES ('item2','telegram','a_channel',?,'hash2','ref2','processed',?)",
        (now, jsonlib.dumps(["text"])))
    conn.execute(
        "INSERT OR IGNORE INTO claims (id, item_id, asset_id, asset_score,"
        " claim_type, reliability, credibility, ambiguous, created_at)"
        " VALUES ('claim2','item2','CB10',0.9,'database_for_sale','E',5,0,?)",
        (now,))
    conn.commit()
    entries = emit.selection(conn)
    conn.close()

    hosts = {entry.host for entry in entries}
    assert not any("database_for_sale" in host for host in hosts)
    assert "claim2" not in str(hosts)


# --- the front door, D2 ----------------------------------------------------
#
# There was no way in the console to upload a requirement, enable one, or
# start a run, so a stakeholder could only read what somebody produced in a
# terminal. Everything here goes through the same loader the command line
# uses, so validation and versioning cannot drift between them.

GOOD_REQUIREMENT = """
id: IR-UP1
question: Is an uploaded requirement loaded correctly?
rationale: A fixture for the upload path.
owner: Tester
priority: 2
protects: [institution]
asset_scope:
  types: [domain]
selectors:
  - generator: identity
fixtures:
  - name: one of our own domains
    value: nabilbank.com
    type: domain
    satisfies: true
  - name: somebody else's
    value: unrelated.example
    type: domain
    satisfies: false
needs:
  - dns_evidence
connectors: auto
enrichment: [dns_a]
schedule: weekly
acceptance: answered within a week
outputs: [queue]
"""


def test_an_uploaded_requirement_arrives_switched_off(client, app):
    """Loading a pack must never start collecting by itself."""
    import io as _io

    sign_in(client)
    page = client.get("/requirements").get_data(as_text=True)
    assert "enctype=\"multipart/form-data\"" in page, "there is no upload form"
    token = token_from(page)

    response = client.post("/requirements/upload", data={
        "csrf_token": token,
        "pack": (_io.BytesIO(GOOD_REQUIREMENT.encode()), "ir-up1.yml"),
    }, content_type="multipart/form-data", follow_redirects=True)
    body = response.get_data(as_text=True)
    assert "1 new" in body, body[-400:]
    assert "switched off" in body

    conn = store.connect(app.config["NEPCTI"].db_path)
    row = conn.execute(
        "SELECT enabled FROM requirements WHERE id = 'IR-UP1'").fetchone()
    conn.close()
    assert row is not None, "the requirement was not stored"
    assert row["enabled"] == 0


def test_a_requirement_that_does_not_validate_loads_nothing(client, app):
    import io as _io

    sign_in(client)
    token = token_from(client.get("/requirements").get_data(as_text=True))
    response = client.post("/requirements/upload", data={
        "csrf_token": token,
        "pack": (_io.BytesIO(b"id: IR-BAD\nquestion: no other field\n"),
                 "ir-bad.yml"),
    }, content_type="multipart/form-data", follow_redirects=True)
    body = response.get_data(as_text=True)
    assert "Refused" in body or "Nothing was loaded" in body

    conn = store.connect(app.config["NEPCTI"].db_path)
    row = conn.execute(
        "SELECT 1 FROM requirements WHERE id = 'IR-BAD'").fetchone()
    conn.close()
    assert row is None


def test_a_zip_that_points_outside_itself_is_refused(client, app):
    """A zip entry naming `..` is telling us something about itself, so it is
    refused rather than cleaned."""
    import io as _io
    import zipfile

    buffer = _io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../escaped.yml", GOOD_REQUIREMENT)
    buffer.seek(0)

    sign_in(client)
    token = token_from(client.get("/requirements").get_data(as_text=True))
    response = client.post("/requirements/upload", data={
        "csrf_token": token,
        "pack": (buffer, "evil.zip"),
    }, content_type="multipart/form-data", follow_redirects=True)
    assert "outside itself" in response.get_data(as_text=True)
    assert not Path("/tmp/escaped.yml").exists()


def test_a_file_that_is_not_a_requirement_is_refused(client):
    import io as _io

    sign_in(client)
    token = token_from(client.get("/requirements").get_data(as_text=True))
    response = client.post("/requirements/upload", data={
        "csrf_token": token,
        "pack": (_io.BytesIO(b"whatever"), "notes.txt"),
    }, content_type="multipart/form-data", follow_redirects=True)
    assert ".yml" in response.get_data(as_text=True)


def test_uploading_needs_a_session_and_a_token(client):
    response = client.post("/requirements/upload", data={})
    assert response.status_code in (302, 400, 401, 403)


def test_a_requirement_can_be_enabled_and_switched_off(client, app):
    """Uploaded first, because a skipped test proves nothing: the point is
    that a stakeholder can enable the thing they just loaded."""
    import io as _io

    sign_in(client)
    token = token_from(client.get("/requirements").get_data(as_text=True))
    client.post("/requirements/upload", data={
        "csrf_token": token,
        "pack": (_io.BytesIO(GOOD_REQUIREMENT.encode()), "ir-up1.yml"),
    }, content_type="multipart/form-data", follow_redirects=True)

    def enabled_now():
        conn = store.connect(app.config["NEPCTI"].db_path)
        row = conn.execute(
            "SELECT enabled FROM requirements WHERE id = 'IR-UP1'").fetchone()
        conn.close()
        return None if row is None else row["enabled"]

    assert enabled_now() == 0, "an uploaded requirement must arrive switched off"

    client.post("/requirements/IR-UP1/enable",
                data={"csrf_token": token, "enabled": "1"},
                follow_redirects=True)
    assert enabled_now() == 1

    client.post("/requirements/IR-UP1/enable",
                data={"csrf_token": token, "enabled": "0"},
                follow_redirects=True)
    assert enabled_now() == 0


def test_a_second_run_is_refused_while_one_is_going(client, app):
    """The budget is spent once, and two runs in a day spend a daily
    allowance twice."""
    from nepcti.web import app as app_module

    sign_in(client)
    token = token_from(client.get("/requirements").get_data(as_text=True))
    app_module._run_state.update({"running": True, "started_at": "now",
                                  "actor": "someone"})
    try:
        response = client.post("/requirements/run",
                               data={"csrf_token": token, "minutes": "5"},
                               follow_redirects=True)
        assert "already going" in response.get_data(as_text=True)
    finally:
        app_module._run_state.update({"running": False})


# --- hardening, 19 Dec 2026 ---------------------------------------------------

def test_an_unknown_host_is_refused(client):
    """DNS rebinding: a website points its own name at 127.0.0.1."""
    for host in ("evil.example", "evil.example:8787", "127.0.0.1.evil.example"):
        assert client.get("/login", headers={"Host": host}).status_code == 400
    for host in ("127.0.0.1:8787", "localhost:8787", "[::1]:8787"):
        assert client.get("/login", headers={"Host": host}).status_code == 200
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_a_post_from_another_site_is_refused_even_with_the_token(client):
    sign_in(client)
    token = token_from(client.get("/check").get_data(as_text=True))
    for headers in ({"Origin": "https://evil.example"},
                    {"Origin": "null", "Sec-Fetch-Site": "cross-site"},
                    {"Sec-Fetch-Site": "same-site"}):
        response = client.post("/logout", data={"csrf_token": token}, headers=headers)
        assert response.status_code == 400
    response = client.post("/logout", data={"csrf_token": token},
                           # What Edge really sends from a no-referrer page.
                           headers={"Origin": "null",
                                    "Sec-Fetch-Site": "same-origin"})
    assert response.status_code == 302


def test_signing_in_needs_the_form_token(client):
    response = client.post("/login", data={"username": USER, "password": PASSWORD})
    assert response.status_code == 400


def test_changing_the_password_ends_open_sessions(client, app):
    sign_in(client)
    assert client.get("/check").status_code == 200
    conn = store.connect(app.config["NEPCTI"].db_path)
    web_security.set_password(conn, USER, "another-long-passphrase")
    conn.close()
    assert client.get("/check").status_code == 302


def test_a_filename_with_nothing_safe_in_it_is_refused_not_a_crash(client):
    import io
    sign_in(client)
    token = token_from(client.get("/check").get_data(as_text=True))
    response = client.post("/requirements/upload", data={
        "csrf_token": token, "pack": (io.BytesIO(b"x"), "___")})
    assert response.status_code == 302


def test_serving_beyond_this_machine_needs_tls(capsys, app, tmp_path):
    from nepcti import cli
    code = cli.main(["--config", str(tmp_path / "nepcti.json"),
                     "serve", "--host", "0.0.0.0"])
    assert code == 2
    assert "TLS" in capsys.readouterr().err
