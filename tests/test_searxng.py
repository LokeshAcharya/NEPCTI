"""The search connector, against the two failure shapes a real instance has.

Every free search API has closed: Brave's free tier ended in February 2026,
Google's Custom Search JSON closed to new customers in 2025 and ends on 1
January 2027, and Bing's is retired. A self-hosted SearXNG has no quota and no
key, which makes it the honest partial for platforms this tool cannot watch
directly.

It has two traps, and both are tested here against a fake instance rather than
asserted from a document. JSON output is **off by default**, so an unlisted
format answers 403; and the bot-detection limiter can return an **empty result
set with a 200**, which looks exactly like a quiet day. That is the crt.sh
lesson on another source, and it is why the canary exists.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from nepcti.connect import base, searxng


class _Handler(BaseHTTPRequestHandler):
    mode = "ok"

    def do_GET(self):          # noqa: N802
        if self.mode == "format_off":
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"Invalid format")
            return
        if self.mode == "limiter":
            # The trap: a 200 with no results, which a caller cannot tell
            # apart from a term nobody has written about.
            body = json.dumps({"results": []}).encode()
        elif self.mode == "not_json":
            body = b"<html>blocked</html>"
        else:
            body = json.dumps({"results": [
                {"url": "https://nabilbank-kyc.example/login",
                 "title": "Nabil Bank KYC", "content": "verify your account"},
                {"url": "https://discord.gg/abcd1234",
                 "title": "Nabil support", "content": "join"},
            ]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        return


@pytest.fixture
def instance():
    def start(mode):
        _Handler.mode = mode
        server = HTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, f"http://127.0.0.1:{server.server_port}"

    servers = []

    def make(mode="ok"):
        server, url = start(mode)
        servers.append(server)
        return searxng.SearxngConnector({"base_url": url, "timeout": 5.0})

    yield make
    for server in servers:
        server.shutdown()


def test_without_an_instance_it_says_so_rather_than_failing():
    connector = searxng.SearxngConnector({})
    assert connector.configured() is False
    assert connector.health().status == base.NEEDS_CREDENTIALS


def test_a_real_answer_becomes_observations(instance):
    connector = instance("ok")
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    assert result.status == base.OK
    values = {item.value for item in result.observations}
    assert any("nabilbank-kyc" in value for value in values), values


def test_the_limiter_returning_nothing_is_not_a_clean_zero(instance):
    """A 200 with no results looks exactly like a quiet day. Only a source
    proven to be answering may claim a verified empty, and the canary is what
    proves it: here the canary is served by the same silent instance, so the
    answer must be unverified."""
    connector = instance("limiter")
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    assert result.status == base.EMPTY_UNVERIFIED, result.status
    assert result.detail, "an unverified empty has to say why"


def test_json_being_off_is_a_failure_with_the_reason(instance):
    """`format: json` is off by default and an unlisted format answers 403."""
    connector = instance("format_off")
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    assert result.status == base.FAILED
    assert "403" in result.detail


def test_an_html_body_is_a_failure_and_never_an_empty_result(instance):
    connector = instance("not_json")
    result = connector.search(base.Selector(type="keyword", value="nabil"))
    assert result.status == base.FAILED
    assert "not JSON" in result.detail


def test_the_canary_is_not_a_brand(instance):
    """A canary runs on every empty answer, so a real brand would tell the
    instance's logs which institution is being watched."""
    assert "bank" not in searxng.SearxngConnector.CANARY.lower()
    assert searxng.SearxngConnector.CANARY == "wikipedia"


def test_a_healthy_instance_reports_what_the_canary_returned(instance):
    health = instance("ok").health()
    assert health.status == base.UP
    assert "canary" in health.detail
