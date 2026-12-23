"""The machine-readable API, for a SIEM to ask about a name on the spot.

Two decisions shape this, and both are deliberate rather than incidental.

**The API is read-only, and no token can change anything.** There is no scope
that confirms an indicator, trusts a domain or edits a policy. Machines ask
questions; people make decisions (PLAN.md D3). A compromised SIEM collector can
therefore read intelligence it was already given, and nothing more.

**A bearer token, never the browser session.** If the API accepted the session
cookie, any page the analyst visited could make their browser call it, which is
cross-site request forgery with extra steps. So a session is refused here even
when one is present, and no CORS header is ever sent, so a browser cannot read
a response cross-origin either.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque

from flask import Blueprint, g, jsonify, request

from .. import policy as policy_module, rules, safety

MAX_BATCH = 50
MAX_BODY = 64 * 1024
RATE_LIMIT = 600
RATE_WINDOW_SECONDS = 60

_calls = defaultdict(deque)

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  token_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT,
  last_used TEXT,
  calls INTEGER NOT NULL DEFAULT 0,
  revoked INTEGER NOT NULL DEFAULT 0
);
"""


def init_schema(conn) -> None:
    """Create the API token table if it does not exist."""
    conn.executescript(SCHEMA)
    conn.commit()


def _now() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat()


def _digest(token: str) -> str:
    """A token is 256 bits of randomness, so a single SHA-256 is right here.

    Stretching is for passwords, which are guessable; it would only slow down
    every legitimate call.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_token(conn, name: str, actor: str = "cli") -> str:
    """Make a token and return it once. Only its digest is stored."""
    init_schema(conn)
    name = safety.strip_control(name or "").strip()[:60]
    if not name:
        raise ValueError("give the token a name, so it can be revoked by name later")
    token = "nepcti_" + secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO api_tokens (name, token_hash, created_at, created_by) "
        "VALUES (?, ?, ?, ?) "
        "ON CONFLICT(name) DO UPDATE SET token_hash = excluded.token_hash, "
        "created_at = excluded.created_at, created_by = excluded.created_by, "
        "revoked = 0, calls = 0, last_used = NULL",
        (name, _digest(token), _now(), actor),
    )
    conn.commit()
    return token


def revoke_token(conn, name: str) -> int:
    """Revoke every live token with this name; returns how many were revoked."""
    init_schema(conn)
    cursor = conn.execute(
        "UPDATE api_tokens SET revoked = 1 WHERE name = ? AND revoked = 0", (name,)
    )
    conn.commit()
    return cursor.rowcount


def listing(conn) -> list:
    """Return the tokens with their usage, never the secret values."""
    init_schema(conn)
    return [dict(row) for row in conn.execute(
        "SELECT id, name, created_at, created_by, last_used, calls, revoked "
        "FROM api_tokens ORDER BY name"
    )]


def _presented_token() -> str:
    header = request.headers.get("Authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return ""


def _authenticate(conn):
    """Returns (token_row, problem)."""
    presented = _presented_token()
    if not presented:
        return None, "Send a bearer token in the Authorization header."
    digest = _digest(presented)
    rows = conn.execute(
        "SELECT * FROM api_tokens WHERE revoked = 0"
    ).fetchall()
    for row in rows:
        if hmac.compare_digest(row["token_hash"], digest):
            conn.execute(
                "UPDATE api_tokens SET last_used = ?, calls = calls + 1 WHERE id = ?",
                (_now(), row["id"]),
            )
            conn.commit()
            return row, None
    return None, "That token is not valid."


def _throttled(name: str) -> bool:
    now = time.monotonic()
    calls = _calls[name]
    while calls and now - calls[0] > RATE_WINDOW_SECONDS:
        calls.popleft()
    if len(calls) >= RATE_LIMIT:
        return True
    calls.append(now)
    return False


def _verdict_json(verdict) -> dict:
    return {
        "host": verdict.host,
        "asset_class": verdict.asset_class,
        "action": verdict.action,
        "trusted": verdict.trusted,
        "trust_reason": verdict.trust_reason or None,
        "findings": [
            {
                "rule": finding.rule_id,
                "name": finding.name,
                "confidence": finding.confidence,
                "reason": safety.strip_control(finding.reason),
            }
            for finding in verdict.findings
        ],
        "overruled": [finding.rule_id for finding in verdict.suppressed],
    }


def build(connect) -> Blueprint:
    """Build the read-only JSON API that a SIEM can query with a bearer token."""
    api = Blueprint("api", __name__, url_prefix="/api")

    @api.before_request
    def authenticate():
        """Accept only a valid bearer token, and apply the per-token rate limit."""
        init_schema(g.conn)
        # A browser session is deliberately not accepted here.
        row, problem = _authenticate(g.conn)
        if problem:
            return jsonify({"error": problem}), 401
        if _throttled(row["name"]):
            return jsonify({
                "error": f"Over {RATE_LIMIT} calls a minute for this token."
            }), 429
        g.token = row["name"]
        length = request.content_length or 0
        if length > MAX_BODY:
            return jsonify({"error": "Body too large."}), 413
        return None

    @api.after_request
    def headers(response):
        """Stop caching and content sniffing, and send no cross-origin permission."""
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        # No Access-Control-Allow-Origin, on purpose: a browser on another
        # site must not be able to read these answers.
        response.headers.pop("Access-Control-Allow-Origin", None)
        return response

    @api.get("/health")
    def health():
        """Confirm the API is up and which token was used."""
        return jsonify({"status": "ok", "token": g.token})

    @api.post("/verdict")
    def verdict():
        """Return the verdict for one host on a given type of machine."""
        payload = request.get_json(silent=True) or {}
        host = safety.truncate_input(payload.get("host", "")).strip()
        asset = payload.get("asset_class") or policy_module.DEFAULT_ASSET_CLASS
        if not host:
            return jsonify({"error": "Send {\"host\": \"...\"}."}), 400
        if asset not in g.policy.asset_classes:
            return jsonify({
                "error": "Unknown asset_class.",
                "asset_classes": g.policy.asset_classes,
            }), 400
        result = rules.evaluate(g.conn, host, asset, pol=g.policy)
        return jsonify(_verdict_json(result))

    @api.post("/verdicts")
    def verdicts():
        """Return verdicts for a list of hosts, up to a fixed limit."""
        payload = request.get_json(silent=True) or {}
        hosts = payload.get("hosts")
        asset = payload.get("asset_class") or policy_module.DEFAULT_ASSET_CLASS
        if not isinstance(hosts, list) or not hosts:
            return jsonify({"error": "Send {\"hosts\": [\"...\"]}."}), 400
        if len(hosts) > MAX_BATCH:
            return jsonify({"error": f"At most {MAX_BATCH} hosts per call."}), 400
        if asset not in g.policy.asset_classes:
            return jsonify({"error": "Unknown asset_class."}), 400
        context = rules.Context(g.conn)
        results = []
        for item in hosts:
            host = safety.truncate_input(str(item)).strip()
            if not host:
                continue
            results.append(_verdict_json(
                rules.evaluate(g.conn, host, asset, context=context, pol=g.policy)
            ))
        return jsonify({"results": results, "count": len(results)})

    @api.get("/indicators")
    def indicators():
        """Return the current indicators, or only confirmed blocks when asked."""
        from .. import emit

        confirmed_only = request.args.get("confirmed") == "1"
        entries = emit.selection(g.conn, include_variants=not confirmed_only)
        if confirmed_only:
            entries = emit.blocks(entries)
        return jsonify({
            "count": len(entries),
            "indicators": [
                {
                    "host": entry.host,
                    "action": entry.action,
                    "label": entry.label,
                    "confidence": entry.confidence,
                    "source": entry.source,
                    "status": entry.status,
                    "brand": entry.brand_id or None,
                    "reason": entry.reason,
                }
                for entry in entries
            ],
        })

    @api.get("/posture")
    def posture_summary():
        """Return the mail posture summary by sector."""
        from .. import posture as posture_module

        posture_module.init_schema(g.conn)
        return jsonify({"by_sector": posture_module.by_sector(g.conn)})

    @api.errorhandler(404)
    def missing(_error):
        """Answer unknown endpoints with JSON, not an HTML page."""
        return jsonify({"error": "No such endpoint."}), 404

    @api.errorhandler(500)
    def failed(_error):
        """Answer server errors with a short JSON message that reveals nothing internal."""
        return jsonify({"error": "Something went wrong."}), 500

    return api
