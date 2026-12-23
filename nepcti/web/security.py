"""Web security controls, mapped to the OWASP Top Ten (2021).

A01 Broken access control    every route but the login page requires a session,
                             checked server side on each request
A02 Cryptographic failures   scrypt password hashing, a 32 byte signing key held
                             in a file only its owner can read
A03 Injection                parameterised SQL everywhere, Jinja autoescaping,
                             and a content security policy as a second line
A04 Insecure design          an override needs a written reason, and the model
                             can never produce a block
A05 Misconfiguration         debug off, bound to localhost, security headers on
                             every response, and an unknown Host is refused, so
                             a website cannot rebind its name to this console
A06 Outdated components      Flask and waitress only, and no third-party asset
                             at runtime
A07 Authentication failures  server-side sessions with idle and absolute
                             timeouts, revocation on logout and on a password
                             change, and account lockout
A08 Integrity failures       a CSRF token on every form, sign-in included, and
                             a POST sent by another site is refused
A09 Logging failures         every sign-in, sign-out, lockout and decision goes
                             to the audit log
A10 SSRF                     only a signed-in analyst can cause an outbound
                             request: a collection run goes to the configured
                             sources, and the SIEM test to the address typed

Deliberately no Google Fonts and no CDN. A console that tells a third party
which bank domains an analyst is looking at is not fit for the job, and it has
to keep working on a machine with no internet.
"""

from __future__ import annotations

import datetime as dt
import functools
import hashlib
import hmac
import os
import secrets
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from flask import g, redirect, request, session, url_for

from .. import audit, safety

SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64
SALT_BYTES = 16

IDLE_TIMEOUT_MINUTES = 30
ABSOLUTE_TIMEOUT_HOURS = 12

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
PER_ADDRESS_ATTEMPTS = 10
PER_ADDRESS_WINDOW_SECONDS = 300

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024
MAX_USERNAME_LENGTH = 64

LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_attempts_by_address = defaultdict(deque)

SCHEMA = """
CREATE TABLE IF NOT EXISTS web_users (
  username TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_login TEXT,
  failed_count INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT
);

CREATE TABLE IF NOT EXISTS web_sessions (
  sid TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
"""


def _now() -> dt.datetime:
    return dt.datetime.now().replace(microsecond=0)


def _parse(value):
    try:
        return dt.datetime.fromisoformat(str(value)[:19])
    except (TypeError, ValueError):
        return None


def init_schema(conn) -> None:
    """Create the user and session tables if they do not exist."""
    conn.executescript(SCHEMA)
    conn.commit()


# --- A02: key material ------------------------------------------------------

def signing_key(data_dir) -> bytes:
    """The cookie signing key. From the environment, or a file only we can read."""
    from_env = os.environ.get("NEPCTI_SECRET_KEY")
    if from_env:
        return from_env.encode("utf-8")
    path = data_dir / "secret.key"
    if path.exists():
        return path.read_bytes()
    key = secrets.token_bytes(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


def hash_password(password: str) -> str:
    """Hash a password with scrypt and a random salt, in a self-describing string."""
    salt = secrets.token_bytes(SALT_BYTES)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt,
        n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_DKLEN,
        maxmem=128 * SCRYPT_N * SCRYPT_R * 2,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Check a password against a stored scrypt hash in constant time."""
    try:
        algorithm, n, r, p, salt_hex, want_hex = stored.split("$")
        if algorithm != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        salt = bytes.fromhex(salt_hex)
        want = bytes.fromhex(want_hex)
    except (ValueError, AttributeError):
        return False
    got = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(want),
        maxmem=128 * n * r * 2,
    )
    return hmac.compare_digest(got, want)


def password_problem(password: str):
    """Returns a complaint, or None when the password is acceptable."""
    if len(password or "") < MIN_PASSWORD_LENGTH:
        return f"Use at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"Use at most {MAX_PASSWORD_LENGTH} characters."
    if password.strip() != password:
        return "Remove the spaces at the start or end."
    return None


def set_password(conn, username: str, password: str) -> None:
    """Set a user's password after checking its strength, and end that user's existing sessions."""
    problem = password_problem(password)
    if problem:
        raise ValueError(problem)
    username = safety.strip_control(username).strip().lower()
    if not username:
        raise ValueError("Give the account a name.")
    conn.execute(
        "INSERT INTO web_users (username, password_hash, created_at) VALUES (?, ?, ?) "
        "ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, "
        "failed_count = 0, locked_until = NULL",
        (username, hash_password(password), _now().isoformat()),
    )
    # Whoever held the old password may still hold a session made with it.
    conn.execute("UPDATE web_sessions SET revoked = 1 WHERE username = ?", (username,))
    conn.commit()


def has_user(conn) -> bool:
    """Return True if at least one console account exists."""
    return conn.execute("SELECT COUNT(*) AS n FROM web_users").fetchone()["n"] > 0


# --- A07: authentication ----------------------------------------------------

def address_is_throttled(address: str) -> bool:
    """A sliding window per source address, so one host cannot grind through
    passwords for many usernames."""
    now = time.monotonic()
    attempts = _attempts_by_address[address]
    while attempts and now - attempts[0] > PER_ADDRESS_WINDOW_SECONDS:
        attempts.popleft()
    return len(attempts) >= PER_ADDRESS_ATTEMPTS


def note_attempt(address: str) -> None:
    """Record a sign-in attempt from an address, for the per-address rate limit."""
    _attempts_by_address[address].append(time.monotonic())


def authenticate(conn, username: str, password: str, address: str):
    """Returns (user_row, problem). The problem text never says which half was
    wrong, so the form cannot be used to discover valid usernames."""
    generic = "That username and password do not match."
    username = safety.strip_control((username or "")[:MAX_USERNAME_LENGTH]).strip().lower()
    password = (password or "")[:MAX_PASSWORD_LENGTH + 1]

    if address_is_throttled(address):
        return None, "Too many attempts from this address. Wait a few minutes."

    row = conn.execute(
        "SELECT * FROM web_users WHERE username = ?", (username,)
    ).fetchone()

    locked_until = _parse(row["locked_until"]) if row else None
    if locked_until and locked_until > _now():
        minutes = max(1, int((locked_until - _now()).total_seconds() // 60) + 1)
        return None, f"This account is locked for another {minutes} minute(s)."

    # The hash is still computed when the user does not exist, so a missing
    # account and a wrong password take the same time.
    stored = row["password_hash"] if row else hash_password(secrets.token_urlsafe(16))
    ok = verify_password(password or "", stored) and row is not None

    note_attempt(address)
    if not ok:
        if row:
            failed = row["failed_count"] + 1
            lock = (
                (_now() + dt.timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
                if failed >= MAX_FAILED_LOGINS else None
            )
            conn.execute(
                "UPDATE web_users SET failed_count = ?, locked_until = ? WHERE username = ?",
                (failed, lock, username),
            )
            conn.commit()
            if lock:
                audit.record(conn, username, "login_locked", reason=f"from {address}")
                return None, (
                    f"Too many failed attempts. Locked for {LOCKOUT_MINUTES} minutes."
                )
        audit.record(conn, username or "unknown", "login_failed", reason=f"from {address}")
        return None, generic

    conn.execute(
        "UPDATE web_users SET failed_count = 0, locked_until = NULL, last_login = ? "
        "WHERE username = ?",
        (_now().isoformat(), username),
    )
    conn.commit()
    return row, None


def start_session(conn, username: str, address: str) -> str:
    """A fresh session id on every sign-in, so a previous cookie cannot be reused."""
    sid = secrets.token_urlsafe(32)
    now = _now().isoformat()
    idle_since = (_now() - dt.timedelta(minutes=IDLE_TIMEOUT_MINUTES)).isoformat()
    conn.execute(
        "UPDATE web_sessions SET revoked = 1 WHERE revoked = 0 AND last_seen < ?",
        (idle_since,),
    )
    conn.execute(
        "INSERT INTO web_sessions (sid, username, created_at, last_seen) "
        "VALUES (?, ?, ?, ?)",
        (sid, username, now, now),
    )
    conn.commit()
    session.clear()
    session["sid"] = sid
    session["user"] = username
    session["csrf"] = secrets.token_urlsafe(32)
    session.permanent = False
    audit.record(conn, username, "login", reason=f"from {address}")
    return sid


def end_session(conn, address: str) -> None:
    """Sign the current user out, revoke the session and record it in the audit log."""
    sid = session.get("sid")
    username = session.get("user") or "unknown"
    if sid:
        conn.execute("UPDATE web_sessions SET revoked = 1 WHERE sid = ?", (sid,))
        conn.commit()
        audit.record(conn, username, "logout", reason=f"from {address}")
    session.clear()


def current_user(conn):
    """Validated server side on every request: revoked, idle and absolute limits."""
    sid = session.get("sid")
    if not sid:
        return None
    row = conn.execute(
        "SELECT * FROM web_sessions WHERE sid = ? AND revoked = 0", (sid,)
    ).fetchone()
    if not row:
        session.clear()
        return None
    created = _parse(row["created_at"])
    last_seen = _parse(row["last_seen"])
    now = _now()
    too_old = created and now - created > dt.timedelta(hours=ABSOLUTE_TIMEOUT_HOURS)
    too_idle = last_seen and now - last_seen > dt.timedelta(minutes=IDLE_TIMEOUT_MINUTES)
    if too_old or too_idle:
        conn.execute("UPDATE web_sessions SET revoked = 1 WHERE sid = ?", (sid,))
        conn.commit()
        session.clear()
        return None
    conn.execute(
        "UPDATE web_sessions SET last_seen = ? WHERE sid = ?", (now.isoformat(), sid)
    )
    conn.commit()
    return row["username"]


def login_required(view):
    """Decorator that sends anyone not signed in to the login page."""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        """Run the view only for a signed-in user."""
        if not getattr(g, "user", None):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


# --- A08: CSRF --------------------------------------------------------------

def csrf_token() -> str:
    """Return the session's anti-forgery token, creating it if needed."""
    token = session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
    return token


def csrf_ok() -> bool:
    """Return True if the posted form carries the session's anti-forgery token."""
    sent = request.form.get("csrf_token", "")
    held = session.get("csrf", "")
    return bool(held) and hmac.compare_digest(str(sent), str(held))


def from_another_site() -> bool:
    """True when the browser says a different site sent this request.

    Sec-Fetch-Site decides when it is present. Origin cannot: these pages send
    Referrer-Policy no-referrer, which makes a browser post their own forms
    with "Origin: null". A null origin without Sec-Fetch-Site is left to the
    form token.
    """
    fetch_site = request.headers.get("Sec-Fetch-Site")
    if fetch_site:
        return fetch_site not in ("same-origin", "none")
    origin = request.headers.get("Origin")
    return bool(origin) and origin != "null" and urlsplit(origin).netloc.lower() != request.host.lower()


# --- A05: the Host header, against DNS rebinding ----------------------------

def host_is_allowed(allowed) -> bool:
    """Return True if the request's Host header names an allowed host, which blocks DNS rebinding."""
    try:
        name = urlsplit("//" + request.host).hostname
    except ValueError:
        return False
    return (name or "") in allowed


# --- A05: response headers --------------------------------------------------

POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "object-src 'none'",
])

HEADERS = {
    "Content-Security-Policy": POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def apply_headers(response):
    """Add the security headers to every response, and HSTS when the request came over TLS."""
    for header, value in HEADERS.items():
        response.headers.setdefault(header, value)
    if request.is_secure:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


def configure(app, data_dir, behind_tls: bool = False) -> None:
    """Set the signing key and cookie settings: HTTP-only, SameSite Strict, Secure behind TLS."""
    app.config.update(
        SECRET_KEY=signing_key(data_dir),
        SESSION_COOKIE_NAME="nepcti_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=bool(behind_tls),
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,  # a pasted email, bounded
        TEMPLATES_AUTO_RELOAD=False,
    )
    app.jinja_env.autoescape = True
    current_app_debug_is_never_on = not app.debug
    assert current_app_debug_is_never_on, "debug must stay off (A05)"
