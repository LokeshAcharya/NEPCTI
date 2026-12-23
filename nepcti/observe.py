"""Learning mode and shadow mode: what a network really reaches, and what
enforcement would have done to it.

Nobody can hand-write a bank's permitted list. The 79 official domains are a
small fraction of what a bank legitimately reaches: staff sign in to Nepal
Rastra Bank's reporting portals, the clearing house and core banking vendors,
and every machine also needs operating system updates, certificate checks and
whatever software the bank has bought. A default-deny list written from
imagination locks the bank out of its own work on the first morning.

So the list is discovered. Learning mode reads the resolver's own logs and
builds the picture; a person then promotes what belongs on the list, because
promotion is a trust decision and trust decisions are not automated here (D5).

Shadow mode is the step before enforcement. It answers one question: if this
policy had been switched on yesterday, what would have broken? A name with real
traffic behind it that the engine would block is either an attack in progress or
a mistake, and finding out which before enforcement is the whole point.

Log lines are untrusted input. Parsing is bounded, uses splits rather than
regular expressions, and every hostname is validated before storage (C1, C2, C7).
"""

from __future__ import annotations

import datetime as dt
import gzip
from pathlib import Path

from . import audit, normalize, policy as policy_module, rules, safety, trust

MAX_LINES = 5_000_000
MAX_LINE_LENGTH = 4096
MAX_DISTINCT_HOSTS = 200_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS observed (
  host TEXT PRIMARY KEY,
  registrable TEXT,
  suffix TEXT,
  queries INTEGER NOT NULL DEFAULT 0,
  clients INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT,
  last_seen TEXT,
  sources TEXT
);
CREATE INDEX IF NOT EXISTS idx_observed_registrable ON observed(registrable);

CREATE TABLE IF NOT EXISTS observed_clients (
  host TEXT NOT NULL,
  client TEXT NOT NULL,
  PRIMARY KEY (host, client)
);
"""

# Suffixes that are plainly infrastructure rather than anything a bank chose.
# This only groups the review list so the unknown column is short enough to
# read. Nothing here is trusted by being on this list: promotion stays a human
# decision, which is the whole point of learning mode.
INFRASTRUCTURE = {
    "cdn": (
        "akamai.net", "akamaiedge.net", "akamaized.net", "cloudfront.net",
        "fastly.net", "fastlylb.net", "cloudflare.com", "cloudflare.net",
        "edgekey.net", "edgesuite.net", "llnwd.net", "gvt1.com", "gvt2.com",
        "jsdelivr.net", "unpkg.com", "cdnjs.com", "bootstrapcdn.com",
    ),
    "operating system and software updates": (
        "windowsupdate.com", "update.microsoft.com", "microsoft.com",
        "msftncsi.com", "msftconnecttest.com", "apple.com", "mzstatic.com",
        "ubuntu.com", "canonical.com", "debian.org", "kali.org",
        "archive.ubuntu.com", "fedoraproject.org", "mozilla.org", "mozilla.net",
        "google.com", "gstatic.com", "googleapis.com", "chrome.com",
    ),
    "certificate and revocation checks": (
        "digicert.com", "ocsp.digicert.com", "sectigo.com", "comodoca.com",
        "letsencrypt.org", "lencr.org", "globalsign.com", "entrust.net",
        "godaddy.com", "usertrust.com", "verisign.com", "pki.goog",
    ),
    "mail and collaboration": (
        "office.com", "office365.com", "outlook.com", "microsoftonline.com",
        "sharepoint.com", "teams.microsoft.com", "zoom.us", "slack.com",
        "googlemail.com", "gmail.com", "protection.outlook.com",
    ),
    "security tooling": (
        "virustotal.com", "abuse.ch", "misp-project.org", "circl.lu",
        "wazuh.com", "elastic.co", "crowdstrike.com", "sophos.com",
        "kaspersky.com", "eset.com", "trendmicro.com",
    ),
    "payments and card networks": (
        "visa.com", "mastercard.com", "swift.com", "nchl.com.np",
        "connectips.com", "unionpayintl.com", "jcb.co.jp",
    ),
}


def init_schema(conn) -> None:
    """Create the tables for resolver observations if they do not exist."""
    conn.executescript(SCHEMA)
    conn.commit()


def _now() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat()


# --- reading logs -----------------------------------------------------------

def host_from_line(line: str) -> tuple:
    """Pull a hostname and, where there is one, a client address from a log line.

    Handles the shapes a bank is likely to have: BIND query logs, dnsmasq,
    unbound, a Squid access log, and a plain list of names one per line. Split
    on known markers rather than matched with a regular expression, so no line
    can make the parser work hard (C2).
    """
    # Trim the line's own whitespace before neutralising control characters.
    # strip_control replaces rather than removes, which is right for display
    # but wrong here: a trailing newline became a "?" glued to the last token,
    # so a client address parsed as "10.12.1.23?" and was discarded. Anything
    # hostile inside the line is still replaced and still breaks the token it
    # sits in, which is the behaviour wanted.
    line = safety.strip_control(line[:MAX_LINE_LENGTH].strip())
    if not line or line.startswith("#"):
        return "", ""

    client = ""
    lowered = line.lower()

    # BIND: client @0x.. 10.0.0.5#42 (example.com): query: example.com IN A
    if "query:" in lowered:
        before, _, after = line.partition("query:")
        parts = after.split()
        host = parts[0] if parts else ""
        for token in before.replace("(", " ").replace(")", " ").split():
            if "#" in token and any(ch.isdigit() for ch in token):
                client = token.split("#")[0]
                break
        return _clean_host(host), _clean_client(client)

    # dnsmasq: query[A] example.com from 10.0.0.5
    if "query[" in lowered:
        parts = line.split()
        host = ""
        for index, token in enumerate(parts):
            if token.lower().startswith("query["):
                host = parts[index + 1] if index + 1 < len(parts) else ""
            if token == "from" and index + 1 < len(parts):
                client = parts[index + 1]
        return _clean_host(host), _clean_client(client)

    # Squid: ... 10.0.0.5 TCP_MISS/200 ... GET http://example.com/p ...
    # and CONNECT example.com:443
    if "://" in line or " CONNECT " in line:
        for token in line.split():
            if "://" in token:
                analysis = normalize.analyze(token)
                host = analysis.host_ascii or analysis.host
                if host:
                    return _clean_host(host), _clean_client(_first_address(line))
            if ":" in token and token.count(":") == 1 and "." in token:
                name, _, port = token.partition(":")
                if port.isdigit():
                    return _clean_host(name), _clean_client(_first_address(line))

    # unbound: info: 10.0.0.5 example.com. A IN
    parts = line.split()
    if len(parts) >= 3 and parts[0].rstrip(":") in ("info", "debug"):
        return _clean_host(parts[2]), _clean_client(parts[1])

    # A plain list, or "host,count" / "host count"
    first = line.replace(",", " ").split()[0]
    return _clean_host(first), ""


def _clean_host(value: str) -> str:
    value = (value or "").strip().strip('"').rstrip(".").lower()
    if not value or "." not in value:
        return ""
    analysis = normalize.analyze(value)
    host = analysis.host_ascii or analysis.host
    if analysis.has("CONTROL_CHAR") or not safety.is_valid_hostname(host):
        return ""
    return host


def _clean_client(value: str) -> str:
    value = (value or "").strip().strip("[]")
    if not value or len(value) > 60:
        return ""
    allowed = set("0123456789abcdef.:%")
    return value if set(value.lower()) <= allowed else ""


def _first_address(line: str) -> str:
    for token in line.split():
        candidate = _clean_client(token)
        if candidate and candidate.count(".") == 3:
            return candidate
    return ""


def learn(conn, path, source: str = "", max_lines: int = MAX_LINES) -> dict:
    """Read a log and record what was asked for. Nothing is trusted by this."""
    init_schema(conn)
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    source = safety.strip_control(source or path.name)[:60]
    now = _now()

    counts = {}
    clients = {}
    lines = skipped = 0
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            lines += 1
            if lines > max_lines:
                break
            host, client = host_from_line(line)
            if not host:
                skipped += 1
                continue
            if host not in counts and len(counts) >= MAX_DISTINCT_HOSTS:
                skipped += 1
                continue
            counts[host] = counts.get(host, 0) + 1
            if client:
                clients.setdefault(host, set()).add(client)

    for host, queries in counts.items():
        analysis = normalize.analyze(host)
        conn.execute(
            "INSERT INTO observed (host, registrable, suffix, queries, clients, "
            " first_seen, last_seen, sources) VALUES (?, ?, ?, ?, 0, ?, ?, ?) "
            "ON CONFLICT(host) DO UPDATE SET queries = queries + excluded.queries, "
            " last_seen = excluded.last_seen, "
            " sources = CASE WHEN instr(sources, excluded.sources) > 0 "
            "   THEN sources ELSE sources || ',' || excluded.sources END",
            (host, analysis.registrable, analysis.suffix, queries, now, now, source),
        )
        for client in clients.get(host, ()):
            conn.execute(
                "INSERT OR IGNORE INTO observed_clients (host, client) VALUES (?, ?)",
                (host, client),
            )
    conn.execute(
        "UPDATE observed SET clients = ("
        " SELECT COUNT(*) FROM observed_clients c WHERE c.host = observed.host)"
    )
    conn.commit()
    return {
        "lines": lines,
        "hosts": len(counts),
        "skipped": skipped,
        "source": source,
    }


# --- classifying what was seen ---------------------------------------------

def category_for(host: str, official: set, conn=None) -> str:
    """Which column of the review list this name belongs in."""
    if host in official:
        return "official"
    registrable = normalize.analyze(host).registrable
    if registrable in official:
        return "official"
    if conn is not None and trust.is_legitimate(conn, host):
        return "already trusted"
    for label, suffixes in INFRASTRUCTURE.items():
        for suffix in suffixes:
            if host == suffix or host.endswith("." + suffix):
                return label
    return "unknown"


def summary(conn, limit: int = 50) -> dict:
    """What was observed, grouped so the unknown column is readable."""
    init_schema(conn)
    official = {
        row["domain"] for row in conn.execute("SELECT domain FROM official_domains")
    }
    groups = {}
    unknown = []
    for row in conn.execute(
        "SELECT host, registrable, queries, clients FROM observed "
        "ORDER BY queries DESC, host"
    ):
        category = category_for(row["host"], official, conn)
        entry = groups.setdefault(category, {"hosts": 0, "queries": 0})
        entry["hosts"] += 1
        entry["queries"] += row["queries"]
        if category == "unknown" and len(unknown) < limit:
            unknown.append(dict(row))
    total = conn.execute(
        "SELECT COUNT(*) AS hosts, COALESCE(SUM(queries), 0) AS queries FROM observed"
    ).fetchone()
    return {
        "groups": dict(sorted(groups.items())),
        "unknown": unknown,
        "total_hosts": total["hosts"],
        "total_queries": total["queries"],
    }


def promote(conn, host: str, asset_class: str, actor: str, reason: str = "") -> dict:
    """Put an observed name on the permitted list for one class of machine."""
    cleaned = _clean_host(host)
    if not cleaned:
        raise safety.UnsafeValue(f"not a usable hostname: {safety.describe(host)}")
    result = trust.add(
        conn, cleaned, kind=trust.PERMITTED, scope=asset_class, subtree=True,
        source="learning", actor=actor,
        note=reason or "promoted from observed traffic",
    )
    audit.record(conn, actor, "promote", host=cleaned,
                 reason=reason or "promoted from observed traffic",
                 detail={"scope": asset_class})
    return result


# --- shadow mode ------------------------------------------------------------

def shadow(conn, asset_class: str = policy_module.DEFAULT_ASSET_CLASS,
           limit: int = 200, pol=None) -> dict:
    """What enforcement would have done to the traffic actually seen.

    Reported in three groups, because they need different responses. A name
    with traffic that would be blocked is either an attack in progress or a
    mistake. A name that would be blocked with no traffic behind it costs
    nothing. And on a default-deny profile the long tail of names that are
    simply not on the permitted list yet is a measure of how much learning is
    left, not a list of problems.
    """
    init_schema(conn)
    pol = pol or policy_module.load()
    if asset_class not in pol.asset_classes:
        raise ValueError(f"unknown asset class: {asset_class!r}")
    context = rules.Context(conn)

    would_block, would_alert, not_permitted = [], [], []
    counted = 0
    for row in conn.execute(
        "SELECT host, queries, clients FROM observed ORDER BY queries DESC, host"
    ):
        verdict = rules.evaluate(conn, row["host"], asset_class,
                                 context=context, pol=pol)
        counted += 1
        if verdict.action not in ("block", "alert"):
            continue
        item = {
            "host": row["host"],
            "queries": row["queries"],
            "clients": row["clients"],
            "rules": verdict.rule_ids(),
            "reason": verdict.findings[0].reason if verdict.findings else "",
        }
        if verdict.action == "block" and verdict.rule_ids() == ["R14"]:
            not_permitted.append(item)
        elif verdict.action == "block":
            would_block.append(item)
        else:
            would_alert.append(item)

    return {
        "asset_class": asset_class,
        "examined": counted,
        "would_block": would_block[:limit],
        "would_alert": would_alert[:limit],
        "not_permitted": not_permitted[:limit],
        "counts": {
            "would_block": len(would_block),
            "would_alert": len(would_alert),
            "not_permitted": len(not_permitted),
        },
        "traffic_at_risk": sum(item["queries"] for item in would_block),
    }
