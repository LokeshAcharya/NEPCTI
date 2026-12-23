"""Decides which generated variants are real enough to act on.

Nothing a generator imagined may reach a block list. A variant is promoted only
when there is evidence it exists. Offline evidence is used first, because it costs
nothing and leaks nothing. Live DNS is opt-in (C6) and capped (C7).

Opsec note: resolving an attacker-registered domain reaches that attacker's own
authoritative nameserver, which reveals that somebody is looking. Querying through
a public recursive resolver means the attacker sees the resolver's address rather
than the bank's. This is why DNS checking is off by default.
"""

from __future__ import annotations

import datetime as dt
import socket
from concurrent.futures import ThreadPoolExecutor, wait

from . import dnsq, safety

MAX_LOOKUPS = 2000
DNS_TIMEOUT = 3.0
DNS_WORKERS = 8


def _now() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat()


def promote_from_local_evidence(conn) -> dict:
    """Mark variants already seen in the collected research data."""
    now = _now()
    counts = {}
    for source, query in (
        ("candidate", "SELECT host, ip FROM candidates"),
        ("indicator", "SELECT host, NULL AS ip FROM indicators"),
    ):
        rows = conn.execute(query).fetchall()
        known = {row["host"]: (row["ip"] if "ip" in row.keys() else None) for row in rows}
        hits = conn.execute(
            "SELECT DISTINCT host FROM variants WHERE exists_dns IS NULL"
        ).fetchall()
        matched = 0
        for row in hits:
            host = row["host"]
            if host not in known:
                continue
            conn.execute(
                "UPDATE variants SET exists_dns = 1, checked_at = ? WHERE host = ?",
                (now, host),
            )
            conn.execute(
                "INSERT OR REPLACE INTO observations "
                "(host, seen_at, resolved_ip, source) VALUES (?, ?, ?, ?)",
                (host, now, known.get(host), source),
            )
            matched += 1
        counts[source] = matched
    conn.commit()
    return counts


def _resolve(host: str, resolver=None):
    """Resolve one name. Uses dnspython when present, which is the only way to
    get a real per-query timeout; falls back to the system resolver otherwise."""
    if resolver is not None and resolver.usable:
        answer = resolver.addresses(host)
        if answer.status == dnsq.OK and answer.records:
            return host, answer.records[0]
        if answer.conclusive:
            return host, None
        return host, None
    try:
        info = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, socket.herror, UnicodeError, OSError):
        return host, None
    for entry in info:
        address = entry[4][0]
        if address:
            return host, address
    return host, None


def resolve_pending(
    conn,
    max_lookups: int = MAX_LOOKUPS,
    deadline: float = None,
    workers: int = DNS_WORKERS,
) -> dict:
    """Resolve unchecked variants. Opt-in, capped, DNS only, never HTTP.

    Where dnspython is installed each lookup gets a real per-query timeout.
    Without it the standard library is used, and `socket.getaddrinfo` ignores
    `socket.setdefaulttimeout`, so a lookup is bounded only by the system
    resolver. Either way total work is bounded twice over: a cap on how many
    names are looked up, and an overall deadline after which pending lookups
    are abandoned and left unchecked rather than recorded as absent
    (SECURITY.md C7).
    """
    rows = conn.execute(
        "SELECT DISTINCT host FROM variants WHERE exists_dns IS NULL "
        "ORDER BY host LIMIT ?",
        (max(0, int(max_lookups)),),
    ).fetchall()
    hosts = [row["host"] for row in rows if safety.is_valid_hostname(row["host"])]
    if not hosts:
        return {"looked_up": 0, "resolved": 0, "not_found": 0, "abandoned": 0}

    if deadline is None:
        deadline = max(30.0, DNS_TIMEOUT * len(hosts) / max(1, workers))

    resolver = dnsq.Resolver(timeout=DNS_TIMEOUT) if dnsq.available() else None
    pool = ThreadPoolExecutor(max_workers=max(1, min(workers, 16)))
    try:
        futures = {pool.submit(_resolve, host, resolver): host for host in hosts}
        done, pending = wait(futures, timeout=deadline)
        results = [future.result() for future in done]
        abandoned = len(pending)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    now = _now()
    resolved = 0
    for host, address in results:
        exists = 1 if address else 0
        resolved += exists
        conn.execute(
            "UPDATE variants SET exists_dns = ?, checked_at = ? WHERE host = ?",
            (exists, now, host),
        )
        if address:
            conn.execute(
                "INSERT OR REPLACE INTO observations "
                "(host, seen_at, resolved_ip, source) VALUES (?, ?, ?, 'dns')",
                (host, now, address),
            )
    conn.commit()
    return {
        "looked_up": len(results),
        "resolved": resolved,
        "not_found": len(results) - resolved,
        "abandoned": abandoned,
    }


def summary(conn) -> dict:
    """Count generated names and how many of them really exist."""
    row = conn.execute(
        "SELECT COUNT(DISTINCT host) AS total, "
        "COUNT(DISTINCT CASE WHEN exists_dns = 1 THEN host END) AS exists_yes, "
        "COUNT(DISTINCT CASE WHEN exists_dns = 0 THEN host END) AS exists_no, "
        "COUNT(DISTINCT CASE WHEN exists_dns IS NULL THEN host END) AS unchecked "
        "FROM variants"
    ).fetchone()
    return dict(row)


def by_algorithm(conn, limit: int = 20) -> list:
    """Count, for each generation method, how many names it produced and how many exist."""
    rows = conn.execute(
        "SELECT algorithm, COUNT(*) AS generated, "
        "SUM(CASE WHEN exists_dns = 1 THEN 1 ELSE 0 END) AS confirmed "
        "FROM variants GROUP BY algorithm ORDER BY generated DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]
