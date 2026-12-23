"""Output formats: the only part of the tool that other systems read.

The engine decides and stores; this package hands the result to a DNS resolver,
a proxy, a mail gateway, a SIEM and MISP. Each format gets its own escape step
at the point of writing (SECURITY.md C4), and emission fails closed: a name that
cannot be validated is not written, and if an official or trusted name ever
reaches this point nothing is written at all (C1, C9, C10).

What goes out, and under which heading, follows the same rule as everywhere
else. Only an analyst-confirmed indicator carries the flag that lets a device
block on it. Everything else, including a lookalike this tool generated and then
found registered, goes out as something to alert on.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .. import safety, trust

BLOCK = "block"
ALERT = "alert"


@dataclass
class Entry:
    """One line of output: a host, the action other systems should take and why."""
    host: str
    action: str
    label: str = ""
    confidence: str = ""
    source: str = ""
    reason: str = ""
    brand_id: str = ""
    first_seen: str = ""
    expires_at: str = ""
    status: str = ""

    def rule_hint(self) -> str:
        """Return the rule that a block or an alert corresponds to."""
        return "R01" if self.action == BLOCK else "R02"


class EmitRefused(Exception):
    """Raised when something in the selection must never be published."""


def now() -> str:
    """Return the current local time, to the second, for file headers."""
    return dt.datetime.now().replace(microsecond=0).isoformat()


MAX_SERIAL = 4294967295  # a zone serial is a 32-bit unsigned integer


def serial(moment=None) -> str:
    """A zone serial in the usual YYYYMMDDnn form.

    nn must stay two digits: YYYYMMDD plus three digits overflows the 32-bit
    field a serial lives in, and BIND rejects the zone. So the revision counts
    15-minute buckets through the day, which gives 0 to 95 and still increases
    every time the file is regenerated in anger.
    """
    moment = moment or dt.datetime.now()
    seconds = moment.hour * 3600 + moment.minute * 60 + moment.second
    value = f"{moment:%Y%m%d}{min(99, seconds // 900):02d}"
    if int(value) > MAX_SERIAL:
        raise ValueError(f"serial {value} does not fit in 32 bits")
    return value


def selection(conn, include_variants: bool = True) -> list:
    """The names worth sending out, with trusted names removed."""
    entries = []
    for row in conn.execute(
        "SELECT host, kind, label, confidence, to_ids, detected_by, target_id, "
        "       first_seen, expires_at, status, source "
        "FROM indicators WHERE status IN ('active', 'stale') ORDER BY host"
    ):
        label = row["label"] or row["kind"]
        if row["to_ids"]:
            reason = (
                f"analyst-confirmed {label}"
                + (f", detected by the {row['detected_by']} arm" if row["detected_by"] else "")
            )
        elif row["kind"] == "watchlist":
            reason = "on the watchlist of parked lookalike domains"
        else:
            reason = f"recorded as {label} with {row['confidence'] or 'no'} confidence"
        if row["status"] == "stale":
            reason += ", overdue for re-verification"
        entries.append(Entry(
            host=row["host"],
            action=BLOCK if row["to_ids"] else ALERT,
            label=label,
            confidence=row["confidence"] or "",
            source=row["source"] or "indicator",
            reason=reason,
            brand_id=row["target_id"] or "",
            first_seen=row["first_seen"] or "",
            expires_at=row["expires_at"] or "",
            status=row["status"],
        ))

    if include_variants:
        known = {entry.host for entry in entries}
        for row in conn.execute(
            "SELECT host, brand_id, base_domain, algorithm FROM variants "
            "WHERE exists_dns = 1 ORDER BY host"
        ):
            if row["host"] in known:
                continue
            known.add(row["host"])
            entries.append(Entry(
                host=row["host"],
                action=ALERT,
                label="lookalike",
                confidence="low",
                source="generated",
                reason=(
                    f"generated as a {row['algorithm']} lookalike of "
                    f"{row['base_domain']} and found registered, not yet reviewed"
                ),
                brand_id=row["brand_id"] or "",
            ))

    return [entry for entry in entries if not trust.is_legitimate(conn, entry.host)]


def guard(conn, entries) -> list:
    """Refuse to publish anything that must never leave this machine.

    Three independent mistakes are caught here rather than in a reviewer's
    inbox: an official domain, a name the bank marked trusted, and a name that
    is not a canonical hostname.
    """
    official = {
        row["domain"] for row in conn.execute("SELECT domain FROM official_domains")
    }
    problems = []
    for entry in entries:
        if entry.host in official:
            problems.append(f"{entry.host} is an official domain")
        elif trust.is_legitimate(conn, entry.host):
            problems.append(f"{entry.host} is on the trusted list")
        elif not safety.is_valid_hostname(entry.host):
            problems.append(f"{safety.describe(entry.host)} is not a canonical hostname")
    if problems:
        raise EmitRefused(
            "nothing was written. "
            + "; ".join(problems[:5])
            + (f" and {len(problems) - 5} more" if len(problems) > 5 else "")
        )
    return entries


def blocks(entries) -> list:
    """Return only the entries to block."""
    return [entry for entry in entries if entry.action == BLOCK]


def alerts(entries) -> list:
    """Return only the entries to alert on."""
    return [entry for entry in entries if entry.action == ALERT]


def header(title: str, entries, note: str = "") -> list:
    """A comment block every text format starts with, so a file found later
    on a server explains itself."""
    lines = [
        f"# {title}",
        f"# generated by NepCTI at {now()}",
        f"# {len(blocks(entries))} confirmed for blocking, "
        f"{len(alerts(entries))} for alerting only",
        "# only an analyst-confirmed indicator is in the blocking set; a"
        " generated lookalike is not",
    ]
    if note:
        lines.extend(f"# {line}" for line in note.strip().splitlines())
    return lines


def write(out_dir, name: str, content, binary: bool = False) -> dict:
    """Write one artifact and report its path, size and digest."""
    # Every segment is checked, including when the name has a directory in it.
    # The earlier form skipped the check exactly when the name was most
    # complex: `write(out, "sigma/" + something)` took the caller's word for
    # it, so one careless caller could have walked out of the output
    # directory. No caller did, and the hole should not wait for one.
    #
    # A segment that is already safe is kept **as written**, because the
    # sanitiser lowercases and `README.txt` is a filename somebody chose. A
    # segment that is not safe is put through the sanitiser, which refuses
    # rather than cleans: `..` has no safe characters, so it raises instead of
    # becoming `_`, and refusing is the rule this project holds for hostile
    # input everywhere else.
    parts = []
    for part in name.split("/"):
        if not part:
            continue
        if part not in (".", "..") and all(
                ch.isalnum() or ch in "-_." for ch in part):
            parts.append(part)
        else:
            parts.append(safety.safe_filename_part(part))
    if not parts:
        raise ValueError("an output needs a name")
    path = Path(out_dir)
    for part in parts:
        path = path / part
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content if binary else content.encode("utf-8")
    path.write_bytes(data)
    try:
        path.chmod(0o640)
    except OSError:
        pass
    return {
        # Forward slashes on every system, so a manifest written on Windows
        # names the same files as one written on Linux.
        "file": path.relative_to(Path(out_dir)).as_posix(),
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def write_all(conn, out_dir, include_variants: bool = True, zone: str = None) -> dict:
    """Write every format into out_dir and return the manifest.

    Nothing is written until the whole selection has passed the guard, so a
    half-written set of files cannot be left behind for a device to pick up.
    """
    from . import mailgw, pinning, proxy, sharing, sigma, siem, zones

    entries = guard(conn, selection(conn, include_variants=include_variants))
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    zone = zone or "rpz.nepcti.local"
    written = []

    plain_files = {
        "dns/nepcti.rpz": zones.rpz(entries, zone=zone),
        "dns/named.conf.snippet": zones.rpz_named_conf(zone=zone),
        "dns/blocked-hosts.txt": zones.plain(entries),
        "dns/blocked.hosts": zones.hosts_file(entries),
        "dns/dnsmasq.conf": zones.dnsmasq(entries),
        "dns/unbound.conf": zones.unbound(entries),
        "proxy/squid-dstdomain.txt": proxy.squid_dstdomain(entries),
        "proxy/squid.conf.snippet": proxy.squid_conf(),
        "proxy/doh-endpoints.txt": proxy.doh_list(),
        "proxy/nepcti.pac": proxy.pac(entries),
        "sigma/README.txt": sigma.index(entries),
        "mail/postfix-senders": mailgw.postfix_access(entries),
        "mail/postfix-senders-warn": mailgw.postfix_warn(entries),
        "mail/rspamd-senders.map": mailgw.rspamd_multimap(entries),
        "mail/rspamd.conf.snippet": mailgw.rspamd_conf(),
        "mail/sender-domains.txt": mailgw.sender_domains(entries),
        "siem/nepcti.cef": siem.cef(entries),
        "siem/nepcti-ecs.ndjson": siem.ecs(entries),
        "siem/wazuh-nepcti-domains.cdb": siem.wazuh_cdb(entries),
        "siem/wazuh_rules.xml": siem.wazuh_rules(),
        "siem/splunk-nepcti.csv": siem.splunk_lookup(entries),
        "sharing/stix-bundle.json": sharing.stix_bundle(entries),
        "mobile/app-allowlist.json": pinning.app_allowlist(conn),
        "mobile/institutions-without-a-domain.txt":
            pinning.missing_official_domains(conn),
    }
    for name, content in sorted(plain_files.items()):
        written.append(write(out_dir, name, content))

    for name, content in sorted(sharing.misp_feed(entries).items()):
        written.append(write(out_dir, f"misp-feed/{name}", content))

    # One rule per indicator, so a rule can be reasoned about and disabled on
    # its own. A single list of names cannot be.
    for name, content in sorted(sigma.rules(entries).items()):
        written.append(write(out_dir, f"sigma/{name}", content))

    payload = manifest(out_dir, written)
    payload["counts"] = {
        "total": len(entries),
        "block": len(blocks(entries)),
        "alert": len(alerts(entries)),
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return payload


def manifest(out_dir, written: list) -> dict:
    """An index of what was written, so an operator can verify a transfer."""
    payload = {
        "generated_at": now(),
        "generator": "NepCTI",
        "files": written,
    }
    path = Path(out_dir) / "manifest.json"
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8")
    return payload
