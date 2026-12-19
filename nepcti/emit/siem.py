"""SIEM formats.

A SIEM detects and correlates; it does not block. These formats carry the
reason as well as the name, so an analyst reading an alert at three in the
morning is not left with a bare hostname.

Each format escapes for its own syntax at the point of writing. CEF is the one
that matters most: its extension field is key=value pairs separated by spaces,
so an unescaped equals sign or newline inside a reason would forge the rest of
the event, or inject an entirely new one into the log.
"""

from __future__ import annotations

import datetime as dt
import json

from .. import safety
from . import BLOCK, header, now

VENDOR = "NepCTI"
PRODUCT = "nepcti"
VERSION = "0.1.0"

SEVERITY = {("block", "high"): 9, ("block", "medium"): 8, ("block", "low"): 7,
            ("alert", "high"): 6, ("alert", "medium"): 5, ("alert", "low"): 3}


def _severity(entry) -> int:
    return SEVERITY.get((entry.action, entry.confidence or "medium"),
                        8 if entry.action == BLOCK else 4)


def _cef_header_field(value: str) -> str:
    """A pipe ends a header field, and a backslash escapes."""
    cleaned = safety.strip_control(value or "")
    return cleaned.replace("\\", "\\\\").replace("|", "\\|")[:120]


def cef(entries) -> str:
    """ArcSight CEF, which most SIEMs accept over syslog."""
    lines = [f"# {line[2:]}" for line in header("CEF events", entries)]
    for entry in entries:
        fields = {
            "dhost": entry.host,
            "reason": entry.reason,
            "cat": entry.label,
            "cs1Label": "action",
            "cs1": entry.action,
            "cs2Label": "source",
            "cs2": entry.source,
            "cs3Label": "brand",
            "cs3": entry.brand_id,
            "cs4Label": "status",
            "cs4": entry.status,
            "rt": now(),
        }
        extension = " ".join(
            f"{key}={safety.escape_cef(value)}"
            for key, value in fields.items() if value
        )
        lines.append(
            f"CEF:0|{_cef_header_field(VENDOR)}|{_cef_header_field(PRODUCT)}|"
            f"{_cef_header_field(VERSION)}|{_cef_header_field(entry.rule_hint())}|"
            f"{_cef_header_field(entry.label or 'indicator')}|"
            f"{_severity(entry)}|{extension}"
        )
    return "\n".join(lines) + "\n"


def ecs(entries) -> str:
    """Newline-delimited JSON in Elastic Common Schema field names."""
    stamp = dt.datetime.now().astimezone().isoformat()
    rows = []
    for entry in entries:
        rows.append(json.dumps({
            "@timestamp": stamp,
            "event": {
                "kind": "enrichment",
                "category": ["threat"],
                "type": ["indicator"],
                "provider": PRODUCT,
                "action": entry.action,
                "reason": safety.strip_control(entry.reason)[:500],
                "severity": _severity(entry),
            },
            "threat": {
                "indicator": {
                    "type": "domain-name",
                    "name": entry.host,
                    "url": {"domain": entry.host},
                    "confidence": entry.confidence or "Not Specified",
                    "description": safety.strip_control(entry.reason)[:500],
                    "provider": entry.source,
                },
                "feed": {"name": "NepCTI"},
            },
            "rule": {"id": entry.rule_hint(), "name": entry.label},
            "organization": {"name": entry.brand_id} if entry.brand_id else {},
            "message": f"{entry.action}: {entry.host} ({entry.reason})"[:900],
        }, sort_keys=True))
    return "\n".join(rows) + ("\n" if rows else "")


def wazuh_cdb(entries) -> str:
    """A Wazuh CDB list: key:value per line, loaded as a lookup."""
    lines = [f"# {line[2:]}" for line in header("Wazuh CDB list", entries)]
    for entry in entries:
        key = safety.require_hostname(entry.host)
        value = safety.strip_control(entry.action)
        lines.append(f"{key}:{value}")
    return "\n".join(lines) + "\n"


def wazuh_rules(list_name: str = "etc/lists/nepcti-domains") -> str:
    """Rules that fire when a DNS or proxy log line names something on the list."""
    return "\n".join([
        "<!-- /var/ossec/etc/rules/nepcti_rules.xml",
        "     Add the list to ossec.conf:",
        f"       <ruleset><list>{list_name}</list></ruleset>",
        "     Then restart: systemctl restart wazuh-manager -->",
        '<group name="nepcti,threatintel,">',
        '  <rule id="100810" level="12">',
        '    <list field="url" lookup="match_key_value" check_value="block">'
        f"{list_name}</list>",
        "    <description>NepCTI: a name confirmed for blocking was requested"
        "</description>",
        "    <mitre><id>T1566</id></mitre>",
        "  </rule>",
        '  <rule id="100811" level="7">',
        '    <list field="url" lookup="match_key_value" check_value="alert">'
        f"{list_name}</list>",
        "    <description>NepCTI: a name under review was requested</description>",
        "    <mitre><id>T1583</id></mitre>",
        "  </rule>",
        "</group>",
        "",
    ])


def splunk_lookup(entries) -> str:
    """A lookup CSV. Quoted with doubled quotes, so a comma in a reason is safe."""
    import csv
    import io

    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow([
        "domain", "action", "label", "confidence", "source", "brand",
        "status", "reason",
    ])
    for entry in entries:
        writer.writerow([
            safety.require_hostname(entry.host),
            entry.action,
            entry.label,
            entry.confidence,
            entry.source,
            entry.brand_id,
            entry.status,
            safety.strip_control(entry.reason)[:400],
        ])
    return buffer.getvalue()
