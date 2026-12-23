"""How the output gets into the equipment that acts on it.

The tool blocks nothing itself. It writes files and answers questions, and a
resolver, a proxy, a mail gateway and a SIEM do the work. That split is the
whole design, but it leaves an obvious question unanswered: what exactly does an
administrator paste, and where. This module holds that answer as data, so the
console and the command line give the same instructions and neither drifts.

There is one outbound path here, and it is deliberate: a test event sent to a
SIEM the operator has just typed the address of, to prove the pipe works before
they trust it. It is bounded, it goes nowhere else, and nothing sends it on its
own (SECURITY.md C6).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import socket

from . import audit, safety

SETTINGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT,
  updated_at TEXT,
  updated_by TEXT
);
"""

MAX_TEST_BYTES = 2048
TEST_TIMEOUT = 3.0


def init_schema(conn) -> None:
    """Create the settings table if it does not exist."""
    conn.executescript(SETTINGS_SCHEMA)
    conn.commit()


def get(conn, key, default=None):
    """Return a stored integration setting, or default."""
    init_schema(conn)
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if not row or row["value"] is None:
        return default
    try:
        return json.loads(row["value"])
    except (TypeError, ValueError):
        return default


def put(conn, key, value, actor="unknown") -> None:
    """Store an integration setting and record who changed it."""
    init_schema(conn)
    conn.execute(
        "INSERT INTO settings (key, value, updated_at, updated_by) "
        "VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET "
        "value = excluded.value, updated_at = excluded.updated_at, "
        "updated_by = excluded.updated_by",
        (key, json.dumps(value),
         dt.datetime.now().replace(microsecond=0).isoformat(), actor),
    )
    conn.commit()


# --- sending a test event ---------------------------------------------------

def valid_destination(host: str, port) -> tuple:
    """Check a SIEM address before anything is sent to it."""
    host = safety.strip_control(host or "").strip()
    if not host or len(host) > 253:
        return "", 0, "Give the SIEM's address."
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not safety.is_valid_hostname(host.lower()):
            return "", 0, "That is not a usable address or hostname."
        host = host.lower()
    try:
        port = int(port)
    except (TypeError, ValueError):
        return "", 0, "Give the port as a number."
    if not 1 <= port <= 65535:
        return "", 0, "The port must be between 1 and 65535."
    return host, port, ""


def test_event(host: str, port, protocol: str = "udp", actor: str = "unknown",
               conn=None) -> dict:
    """Send one CEF event, so an operator can see it arrive before trusting it.

    This is the only outbound connection the tool makes apart from DNS, it goes
    only where the operator has just typed, and nothing triggers it on its own.
    """
    host, port, problem = valid_destination(host, port)
    if problem:
        return {"ok": False, "detail": problem}
    protocol = "tcp" if str(protocol).lower() == "tcp" else "udp"

    stamp = dt.datetime.now().replace(microsecond=0).isoformat()
    line = (
        "CEF:0|NepCTI|nepcti|0.1.0|TEST|connection test|1|"
        f"msg=NepCTI test event, sent by {safety.escape_cef(actor)} at {stamp}. "
        "Nothing is wrong. If you can see this, the pipe works."
    )
    payload = line.encode("utf-8")[:MAX_TEST_BYTES] + b"\n"

    try:
        if protocol == "tcp":
            with socket.create_connection((host, port), timeout=TEST_TIMEOUT) as sock:
                sock.sendall(payload)
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(TEST_TIMEOUT)
                sock.sendto(payload, (host, port))
    except OSError as error:
        detail = safety.strip_control(str(error))[:200]
        if conn is not None:
            audit.record(conn, actor, "siem_test", host=host,
                         reason=f"{protocol} to port {port} failed: {detail}")
        return {"ok": False, "detail": detail, "sent": line}

    if conn is not None:
        audit.record(conn, actor, "siem_test", host=host,
                     reason=f"test event sent over {protocol} to port {port}")
    note = (
        "Sent. UDP does not report delivery, so look for it in the SIEM rather "
        "than trusting this message." if protocol == "udp"
        else "Sent and the connection was accepted."
    )
    return {"ok": True, "detail": note, "sent": line}


# --- what to paste, and where ----------------------------------------------

def recipes(out_dir: str, api_base: str = "http://127.0.0.1:8787") -> list:
    """Every integration, as the exact steps an administrator follows."""
    # Forward slashes: these are steps for Linux services, and a mixed path
    # built on Windows named no file at all.
    from pathlib import PurePath
    out = PurePath(str(out_dir)).as_posix().rstrip("/")
    return [
        {
            "id": "wazuh",
            "group": "SIEM",
            "name": "Wazuh",
            "what": "Wazuh reads the list as a lookup and raises an alert when a "
                    "name on it turns up in a DNS or proxy log it is already "
                    "collecting. Wazuh detects; it does not block.",
            "files": [f"{out}/siem/wazuh-nepcti-domains.cdb",
                      f"{out}/siem/wazuh_rules.xml"],
            "steps": [
                ("Copy the two files onto the manager",
                 "scp " + out + "/siem/wazuh-nepcti-domains.cdb "
                 "root@wazuh:/var/ossec/etc/lists/nepcti-domains\n"
                 "scp " + out + "/siem/wazuh_rules.xml "
                 "root@wazuh:/var/ossec/etc/rules/nepcti_rules.xml"),
                ("Register the list in /var/ossec/etc/ossec.conf",
                 "<ruleset>\n  <list>etc/lists/nepcti-domains</list>\n</ruleset>"),
                ("Restart the manager",
                 "systemctl restart wazuh-manager"),
                ("Check the rules loaded",
                 "/var/ossec/bin/wazuh-logtest\n"
                 "# then paste a log line containing a blocked name"),
            ],
            "verify": "Rule 100810 fires for a name confirmed for blocking and "
                      "100811 for one still under review.",
        },
        {
            "id": "syslog",
            "group": "SIEM",
            "name": "Any SIEM, over syslog",
            "what": "Every indicator as a CEF event, which ArcSight, QRadar, "
                    "Splunk and Graylog all parse without a custom decoder.",
            "files": [f"{out}/siem/nepcti.cef"],
            "steps": [
                ("Send the file once",
                 "logger -n SIEM_HOST -P 514 -d -f " + out + "/siem/nepcti.cef"),
                ("Or send it on a schedule, after each refresh",
                 "0 */6 * * * cd /opt/nepcti/tool && python3 -m nepcti.cli emit "
                 "&& logger -n SIEM_HOST -P 514 -d -f " + out + "/siem/nepcti.cef"),
            ],
            "verify": "Use the test button above first: it sends one CEF event "
                      "so you can confirm the pipe before sending the real file.",
        },
        {
            "id": "elastic",
            "group": "SIEM",
            "name": "Elastic",
            "what": "Newline-delimited JSON already in Elastic Common Schema "
                    "field names, so it maps onto threat.indicator.* with no "
                    "transformation.",
            "files": [f"{out}/siem/nepcti-ecs.ndjson"],
            "steps": [
                ("Point Filebeat at the file",
                 "filebeat.inputs:\n"
                 "  - type: filestream\n"
                 "    id: nepcti\n"
                 "    paths:\n"
                 "      - " + out + "/siem/nepcti-ecs.ndjson\n"
                 "    parsers:\n"
                 "      - ndjson:\n"
                 "          target: \"\"\n"
                 "          overwrite_keys: true"),
                ("Restart Filebeat", "systemctl restart filebeat"),
            ],
            "verify": "Search for event.provider: nepcti in Discover.",
        },
        {
            "id": "splunk",
            "group": "SIEM",
            "name": "Splunk",
            "what": "A lookup table, so a search can enrich any domain field "
                    "with the verdict and the reason behind it.",
            "files": [f"{out}/siem/splunk-nepcti.csv"],
            "steps": [
                ("Copy it into the app's lookups folder",
                 "cp " + out + "/siem/splunk-nepcti.csv "
                 "$SPLUNK_HOME/etc/apps/search/lookups/"),
                ("Define the lookup in transforms.conf",
                 "[nepcti_domains]\nfilename = splunk-nepcti.csv"),
                ("Use it in a search",
                 "index=dns | lookup nepcti_domains domain AS query "
                 "OUTPUT action reason | where isnotnull(action)"),
            ],
            "verify": "The search returns rows with an action and a reason.",
        },
        {
            "id": "bind",
            "group": "Blocking",
            "name": "BIND, response policy zone",
            "what": "This is where blocking actually happens. BIND answers "
                    "NXDOMAIN for every name in the zone, so the browser never "
                    "reaches the site. Only analyst-confirmed names are in it.",
            "files": [f"{out}/dns/nepcti.rpz",
                      f"{out}/dns/named.conf.snippet"],
            "steps": [
                ("Copy the zone onto the resolver",
                 "scp " + out + "/dns/nepcti.rpz root@resolver:/etc/bind/"),
                ("Paste the snippet into named.conf",
                 "cat " + out + "/dns/named.conf.snippet"),
                ("Reload", "rndc reload"),
                ("Confirm a confirmed indicator is refused",
                 "dig @resolver laxmisunrise-nid-sample.vercel.app"),
                ("Confirm an official domain still resolves",
                 "dig @resolver nabilbank.com"),
            ],
            "verify": "The first returns NXDOMAIN, the second returns an answer. "
                      "If the second does not, stop and do not keep the zone.",
        },
        {
            "id": "squid",
            "group": "Blocking",
            "name": "Squid proxy",
            "what": "A second place to block, and the one that still works when "
                    "a browser resolves names through a public DNS-over-HTTPS "
                    "service and never asks your resolver at all.",
            "files": [f"{out}/proxy/squid-dstdomain.txt",
                      f"{out}/proxy/doh-endpoints.txt",
                      f"{out}/proxy/squid.conf.snippet"],
            "steps": [
                ("Copy both lists",
                 "scp " + out + "/proxy/squid-dstdomain.txt "
                 "" + out + "/proxy/doh-endpoints.txt root@proxy:/etc/squid/"),
                ("Paste the snippet into squid.conf",
                 "cat " + out + "/proxy/squid.conf.snippet"),
                ("Reload", "squid -k reconfigure"),
            ],
            "verify": "A request for a blocked name is denied by the proxy.",
        },
        {
            "id": "postfix",
            "group": "Mail",
            "name": "Postfix",
            "what": "Stops the sender rather than the link. Confirmed names go "
                    "in the reject map; everything else goes in a second map "
                    "that marks without rejecting.",
            "files": [f"{out}/mail/postfix-senders",
                      f"{out}/mail/postfix-senders-warn"],
            "steps": [
                ("Copy and build the maps",
                 "scp " + out + "/mail/postfix-senders* root@mx:/etc/postfix/\n"
                 "postmap /etc/postfix/postfix-senders\n"
                 "postmap /etc/postfix/postfix-senders-warn"),
                ("Add them to main.cf",
                 "smtpd_sender_restrictions =\n"
                 "    check_sender_access hash:/etc/postfix/postfix-senders,\n"
                 "    check_sender_access hash:/etc/postfix/postfix-senders-warn"),
                ("Reload", "postfix reload"),
            ],
            "verify": "Mail from a confirmed sender is rejected; the warn map "
                      "only logs. A host on a shared platform is listed in full, "
                      "never as its parent domain.",
        },
        {
            "id": "mta-pipe",
            "group": "Mail",
            "name": "Checking messages automatically",
            "what": "The console's paste box is for looking at one message. To "
                    "check every message, pipe it in from the mail server; the "
                    "tool reads it on standard input and answers with JSON.",
            "files": [],
            "steps": [
                ("Try it by hand first",
                 "cat message.eml | python3 -m nepcti.cli mail - --json"),
                ("From Postfix, as a content filter in master.cf",
                 "nepcti unix - n n - 10 pipe\n"
                 "  flags=Rq user=nepcti argv=/opt/nepcti/check-mail.sh ${sender} "
                 "${recipient}"),
                ("A wrapper that reads the message and acts on the verdict",
                 "#!/bin/sh\n"
                 "set -e\n"
                 "message=$(mktemp)\n"
                 "cat > \"$message\"\n"
                 "action=$(python3 -m nepcti.cli mail \"$message\" --json \\\n"
                 "  | python3 -c 'import json,sys; "
                 "print(json.load(sys.stdin)[\"action\"])')\n"
                 "logger -t nepcti \"verdict=$action\"\n"
                 "# quarantine on block, deliver otherwise\n"
                 "[ \"$action\" = block ] && exit 69\n"
                 "exec /usr/sbin/sendmail -G -i \"$@\" < \"$message\""),
            ],
            "verify": "Send yourself a message with a known indicator in a link "
                      "and watch for verdict=block in the mail log.",
        },
        {
            "id": "api",
            "group": "Live",
            "name": "Ask about a name, live",
            "what": "For a SIEM that would rather ask than hold a copy of the "
                    "list. Read-only: no token can change anything.",
            "files": [],
            "steps": [
                ("Make a token",
                 "python3 -m nepcti.cli token --create wazuh-collector"),
                ("Ask about one name",
                 "curl -s -H \"Authorization: Bearer $TOKEN\" \\\n"
                 "  -H 'Content-Type: application/json' \\\n"
                 "  -d '{\"host\":\"connectipss-sample.dpdns.org\"}' \\\n"
                 "  " + api_base + "/api/verdict"),
                ("Ask about up to fifty at once",
                 "curl -s -H \"Authorization: Bearer $TOKEN\" \\\n"
                 "  -H 'Content-Type: application/json' \\\n"
                 "  -d '{\"hosts\":[\"a.example\",\"b.example\"]}' \\\n"
                 "  " + api_base + "/api/verdicts"),
            ],
            "verify": "The answer carries an action and the reasons behind it.",
        },
        {
            "id": "misp",
            "group": "Sharing",
            "name": "MISP feed",
            "what": "For another organisation, or a sector body publishing on "
                    "behalf of institutions that cannot run a platform at all. "
                    "Serve the directory over HTTP and their MISP subscribes "
                    "to the URL.",
            "files": [f"{out}/misp-feed/manifest.json",
                      f"{out}/misp-feed/hashes.csv"],
            "steps": [
                ("Serve the directory",
                 "rsync -a " + out + "/misp-feed/ /var/www/html/nepcti-feed/"),
                ("Add it in MISP",
                 "Sync Actions, Feeds, Add Feed:\n"
                 "  Input Source: Network\n"
                 "  Source Format: MISP Feed\n"
                 "  URL: https://your-host/nepcti-feed"),
            ],
            "verify": "Only analyst-confirmed attributes carry to_ids true, so "
                      "the subscriber inherits the same distinction.",
        },
    ]
