"""DNS enforcement formats.

A response policy zone is where the blocking actually happens. The tool writes
the file; BIND reads it and answers NXDOMAIN for the names in it. The tool
itself blocks nothing, which is the line the whole design keeps.

Every owner name is validated again here, because this is the last point before
the name leaves the process (SECURITY.md C1, C9). A name with a space, a
newline or a semicolon in it would otherwise end a record early and let the rest
of the string become a zone directive.
"""

from __future__ import annotations

from .. import safety
from . import BLOCK, header, serial

RPZ_TTL = 300
SOA_REFRESH = 3600
SOA_RETRY = 600
SOA_EXPIRE = 86400
SOA_MINIMUM = 60


def rpz(entries, zone: str = "rpz.nepcti.local", include_alerts: bool = False) -> str:
    """A BIND response policy zone. CNAME . means answer NXDOMAIN."""
    zone = zone.strip().rstrip(".")
    if not safety.is_valid_hostname(zone):
        raise safety.UnsafeValue(f"not a usable zone name: {safety.describe(zone)}")

    chosen = entries if include_alerts else [e for e in entries if e.action == BLOCK]
    lines = [
        f"$TTL {RPZ_TTL}",
        f"@ IN SOA {zone}. hostmaster.{zone}. (",
        f"    {serial()} ; serial",
        f"    {SOA_REFRESH} ; refresh",
        f"    {SOA_RETRY} ; retry",
        f"    {SOA_EXPIRE} ; expire",
        f"    {SOA_MINIMUM} ) ; minimum",
        "@ IN NS localhost.",
        ";",
    ]
    lines.extend(f";{line[1:]}" for line in header("response policy zone", entries))
    lines.append(";")
    if include_alerts:
        lines.append("; this file was generated with alerting names included, so it")
        lines.append("; blocks more than the analyst has confirmed. read it before use.")
        lines.append(";")

    for entry in chosen:
        host = safety.require_hostname(entry.host)
        reason = _comment(entry.reason)
        lines.append(f"; {host}: {reason}")
        lines.append(f"{host} CNAME .")
        lines.append(f"*.{host} CNAME .")
    if not chosen:
        lines.append("; nothing is confirmed for blocking yet")
    return "\n".join(lines) + "\n"


def _comment(text: str) -> str:
    """A zone comment runs to end of line, so a newline would escape it."""
    cleaned = safety.strip_control(text or "").replace("\n", " ").replace("\r", " ")
    return cleaned[:160]


def plain(entries, include_alerts: bool = False) -> str:
    """One hostname per line, for anything that reads a flat list."""
    chosen = entries if include_alerts else [e for e in entries if e.action == BLOCK]
    lines = header("blocked hostnames", entries)
    lines.extend(safety.require_hostname(entry.host) for entry in chosen)
    return "\n".join(lines) + "\n"


def hosts_file(entries, address: str = "0.0.0.0") -> str:
    """A hosts file, for a single machine with no resolver of its own."""
    if address not in ("0.0.0.0", "127.0.0.1", "::1"):
        raise safety.UnsafeValue("the sink address must be a loopback or null address")
    lines = header("hosts file", entries)
    for entry in (e for e in entries if e.action == BLOCK):
        lines.append(f"{address}\t{safety.require_hostname(entry.host)}")
    return "\n".join(lines) + "\n"


def dnsmasq(entries) -> str:
    """Return a dnsmasq configuration that blocks every confirmed name."""
    lines = header("dnsmasq configuration", entries)
    for entry in (e for e in entries if e.action == BLOCK):
        host = safety.require_hostname(entry.host)
        lines.append(f"address=/{host}/")
    return "\n".join(lines) + "\n"


def unbound(entries) -> str:
    """Return an Unbound configuration that blocks every confirmed name."""
    lines = header("unbound configuration", entries)
    lines.append("server:")
    for entry in (e for e in entries if e.action == BLOCK):
        host = safety.require_hostname(entry.host)
        lines.append(f'    local-zone: "{host}" always_nxdomain')
    return "\n".join(lines) + "\n"


def rpz_named_conf(zone: str = "rpz.nepcti.local", path: str = "/etc/bind/nepcti.rpz") -> str:
    """The snippet an operator pastes into named.conf, written out so the
    instruction and the file that needs it stay together."""
    zone = zone.strip().rstrip(".")
    if not safety.is_valid_hostname(zone):
        raise safety.UnsafeValue("not a usable zone name")
    return "\n".join([
        "// Paste into named.conf. Reload with: rndc reload",
        "//",
        "// qname-wait-recurse no stops BIND resolving a name it is about to",
        "// refuse, so the attacker's nameserver never sees the lookup.",
        "options {",
        "    response-policy {",
        f'        zone "{zone}";',
        "    } qname-wait-recurse no break-dnssec yes;",
        "};",
        "",
        f'zone "{zone}" {{',
        "    type master;",
        f'    file "{path}";',
        "    allow-query { none; };",
        "};",
        "",
    ])
