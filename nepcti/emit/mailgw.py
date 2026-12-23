"""Mail gateway formats.

The DNS layer kills the link; the mail gateway stops the sender. They are
different equipment and they catch different halves of the same attack, which
is why both are emitted.

A sender list is narrower than a web blocklist on purpose. A name that hosts a
phishing page is not necessarily a name that sends mail, and rejecting mail from
a domain is visible to the sender in a way that refusing a web request is not.
So only confirmed indicators go into the reject map, and the rest go into a
map that marks rather than rejects.
"""

from __future__ import annotations

from .. import safety
from . import BLOCK, header


def postfix_access(entries, include_alerts: bool = False) -> str:
    """A check_sender_access map. Run postmap on it, then reload Postfix."""
    chosen = entries if include_alerts else [e for e in entries if e.action == BLOCK]
    lines = header(
        "postfix sender access map", entries,
        note="build with: postmap /etc/postfix/nepcti-senders\n"
             "then add to main.cf:\n"
             "  smtpd_sender_restrictions = "
             "check_sender_access hash:/etc/postfix/nepcti-senders",
    )
    for entry in chosen:
        host = safety.require_hostname(entry.host)
        reason = _one_line(entry.reason)
        lines.append(f"{host}\tREJECT {reason}")
    return "\n".join(lines) + "\n"


def postfix_warn(entries) -> str:
    """The alerting half: mark, do not reject."""
    lines = header(
        "postfix sender access map, warning only", entries,
        note="these are not analyst-confirmed. WARN logs and delivers.",
    )
    for entry in entries:
        if entry.action == BLOCK:
            continue
        host = safety.require_hostname(entry.host)
        lines.append(f"{host}\tWARN {_one_line(entry.reason)}")
    return "\n".join(lines) + "\n"


def rspamd_multimap(entries, include_alerts: bool = False) -> str:
    """A map for rspamd's multimap module, keyed by domain."""
    chosen = entries if include_alerts else [e for e in entries if e.action == BLOCK]
    lines = header("rspamd multimap", entries)
    for entry in chosen:
        lines.append(safety.require_hostname(entry.host))
    return "\n".join(lines) + "\n"


def rspamd_conf(map_path: str = "/etc/rspamd/local.d/nepcti-senders.map") -> str:
    """Return the rspamd configuration that makes the mail gateway use the sender list."""
    return "\n".join([
        "# /etc/rspamd/local.d/multimap.conf",
        "# Reload with: systemctl reload rspamd",
        "NEPCTI_SENDER {",
        "  type = \"from\";",
        "  filter = \"email:domain\";",
        f"  map = \"{map_path}\";",
        "  score = 12.0;",
        "  description = \"sender domain confirmed by the bank's own analyst\";",
        "}",
        "",
    ])


def sender_domains(entries) -> str:
    """The registrable domains only, for a gateway that takes a domain list.

    A full hostname is no use to a mail gateway: mail comes from a domain, and
    three of the four confirmed indicators in this project sit on legitimate
    platforms whose registrable domain must never be rejected. Those are left
    out here rather than quietly reduced to their parent.
    """
    from ..normalize import analyze
    from ..rules import _owner_label  # noqa: F401  (kept for symmetry)

    lines = header(
        "sender domains, registrable only", entries,
        note="hosts on shared platforms are listed in full and marked, because"
             " their parent domain is legitimate and must not be rejected",
    )
    for entry in entries:
        if entry.action != BLOCK:
            continue
        analysis = analyze(entry.host)
        host = safety.require_hostname(entry.host)
        if analysis.platform:
            lines.append(f"# {host} sits on {analysis.platform}: reject the full")
            lines.append(f"# address only, never {analysis.platform} itself")
            lines.append(host)
        else:
            lines.append(analysis.registrable or host)
    return "\n".join(lines) + "\n"


def _one_line(text: str) -> str:
    """A map value is a single line, and Postfix reads the rest of it verbatim."""
    cleaned = safety.strip_control(text or "").replace("\n", " ").replace("\r", " ")
    return cleaned[:120] or "listed by NepCTI"
