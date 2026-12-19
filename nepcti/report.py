"""The two outputs meant for people rather than machines.

A management report, because a head of information security does not read a
queue, and a customer advisory, because a brand-abuse finding is acted on by
telling customers rather than by blocking anything.

Both are written under the same rule as the rest of the tool: nothing is
asserted that was not measured, and what was not looked at is stated rather
than left as a gap the reader fills in optimistically. A report that says
"no threats detected" when no source was queried is worse than no report.
"""

from __future__ import annotations

import datetime as dt

from . import enrich, news, registration, requirements as req


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def gather(conn, hours=None) -> dict:
    """Every number the report states, collected once."""
    board = req.board(conn, req.installed_connectors())
    changes = news.report(conn, hours=hours)
    return {
        "generated_at": _now(),
        "since": changes["since"],
        "requirements": board,
        "covered": [row for row in board if row["status"] == "covered"],
        "uncovered": [row for row in board if row["status"] == "uncovered"],
        "stale": [row for row in board if row["status"] == "stale"],
        "disabled": [row for row in board if row["status"] == "disabled"],
        "triage": enrich.summary(conn),
        "queue": enrich.queue(conn, priority=enrich.HIGH, limit=25),
        "campaigns": enrich.campaigns(conn)[:5],
        "news": changes,
        "registration": registration.coverage(conn),
    }


def management(conn, hours=None) -> str:
    """A page for whoever has to decide what the institution does next."""
    data = gather(conn, hours=hours)
    triage = data["triage"]
    cover = data["news"]["coverage"]
    lines = []

    lines.append("THREAT INTELLIGENCE REPORT")
    lines.append(f"Generated {data['generated_at']}")
    lines.append(f"Covering changes since {data['since']}")
    lines.append("")

    # The honest headline first, including the case where nobody looked.
    lines.append("WHAT HAPPENED")
    if not cover["looked"]:
        lines.append("  No source was queried in this period. This report")
        lines.append("  describes an unobserved window, not a quiet one, and")
        lines.append("  the absence of findings below means nothing.")
    else:
        runs, queries = cover["runs"], cover["queries"]
        lines.append(f"  {runs} collection "
                     f"{'run' if runs == 1 else 'runs'}, {queries} "
                     f"{'query' if queries == 1 else 'queries'}.")
        if cover["unproven"]:
            lines.append(f"  {cover['unproven']} of those queries did not settle")
            lines.append("  anything, so this period is not a clean zero.")
    lines.append(f"  {data['news']['headline']}.")
    lines.append("")

    if data["queue"]:
        lines.append("NEEDS A DECISION")
        for item in data["queue"]:
            lines.append(f"  {item['host']}")
            lines.append(f"      {item['meaning']}")
            if item["exchangers"]:
                lines.append(f"      mail exchanger: "
                             f"{', '.join(item['exchangers'][:2])}")
        lines.append("")

    if data["news"]["escalations"]:
        lines.append("GOT WORSE SINCE LAST TIME")
        for item in data["news"]["escalations"][:10]:
            lines.append(f"  {item['host']}: {item['from']} to {item['to']}")
        lines.append("")

    lines.append("WHAT IS BEING WATCHED")
    lines.append(f"  {triage['total']} names under observation, "
                 f"{triage['enriched']} of them checked.")
    for level in (enrich.HIGH, enrich.MEDIUM, enrich.LOW):
        count = triage["priorities"].get(level, 0)
        lines.append(f"      {level:7} {count}")
    if triage["incomplete"]:
        lines.append(f"  {triage['incomplete']} verdicts rest on incomplete")
        lines.append("  evidence and are held rather than filed as harmless.")
    lines.append("")

    if data["campaigns"]:
        lines.append("SHARED INFRASTRUCTURE")
        lines.append("  One operator's hosting often serves several brands at")
        lines.append("  once, which makes these a sector matter and not only ours.")
        for group in data["campaigns"]:
            lines.append(f"  {group['members']} names on {group['shared']}"
                         f" ({group['reason']})")
        lines.append("")

    reg = data["registration"]
    lines.append("REGISTRATION DATA")
    lines.append(f"  {reg['dated']} names carry a registration date, "
                 f"{reg['floor']} carry only a floor")
    lines.append(f"  from the registry's migration timestamp, and "
                 f"{reg['unknown']} carry neither.")
    lines.append("  Nepal publishes no RDAP and no zone file, so a .np name is")
    lines.append("  dated by the registry's own lookup or not at all.")
    lines.append("")

    lines.append("OUR OWN INTELLIGENCE REQUIREMENTS")
    lines.append(f"  {len(data['covered'])} answered, "
                 f"{len(data['stale'])} overdue, "
                 f"{len(data['uncovered'])} with no source behind them, "
                 f"{len(data['disabled'])} switched off.")
    for row in data["uncovered"]:
        lines.append(f"  not answerable: {row['id']} {row['question']}")
        for reason in row.get("reasons", [])[:2]:
            lines.append(f"      {reason}")
    lines.append("")

    lines.append("WHAT THIS REPORT DOES NOT COVER")
    lines.append("  Nothing here was blocked by this tool. It publishes, and")
    lines.append("  the resolver, proxy and mail gateway enforce.")
    lines.append("  No practitioner or customer was surveyed, so no claim is")
    lines.append("  made about how any of this was received.")
    if data["uncovered"]:
        lines.append("  The requirements listed above as unanswerable were not")
        lines.append("  checked at all, by anything.")
    return "\n".join(lines) + "\n"


ADVISORY_KINDS = {
    "brand_abuse": (
        "Our name is being used by a website we do not operate",
        "Do not enter any personal or account details on it."),
    "phishing": (
        "A fraudulent website is imitating our online service",
        "Do not enter your credentials, PIN or one-time code on it."),
    "fake_app": (
        "An application using our name is circulating outside the official stores",
        "Delete it, and install our app only from the official store listing."),
}


def advisory(host: str, kind: str = "phishing", institution: str = "",
             channel: str = "") -> str:
    """Customer-facing text for a finding a customer has to act on.

    Defanged, because an advisory that carries a live link teaches the reader
    to click one. Plain, because it is read by people who are not in security.
    """
    headline, instruction = ADVISORY_KINDS.get(kind, ADVISORY_KINDS["phishing"])
    name = institution or "this institution"
    shown = defang(host)

    lines = [
        f"SECURITY NOTICE FROM {name.upper()}",
        "",
        headline + ":",
        "",
        f"    {shown}",
        "",
        "This is not ours. " + instruction,
        "",
        "What to do",
        "  Reach us only through the address and app you already use, or the",
        "  telephone number printed on your card or passbook.",
        "  If you entered anything on that site, contact us at once and change",
        "  your password and PIN.",
        "  Forward the message that sent you there, if you still have it.",
        "",
        "What we are doing",
        "  The address has been reported and is being blocked on our own",
        "  network. Taking it off the internet is not in our hands, so it may",
        "  stay reachable for a while.",
        "",
        "We will never ask for your password, PIN or one-time code, by any",
        "message, call or form.",
    ]
    if channel:
        lines += ["", f"Reported to customers through: {channel}"]
    return "\n".join(lines) + "\n"


def defang(host: str) -> str:
    """A name written so nobody clicks it by accident."""
    return (host or "").replace(".", "[.]")
