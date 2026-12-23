"""Command line entry point."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys

from . import config as config_module
from . import assets, audit, decay, gate, ingest, normalize, policy as policy_module
from . import requirements, review, rules, safety, store, trust, variants


def _header(text: str) -> str:
    return f"\n{text}\n" + "-" * len(text)


def _s(value) -> str:
    """Strip control characters before printing untrusted text (C4)."""
    return safety.strip_control(value if isinstance(value, str) else str(value))


def cmd_init(args) -> int:
    """nepcti init: create the database and record where the research files are."""
    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    store.set_meta(conn, "created_at", dt.datetime.now().replace(microsecond=0).isoformat())
    store.set_meta(conn, "research_dir", str(cfg.research_dir))
    conn.commit()
    print(f"database ready at {cfg.db_path}")
    print(f"research data will be read from {cfg.research_dir}")
    from . import model as model_module
    shipped, mine = cfg.research_dir / "model.json", model_module.model_path(cfg)
    if shipped.exists() and not mine.exists():
        mine.write_bytes(shipped.read_bytes())
        print("the trained model that ships with the tool was installed")
    return 0


def cmd_ingest(args) -> int:
    """nepcti ingest: load the research data (targets, lure terms, MISP events, candidates and labels)."""
    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    started = dt.datetime.now().replace(microsecond=0).isoformat()
    try:
        counts = ingest.ingest_all(conn, cfg.research_dir)
    except FileNotFoundError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    finished = dt.datetime.now().replace(microsecond=0).isoformat()
    rejected = counts.pop("_rejected", [])
    conn.execute(
        "INSERT INTO runs (kind, started_at, finished_at, counts) VALUES ('ingest', ?, ?, ?)",
        (started, finished, json.dumps(counts, sort_keys=True)),
    )
    conn.commit()
    print(_header("loaded"))
    for key in sorted(counts):
        print(f"  {key:22} {counts[key]}")
    if rejected:
        print(_header("rejected hostnames (not stored)"))
        for where, value in rejected[:20]:
            print(f"  {where:34} {_s(value)}")
        if len(rejected) > 20:
            print(f"  ... and {len(rejected) - 20} more")
    return cmd_stats(args)


def cmd_stats(args) -> int:
    """nepcti stats: show how many rows each table holds and compare them with the expected counts."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    counts = store.table_counts(conn)
    expected = cfg.expected_counts
    print(_header("database contents"))
    failures = 0
    for key in sorted(counts):
        want = expected.get(key)
        if want is None:
            print(f"  {key:22} {counts[key]}")
            continue
        ok = counts[key] == want
        failures += 0 if ok else 1
        mark = "ok" if ok else "MISMATCH"
        print(f"  {key:22} {counts[key]:>6}   expected {want:>6}   {mark}")
    if failures:
        print(f"\n{failures} count(s) did not match the research data")
        return 1
    if expected:
        print("\nall expected counts match the research data")
    return 0


def _known(conn, analysis) -> list:
    notes = []
    host = analysis.host_ascii or analysis.host
    row = conn.execute(
        "SELECT kind, label, confidence, to_ids FROM indicators WHERE host = ?", (host,)
    ).fetchone()
    if row:
        flag = "flagged for detection" if row["to_ids"] else "not flagged for detection"
        notes.append(
            f"known {row['kind']}: label '{row['label']}', "
            f"confidence {row['confidence']}, {flag}"
        )
    row = conn.execute("SELECT source, note FROM allowlist WHERE domain = ?", (host,)).fetchone()
    if row:
        notes.append(f"on the trusted list (source: {row['source']})")
    row = conn.execute(
        "SELECT domain, brand_id FROM official_domains WHERE domain = ?", (host,)
    ).fetchone()
    if row:
        notes.append(f"official domain of {row['brand_id']}")
    if analysis.skeleton:
        rows = conn.execute(
            "SELECT domain, brand_id FROM official_domains WHERE skeleton = ? AND domain != ?",
            (analysis.skeleton, host),
        ).fetchall()
        for match in rows:
            notes.append(
                f"reads the same as the official domain {match['domain']} ({match['brand_id']})"
            )
    row = conn.execute(
        "SELECT label, priority FROM labels WHERE host = ?", (host,)
    ).fetchone()
    if row:
        notes.append(f"analyst label from the research set: '{row['label']}' (priority {row['priority']})")
    return notes


def cmd_check(args) -> int:
    """nepcti check: analyse one hostname or URL and print what normalisation found."""
    cfg = config_module.load(args.config)
    limits = cfg.limits
    analysis = normalize.analyze(
        args.target,
        max_host_len=limits.get("max_host_len", 60),
        max_labels=limits.get("max_labels", 5),
    )

    if args.json:
        payload = {
            "raw": analysis.raw,
            "host": analysis.host,
            "host_unicode": analysis.host_unicode,
            "host_ascii": analysis.host_ascii,
            "skeleton": analysis.skeleton,
            "registrable": analysis.registrable,
            "suffix": analysis.suffix,
            "platform": analysis.platform,
            "is_ip": analysis.is_ip,
            "n_labels": analysis.n_labels,
            "host_len": analysis.host_len,
            "label_scripts": analysis.label_scripts,
            "flags": [{"code": f.code, "detail": f.detail} for f in analysis.flags],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print(_header("name"))
    print(f"  input         {_s(analysis.raw)}")
    print(f"  host          {_s(analysis.host)}")
    if analysis.host_unicode != analysis.host:
        print(f"  readable      {_s(analysis.host_unicode)}")
    if analysis.host_ascii != analysis.host:
        print(f"  punycode      {_s(analysis.host_ascii)}")
    print(f"  skeleton      {_s(analysis.skeleton)}")
    if not analysis.is_ip:
        print(f"  registrable   {_s(analysis.registrable)}")
        suffix_note = "  (shared hosting or dynamic DNS)" if analysis.platform else ""
        print(f"  suffix        {_s(analysis.suffix)}{suffix_note}")
    print(f"  parts         {analysis.n_labels}    length {analysis.host_len}")
    if analysis.userinfo:
        print(f"  text before @ {_s(analysis.userinfo)}")
    if analysis.label_scripts:
        scripts = "  ".join(
            f"{_s(label)}={'+'.join(value) or 'none'}"
            for label, value in analysis.label_scripts.items()
        )
        print(f"  scripts       {scripts}")
    if not safety.is_valid_hostname(analysis.host_ascii) and not analysis.is_ip:
        print("  note          this name is not a canonical hostname, so it will "
              "never be written to a block list")

    print(_header("findings"))
    if analysis.flags:
        for item in analysis.flags:
            print(f"  {item.code:24} {_s(item.detail)}")
    else:
        print("  nothing unusual in the structure of this name")

    if cfg.db_path.exists():
        conn = store.connect(cfg.db_path)
        notes = _known(conn, analysis)
        print(_header("known data"))
        if notes:
            for note in notes:
                print(f"  {note}")
        else:
            print("  not seen in the loaded research data")
    return 0


def cmd_variants(args) -> int:
    """nepcti variants: generate lookalike names for the protected brands."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    if args.reset:
        conn.execute("DELETE FROM variants")
        conn.commit()
    totals = variants.store_all(
        conn, max_variants=args.max_per_domain, brand_id=args.brand
    )
    print(_header("variant generation"))
    for key in ("domains", "generated", "stored", "skipped_legitimate", "unique_hosts"):
        print(f"  {key:22} {totals[key]}")
    if totals["skipped_legitimate"]:
        print("\n  skipped names were official or trusted domains and were never stored")
    return 0


def cmd_gate(args) -> int:
    """nepcti gate: find which generated lookalike names really exist, first from collected data."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    local = gate.promote_from_local_evidence(conn)
    print(_header("evidence from collected data"))
    for source, count in local.items():
        print(f"  matched in {source + 's':18} {count}")

    if args.resolve:
        print(_header("dns lookups"))
        print(f"  resolving up to {args.max_lookups} names, {gate.DNS_TIMEOUT}s timeout")
        print("  note: an attacker's own nameserver can see that their domain was "
              "looked up.\n        use a public recursive resolver to avoid showing "
              "the bank's address.")
        result = gate.resolve_pending(conn, max_lookups=args.max_lookups)
        for key, value in result.items():
            print(f"  {key:22} {value}")
    else:
        print("\n  dns checking is off. pass --resolve to look names up.")

    print(_header("variant status"))
    for key, value in gate.summary(conn).items():
        print(f"  {key:22} {value}")

    rows = gate.by_algorithm(conn)
    if rows:
        print(_header("by algorithm"))
        print(f"  {'algorithm':18} {'generated':>10} {'confirmed':>10}")
        for row in rows:
            print(f"  {row['algorithm']:18} {row['generated']:>10} {row['confirmed'] or 0:>10}")
    return 0


ACTION_LABEL = {
    "block": "BLOCK",
    "alert": "ALERT",
    "monitor": "MONITOR",
    "allow": "ALLOW",
}


def cmd_verdict(args) -> int:
    """nepcti verdict: decide what to do about a name on a given type of machine."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    pol = policy_module.load()
    try:
        verdict = rules.evaluate(conn, args.target, args.asset, pol=pol)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        print(f"asset classes: {', '.join(pol.asset_classes)}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({
            "host": verdict.host,
            "asset_class": verdict.asset_class,
            "action": verdict.action,
            "trusted": verdict.trusted,
            "trust_reason": verdict.trust_reason,
            "findings": [vars(f) for f in verdict.findings],
            "suppressed": [vars(f) for f in verdict.suppressed],
        }, indent=2, ensure_ascii=False))
        return 0

    print(_header("verdict"))
    print(f"  host          {_s(verdict.host)}")
    print(f"  machine       {verdict.asset_class}  ({pol.describe(verdict.asset_class)})")
    print(f"  action        {ACTION_LABEL.get(verdict.action, verdict.action)}")
    if verdict.trusted:
        print(f"  trusted       {_s(verdict.trust_reason)}")

    shown = verdict.findings or verdict.suppressed
    if shown:
        print(_header("because"))
        for finding in shown:
            action = pol.action_for(verdict.asset_class, finding.rule_id)
            note = "  [overruled by trust]" if verdict.trusted and finding in verdict.suppressed else ""
            print(f"  {finding.rule_id}  {finding.name:28} {action:8}{note}")
            print(f"       {_s(finding.reason)}")
    else:
        print("\n  no rule matched this name")
    return 0


def cmd_asset(args) -> int:
    """nepcti asset: declare, list or retire what this institution protects."""
    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    try:
        if args.ambiguous:
            shared = assets.ambiguous_forms(conn)
            if not shared:
                print("no brand word is claimed by more than one institution")
                return 0
            print(f"{len(shared)} brand words name more than one institution, "
                  f"so a mention of one attributes to neither:\n")
            for form, owners in sorted(shared.items()):
                print(f"  {form}")
                for owner in sorted(owners):
                    print(f"      {owner}")
            return 0

        if args.load_sample:
            report = assets.load_sample(conn, cfg.research_dir, actor=args.actor)
            print(f"loaded {report['brands']} brands, {report['domains']} domains, "
                  f"{report['keywords']} products as sample data")
            if report["skipped"]:
                print(f"  {len(report['skipped'])} skipped:")
                for line in report["skipped"][:10]:
                    print(f"    {line}")
            print("  marked source=sample: a bank replaces these with its own")
            return 0

        if args.import_csv:
            report = assets.import_csv(conn, args.import_csv, actor=args.actor)
            print(f"imported {report['added']} assets")
            return 0

        if args.add:
            if not args.type:
                print("error: --type is required when adding", file=sys.stderr)
                return 2
            row = assets.add(
                conn, args.type, args.add, actor=args.actor, owner=args.owner or "",
                criticality=args.criticality, verified=args.verified,
                sector=args.sector or "", notes=args.note or "",
            )
            print(f"{row['type']} {row['canonical']} recorded as {row['id']}")
            return 0

        if args.retire:
            if assets.retire(conn, args.retire, actor=args.actor, reason=args.note or ""):
                print(f"retired {args.retire}")
                return 0
            print(f"error: no asset {args.retire}", file=sys.stderr)
            return 2
    except assets.AssetError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    rows = assets.listing(conn, args.type, include_retired=args.all)
    if not rows:
        print("no assets declared yet. Start with: nepcti asset --load-sample")
        return 0
    for row in rows:
        flags = []
        if row["verified"]:
            flags.append("verified")
        if row["source"] == "sample":
            flags.append("sample")
        if row["retired_at"]:
            flags.append("retired")
        suffix = ("  [" + ", ".join(flags) + "]") if flags else ""
        print(f"  {row['id']:14} {row['type']:12} {row['canonical'][:48]:48}"
              f" c{row['criticality']}{suffix}")
    print(f"\n{len(rows)} asset{'s' if len(rows) != 1 else ''}")
    for kind, counts in assets.summary(conn).items():
        print(f"  {kind:12} {counts['total']:4}  sample {counts['sample']:4}"
              f"  verified {counts['verified']:4}")
    return 0


def cmd_requirement(args) -> int:
    """nepcti requirement: load, audit, list or switch the questions the institution needs answered."""
    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    try:
        if args.load:
            report = requirements.load_pack(conn, args.load, actor=args.actor)
            print(f"pack {report['pack']}: {report['created']} new, "
                  f"{report['updated']} updated, {report['unchanged']} unchanged, "
                  f"{report['retired']} retired")
            for line in report["errors"]:
                print(f"  refused: {line}", file=sys.stderr)
            if report["created"]:
                print("  new requirements arrive switched off. Turn one on with:")
                print("    nepcti requirement --enable IR-01 --note 'why'")
            return 1 if report["errors"] else 0

        if args.audit:
            from . import assets as assets_module
            held = {r["type"] for r in assets_module.listing(conn)}
            report = requirements.audit_pack(
                args.audit, requirements.installed_connectors(), held or None)
            print(f"parsed {report['parsed']} requirement files")
            for line in report["errors"]:
                print(f"  unreadable: {line}", file=sys.stderr)
            for finding in report["findings"]:
                print(f"  [{finding['severity']:5}] {finding['id']:16} {finding['message']}")
            serious = [f for f in report["findings"] if f["severity"] == "error"]
            if not report["findings"]:
                print("  nothing to report")
            print(f"\n{len(serious)} errors, "
                  f"{len([f for f in report['findings'] if f['severity'] == 'warn'])} warnings")
            return 1 if serious or report["errors"] else 0

        if args.enable or args.disable:
            target = args.enable or args.disable
            if requirements.set_enabled(conn, target, bool(args.enable),
                                        actor=args.actor, reason=args.note or ""):
                print(f"{target} is now {'on' if args.enable else 'off'}")
                return 0
            print(f"error: no requirement {target}", file=sys.stderr)
            return 2
    except requirements.RequirementError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    rows = requirements.board(conn, requirements.installed_connectors())
    if not rows:
        print("no requirements loaded. Start with:")
        print("  nepcti requirement --load requirements/nepal-financial")
        return 0
    for row in rows:
        mark = "on " if row["enabled"] else "off"
        print(f"  {row['id']:8} p{row['priority']} {mark} {row['status']:10} "
              f"{row['question'][:52]}")
        if args.why:
            for reason in row["reasons"]:
                print(f"             - {reason}")
    counts = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    print("\n" + "  ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
    print("an uncovered requirement is a visible gap, not a failure")
    return 0


def cmd_source(args) -> int:
    """nepcti source: list the collectors and whether each one is configured."""
    from . import connect

    # This used to be an empty dict, so every source reported "needs
    # configuration" however well configured it was, on the one screen an
    # operator would use to confirm a key had landed.
    cfg = config_module.load(args.config)
    settings = cfg.connectors
    if args.check:
        source = connect.get(args.check, settings.get(args.check, {}))
        if source is None:
            print(f"error: no connector {args.check}", file=sys.stderr)
            return 2
        health = source.cached_health(force=True)
        print(f"{source.id}: {health.status} in {health.latency_ms}ms")
        print(f"  {health.detail}")
        print(f"  an empty answer from this source can be trusted: "
              f"{'yes' if health.trusts_empty else 'no'}")
        return 0 if health.status == connect.UP else 1

    shown = config_module.redacted(settings)
    stray = config_module.unmatched_environment()
    if stray:
        print("  these environment variables name no source, so nothing read"
              " them:")
        for name in stray:
            print(f"    {name}")
        print("  the source ids are the first column below; SearXNG is"
              " 'search', not 'searxng'\n")
    for row in connect.describe_all(settings):
        state = "ready" if row["configured"] else "needs configuration"
        print(f"  {row['id']:12} {row['kind']:6} {state:20} "
              f"takes {','.join(row['supports'])}")
        print(f"               {row['name']}")
        needed = (row.get("requires") or {}).get("credentials") or []
        if needed:
            have = shown.get(row["id"], {})
            for key in needed:
                value = have.get(key)
                print(f"               {key}: "
                      f"{value if value else 'not set'}")
        elif row["id"] in shown and shown[row["id"]]:
            for key, value in sorted(shown[row["id"]].items()):
                print(f"               {key}: {value}")
        print(f"               risk {row['risk']}: {row['risk_note']}")
        if not row["can_verify_empty"]:
            print("               cannot prove an empty answer is real")
    return 0


def cmd_feedback(args) -> int:
    """nepcti feedback: report whether the work helped, the sixth step of the intelligence cycle."""
    from . import feedback as feedback_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)

    if args.matrix:
        matrix = feedback_module.coverage_matrix(conn)
        print(f"{matrix['answered']} of {matrix['total']} requirements "
              f"answered by a source that ran\n")
        print(f"{'requirement':10} {'state':11} sources")
        for row in matrix["requirements"]:
            sources = ", ".join(row["connectors"]) or "none"
            print(f"{row['id']:10} {row['status']:11} {sources}")
            if row["gap"]:
                for reason in row["reasons"][:2]:
                    print(f"{'':22} {reason}")
        if matrix["unused_connectors"]:
            print(f"\nconnectors nothing asks for: "
                  f"{', '.join(matrix['unused_connectors'])}")
        return 0

    print(feedback_module.summarise(
        feedback_module.report(conn, days=args.days)), end="")
    return 0


def cmd_report(args) -> int:
    """nepcti report: write a plain-language management report for whoever decides."""
    from . import report as report_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    text = report_module.management(conn, hours=args.hours)
    if args.out:
        import pathlib

        path = pathlib.Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"written to {path}")
    else:
        print(text, end="")
    return 0


def cmd_advisory(args) -> int:
    """nepcti advisory: write customer-facing warning text for one confirmed finding."""
    from . import report as report_module

    cfg = config_module.load(args.config)
    store.init_db(cfg.db_path)
    if not safety.is_valid_hostname(args.host):
        print(f"not a usable hostname: {safety.describe(args.host)}")
        return 2
    print(report_module.advisory(args.host, kind=args.kind,
                                 institution=args.institution,
                                 channel=args.channel), end="")
    return 0


def cmd_text(args) -> int:
    """nepcti text: extract indicators from free text in a file or from standard input."""
    from . import assets as assets_module
    from . import text as text_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)

    import pathlib

    if args.path == "-":
        body = sys.stdin.read()
    else:
        body = pathlib.Path(args.path).read_text(errors="replace")

    found = text_module.extract(body, assets_module.surface_forms(conn))

    print(text_module.summarise(found))
    for key, label in (("hosts", "hostname"), ("email_domains", "mail domain"),
                       ("addresses", "address")):
        for value in found.get(key) or []:
            print(f"  {label:12} {value}")
    for mention in found.get("mentions") or []:
        if mention.get("ambiguous"):
            print(f"  {'mention':12} {mention['surface']} "
                  f"(claimed by {len(mention['assets'])} institutions, so it "
                  f"names no one of them)")
        else:
            print(f"  {'mention':12} {mention['surface']} "
                  f"(a mention, not an indicator)")
    if found.get("tricks"):
        print("\nhow it was written:")
        for trick in found["tricks"]:
            print(f"  {trick}")
    print(f"\nthe body itself was not kept: {', '.join(found['minimised'])}")
    return 0


def cmd_news(args) -> int:
    """nepcti news: show what changed since the last run."""
    from . import news as news_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)

    report = news_module.report(conn, hours=args.hours, since=args.since)
    print(f"since {report['since']}")
    print(f"{report['headline']}\n")

    cover = report["coverage"]
    print(f"  {cover['runs']} runs, {cover['queries']} queries")
    if cover["unproven"]:
        print(f"  {cover['unproven']} of them did not settle anything, so this "
              f"window is not a clean zero")

    if report["urgent"]:
        print("\nneeds a decision:")
        for item in report["urgent"]:
            where = item.get("from")
            arrow = f"{where} -> {item.get('to', item.get('class', ''))}" \
                if where else item.get("class", "")
            print(f"  {item['host'][:44]:44} {arrow}")
            if item.get("exchangers"):
                print(f"  {'':44} mail: {', '.join(item['exchangers'][:2])}")

    if report["escalations"]:
        print(f"\nescalated ({len(report['escalations'])}):")
        for item in report["escalations"][: args.limit]:
            print(f"  {item['host'][:44]:44} {item['from']} -> {item['to']}")

    if report["arrivals"]:
        print(f"\nnew ({len(report['arrivals'])}):")
        for item in report["arrivals"][: args.limit]:
            print(f"  {item['host'][:44]:44} {item['class']}")

    if report["de_escalations"]:
        print(f"\nquietened ({len(report['de_escalations'])}):")
        for item in report["de_escalations"][: args.limit]:
            print(f"  {item['host'][:44]:44} {item['from']} -> {item['to']}")
    return 0


def cmd_schedule(args) -> int:
    """nepcti schedule: show which requirements are due and how to run them from cron."""
    from . import plan as plan_module
    from . import requirements as req_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)

    if args.cron:
        import pathlib
        where = pathlib.Path(__file__).resolve().parent.parent
        print("# nepcti runs and exits, so cron is the scheduler. One line:")
        print(f"*/30 * * * * cd {where} && python3 -m nepcti.cli run --due "
              f"&& python3 -m nepcti.cli registration && "
              f"python3 -m nepcti.cli enrich >> {where}/data/cron.log 2>&1")
        print("\n# It checks every half hour and acts only on what is due, so a")
        print("# requirement's own schedule decides how often it really runs.")
        return 0

    rows = req_module.listing(conn)
    due_now = {row["id"] for row in plan_module.due(conn)}
    print(f"{'requirement':10} {'schedule':9} {'last run':21} state")
    for row in rows:
        if not row["enabled"]:
            state = "disabled"
        elif row["id"] in due_now:
            state = "due now"
        elif req_module._is_stale(row):
            state = "stale"
        else:
            state = "waiting"
        last = (row["last_run_at"] or "never")[:19]
        print(f"{row['id']:10} {row['schedule']:9} {last:21} {state}")
    return 0


def cmd_registration(args) -> int:
    """nepcti registration: look up registration dates by RDAP or the .np registry."""
    from . import enrich as enrich_module
    from . import registration as reg_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)

    if args.coverage:
        report = reg_module.coverage(conn)
        print(f"{report['total']} names")
        print(f"  {report['dated']:5} have a registration date")
        print(f"  {report['floor']:5} have only a floor, from the registry's "
              f"migration timestamp")
        print(f"  {report['unknown']:5} have neither")
        for route, count in sorted(report["by_route"].items()):
            print(f"  {count:5} would be looked up by {route}")
        return 0

    report = reg_module.look_up(conn, limit=args.limit,
                                settings=cfg.connectors)
    if report["detail"]:
        print(report["detail"])
        return 0
    print(f"asked {report['asked']}, dated {report['dated']}")
    for route, count in sorted(report["by_route"].items()):
        state = report["health"].get(route, "unknown")
        print(f"  {route:12} {count:5} queries, source {state}")
    for status, count in sorted(report["by_status"].items()):
        print(f"  {status:18} {count}")

    settled = enrich_module.reclassify(conn)
    print(f"\ntriage re-run over {settled['reviewed']} names, "
          f"{settled['changed']} changed")
    return 0


def cmd_enrich(args) -> int:
    """nepcti enrich: add DNS facts and a triage class to collected names, then rank them with the model."""
    from . import enrich as enrich_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    from . import normalise
    own = normalise.mark_own_names(conn)
    conn.commit()
    if own:
        print(f"{own} of the institutions' own names taken out of the queue")

    if args.reclassify:
        settled = enrich_module.reclassify(conn)
        print(f"reviewed {settled['reviewed']} names, {settled['changed']} changed")
        return 0

    report = enrich_module.enrich(conn, limit=args.limit, only_new=not args.refresh)
    if report["detail"]:
        print(report["detail"])
    print(f"enriched {report['enriched']} names")
    for verdict, count in sorted(report["classes"].items(),
                                 key=lambda item: -item[1]):
        meaning = enrich_module.MEANING.get(verdict, "")
        print(f"  {count:5}  {verdict:20} {meaning}")

    totals = enrich_module.summary(conn)
    print(f"\n{totals['enriched']} of {totals['total']} names enriched, "
          f"{totals['incomplete']} on incomplete evidence")
    for level in ("high", "medium", "low"):
        print(f"  {level:7} {totals['priorities'].get(level, 0)}")
    # The last analysis step: the model ranks what was collected.
    _print_rank(conn, cfg)
    return 0


def _print_rank(conn, cfg, top: int = 15) -> None:
    from . import rank as rank_module

    result = rank_module.rank(conn, cfg, top=top)
    if not result["ran"]:
        print(f"\nmodel ranking skipped: {result['reason']}")
        return
    print(f"\nmodel ranking: {result['scored']} names scored, {result['over']} "
          f"over the alert threshold {result['threshold']}")
    print("  the score orders the queue; it never blocks or labels anything")
    for item in result["top"]:
        print(f"  {item['score']:.4f}  {item['host']}")


def cmd_rank(args) -> int:
    """nepcti rank: score every collected name with the model, the last analysis step."""
    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    _print_rank(conn, cfg, top=args.top)
    return 0


def cmd_queue(args) -> int:
    """nepcti queue: list what needs a decision, most serious first."""
    from . import enrich as enrich_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)

    items = enrich_module.queue(conn, priority=args.priority, limit=args.limit)
    if not items:
        print("nothing waiting")
        return 0
    for item in items:
        mark = "?" if item["incomplete"] else " "
        print(f"{item['priority']:7}{mark} {item['host'][:46]:46} {item['class']}")
        if item["exchangers"]:
            print(f"          mail: {', '.join(item['exchangers'][:3])}")
    print(f"\n{len(items)} shown. ? marks incomplete evidence.")
    return 0


def cmd_campaigns(args) -> int:
    """nepcti campaigns: group names by the address, name server or mail server they share."""
    from . import enrich as enrich_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)

    groups = enrich_module.campaigns(conn, minimum=args.minimum)
    if not groups:
        print("no shared infrastructure found")
        return 0
    for group in groups[: args.limit]:
        print(f"{group['members']:5} names  {group['shared']:40} "
              f"{group['reason']}")
        if args.names:
            for name in group["names"][:10]:
                print(f"          {name}")
    print(f"\n{len(groups)} groups")
    return 0


def cmd_run(args) -> int:
    """nepcti run: collect for the requirements that are due, or for all of them."""
    from . import plan as plan_module

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)

    rows = plan_module.due(conn) if args.due else None
    if args.due and not rows:
        print("nothing is due")
        return 0

    budget = args.budget if args.budget else None
    # The operator's connector settings (keys, channels, the onion switch).
    # Both calls ran without them until 8 Dec 2026, so a key in
    # credentials.json was never used by a real run.
    built = plan_module.build(conn, rows, budget=budget, minutes=args.minutes,
                              settings=cfg.connectors)
    for line in built["skipped"]:
        print(f"  not planned: {line}")
    print(f"planned {built['planned']} distinct queries "
          f"({built['reused']} answered recently), issuing {len(built['queries'])}, "
          f"leaving {built['trimmed']} for a later run")

    if args.dry_run:
        from collections import Counter
        for connector, count in Counter(q.connector for q in built["queries"]).items():
            print(f"  {connector:10} {count}")
        return 0

    report = plan_module.execute(conn, built, actor=args.actor,
                                 settings=cfg.connectors,
                                 deadline_seconds=args.minutes * 60)
    print(f"\nrun {report['run_id']}: {report['status']}")
    print(f"  issued {report['issued']}, observations {report['observations']}")
    for connector, state in sorted(report["health"].items()):
        mark = "" if state == "up" else "   <- empty answers from this source are not trusted"
        print(f"  {connector:10} {state}{mark}")
    for status, count in report["by_status"].items():
        if count:
            print(f"  {status:18} {count}")
    return 0 if report["status"] in ("ok", "partial") else 1


def cmd_trust(args) -> int:
    """nepcti trust: list, add or remove trusted names."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    if args.add:
        try:
            result = review.trust_domain(
                conn, args.add, actor=args.actor, kind=args.kind, scope=args.scope,
                subtree=args.subtree, reason=args.note or "",
            )
        except safety.UnsafeValue as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        print(f"trusted {result['domain']} as {result['kind']} on {result['scope']}"
              + (" including subdomains" if result["subtree"] else ""))
        if result["overridden"]:
            print(f"  recorded as an exception: overruled {', '.join(result['overridden'])}")
        return 0
    if args.remove:
        removed = trust.remove(conn, args.remove, kind=args.kind, scope=args.scope,
                               actor=args.actor, note=args.note or "")
        print(f"removed {removed} entr{'y' if removed == 1 else 'ies'}")
        return 0

    rows = trust.listing(conn, kind=args.kind if args.kind != "legitimate" else None,
                         scope=args.scope if args.scope != "global" else None)
    print(_header("trusted entries"))
    print(f"  {'domain':34} {'kind':12} {'scope':20} sub  source")
    for row in rows:
        print(f"  {_s(row['domain']):34} {row['kind']:12} {row['scope']:20} "
              f"{'yes' if row['subtree'] else 'no ':4} {_s(row['source'] or '')}")
    print(f"\n  {len(rows)} shown")
    return 0


def cmd_confirm(args) -> int:
    """nepcti confirm: record an analyst's confirmation of a name, with a label, confidence and reason."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    result = review.confirm(
        conn, args.target, args.label, actor=args.actor,
        confidence=args.confidence, reason=args.reason or "",
    )
    print(f"confirmed {_s(result['host'])} as {result['label']}")
    print(f"  flagged for automated blocking: "
          f"{'yes' if result['flagged_for_detection'] else 'no'}")
    print(f"  the engine had said: {result['engine_said']}")

    # What the requirements that collected this host asked for, which is the
    # whole point of a requirement declaring `outputs`.
    from . import dispatch as dispatch_module

    sent = dispatch_module.dispatch(conn, result["host"], cfg.out_dir,
                                    actor=args.actor)
    if sent["requirements"]:
        print(f"  collected under: {', '.join(sent['requirements'])}")
    for written in sent["written"]:
        print(f"  wrote {written['file']}")
    if sent["stale"]:
        print(f"  these are whole-file outputs and are now out of date:"
              f" {', '.join(sent['stale'])}")
        print("  run `nepcti emit` to rebuild them")
    for note in sent["skipped"]:
        print(f"  not written: {note}")
    return 0


def cmd_reject(args) -> int:
    """nepcti reject: record that a flagged name is harmless, optionally trusting it from now on."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    result = review.reject(
        conn, args.target, actor=args.actor, reason=args.reason or "",
        add_to_trust=args.trust, subtree=args.subtree,
    )
    print(f"rejected {_s(result['host'])}")
    print(f"  the engine had said: {result['engine_said']}")
    if result["rules_overruled"]:
        print(f"  rules overruled and recorded: {', '.join(result['rules_overruled'])}")
    if result["trusted"]:
        print("  added to the known legitimate list")
    return 0


def cmd_review(args) -> int:
    """nepcti review: show what is waiting for a decision."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    items = review.queue(conn, asset_class=args.asset, limit=args.limit)
    print(_header(f"waiting for a decision ({len(items)} shown)"))
    for item in items:
        print(f"  {ACTION_LABEL[item['action']]:8} {_s(item['host'])}")
        print(f"           {', '.join(item['rules'])}")
        if item["reasons"]:
            print(f"           {_s(item['reasons'][0])}")
    if not items:
        print("  nothing waiting")
    return 0


def cmd_age(args) -> int:
    """nepcti age: age indicators that are past their time to live."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    result = decay.apply_ageing(conn, actor=args.actor, table=cfg.indicator_ttl_days)
    print(_header("indicator ageing"))
    for key, value in result.items():
        print(f"  {key:22} {value}")
    print(_header("status"))
    for status, count in sorted(decay.summary(conn).items()):
        print(f"  {status:22} {count}")
    due = decay.due_for_recheck(conn, limit=args.limit)
    if due:
        print(_header(f"due for re-verification ({len(due)})"))
        for row in due:
            print(f"  {_s(row['host']):44} {row['label'] or '':16} due {row['expires_at']}")
    return 0


def cmd_audit(args) -> int:
    """nepcti audit: read the append-only audit log, or only the overrides."""
    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    rows = (
        audit.exceptions(conn, limit=args.limit)
        if args.exceptions
        else audit.listing(conn, host=args.host, action=args.action, limit=args.limit)
    )
    title = "exceptions: where a person overruled the engine" if args.exceptions else "audit log"
    print(_header(f"{title} ({len(rows)} shown)"))
    for row in rows:
        print(f"  {row['at']}  {row['actor']:12} {row['action']:14} {_s(row['host'] or '')}")
        if row["rules_overridden"]:
            print(f"      overruled: {row['rules_overridden']}")
        if row["reason"]:
            print(f"      reason: {_s(row['reason'])}")
    if not rows:
        print("  nothing recorded")
    return 0


def cmd_learn(args) -> int:
    """nepcti learn: read resolver logs to discover which names a network actually reaches."""
    from . import observe

    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    observe.init_schema(conn)

    if args.path:
        for path in args.path:
            if not os.path.exists(path):
                print(f"error: no such log: {path}", file=sys.stderr)
                return 2
        print(_header("reading logs"))
        for path in args.path:
            result = observe.learn(conn, path, source=args.source or "")
            print(f"  {path}")
            print(f"    {result['lines']} lines, {result['hosts']} distinct names, "
                  f"{result['skipped']} lines with no usable name")

    report = observe.summary(conn, limit=args.limit)
    if not report["total_hosts"]:
        print("\n  nothing observed yet. give it a resolver or proxy log:")
        print("    nepcti learn /var/log/named/query.log")
        return 0

    print(_header("what this network reaches"))
    print(f"  {report['total_hosts']} distinct names, "
          f"{report['total_queries']} queries")
    print()
    for category, entry in report["groups"].items():
        print(f"  {category:34} {entry['hosts']:>6} names  "
              f"{entry['queries']:>8} queries")

    if report["unknown"]:
        print(_header(f"unknown, highest traffic first ({len(report['unknown'])} shown)"))
        print(f"  {'name':48} {'queries':>8} {'clients':>8}")
        for row in report["unknown"]:
            print(f"  {_s(row['host']):48} {row['queries']:>8} {row['clients']:>8}")
        print("\n  nothing here is trusted by having been seen. promote what")
        print("  belongs with: nepcti permit <name> --asset <class>")
    return 0


def cmd_promote(args) -> int:
    """nepcti permit: put an observed name on the permitted list for one type of machine."""
    from . import observe

    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    try:
        result = observe.promote(
            conn, args.promote, args.asset, actor=args.actor,
            reason=args.reason or "",
        )
    except safety.UnsafeValue as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"permitted {result['domain']} on {result['scope']}, including subdomains")
    if result["overridden"]:
        print(f"  recorded as an exception: overruled {', '.join(result['overridden'])}")
    return 0


def cmd_shadow(args) -> int:
    """nepcti shadow: show what enforcement would have done to observed traffic, without doing it."""
    from . import observe

    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    try:
        report = observe.shadow(conn, args.asset, limit=args.limit)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    print(_header(f"shadow mode on {report['asset_class']}"))
    print("  nothing is enforced. this is what would have happened to the")
    print("  traffic already seen, if the policy had been switched on.")
    print(f"\n  names examined        {report['examined']}")
    for key, value in report["counts"].items():
        print(f"  {key:22} {value}")
    print(f"  queries at risk       {report['traffic_at_risk']}")

    if report["would_block"]:
        print(_header(f"would be blocked, with traffic behind it "
                      f"({report['counts']['would_block']})"))
        print("  each of these is either an attack in progress or a mistake.")
        print("  find out which before enforcing.\n")
        for item in report["would_block"]:
            print(f"  {_s(item['host']):46} {item['queries']:>7} queries  "
                  f"{','.join(item['rules'])}")
            print(f"  {'':46} {_s(item['reason'])[:90]}")
    else:
        print("\n  nothing with traffic behind it would be blocked.")

    if report["would_alert"]:
        print(_header(f"would raise an alert ({report['counts']['would_alert']})"))
        for item in report["would_alert"][:15]:
            print(f"  {_s(item['host']):46} {item['queries']:>7} queries  "
                  f"{','.join(item['rules'])}")

    if report["not_permitted"]:
        print(_header(f"not on the permitted list yet "
                      f"({report['counts']['not_permitted']})"))
        print("  this profile is default-deny, so these are names learning mode")
        print("  has not been through yet. the length of this list measures how")
        print("  much learning is left, not how many problems there are.\n")
        for item in report["not_permitted"][:15]:
            print(f"  {_s(item['host']):46} {item['queries']:>7} queries")
    return 0


def cmd_train(args) -> int:
    """nepcti train: train the model on public hostname data and save it as readable JSON."""
    from . import model as model_module

    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    sample = args.data or (cfg.research_dir / "ml_out" / "public_sample.csv")
    if not os.path.exists(sample):
        print(f"error: no training data at {sample}", file=sys.stderr)
        return 2

    lures = [row["term"] for row in conn.execute("SELECT term FROM lure_terms")]
    official = [row["domain"] for row in conn.execute("SELECT domain FROM official_domains")]
    # Candidates nobody has labelled, used to calibrate the threshold against
    # names that look like the real stream. The analyst-labelled set is kept
    # out of this so the threshold is chosen on one set and measured on another.
    stream = [row["host"] for row in conn.execute(
        "SELECT c.host FROM candidates c LEFT JOIN labels l ON l.host = c.host "
        "WHERE l.host IS NULL OR l.label IS NULL OR l.label = ''"
    )]
    print(_header("training"))
    print(f"  data          {sample}")
    print(f"  base rate     {args.base_rate} assumed for the live stream")
    print(f"  fpr budget    {args.fpr_budget}")
    print(f"  calibrated on {len(stream)} unlabelled candidates as well as")
    print("                popular global names, because the budget only means")
    print("                something measured against the real stream")
    print("  no Nepali example is used in training; the brands only come in at")
    print("  scoring time, which is what makes the transfer measurable.")
    try:
        trained, reference = model_module.train(
            sample, lures=lures, base_rate=args.base_rate,
            fpr_budget=args.fpr_budget, official_domains=official,
            stream_hosts=stream,
        )
    except ImportError as error:
        print(f"error: training needs scikit-learn ({error})", file=sys.stderr)
        return 2
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    path = model_module.model_path(cfg)
    path.write_text(trained.to_json(), encoding="utf-8")
    try:
        path.chmod(0o640)
    except OSError:
        pass

    held = trained.metadata["held_out"]
    print(_header("held out, on public data"))
    print(f"  roc auc       {held['roc_auc']}")
    print(f"  avg precision {held['average_precision']}")
    print(f"  rows          {held['n_train']} train, {held['n_test']} test")

    detail = trained.metadata["threshold"]
    print(_header("threshold, from the false positive budget"))
    for key in ("budget", "benign_sample", "official_domains",
                "allowed_false_positives", "chosen", "flagged_in_calibration",
                "achieved_rate", "budget_met",
                "official_above_threshold", "max_official_score"):
        print(f"  {key:26} {detail.get(key)}")
    if detail.get("budget_met") is False:
        print("\n  the budget was not reached: too many names tie near the top")
        print("  of the range for any threshold to separate them. the achieved")
        print("  rate above is what this model actually does.")

    print(_header("written"))
    print(f"  {path}")
    print("  stored as JSON, not a pickle: loading a pickle runs what is inside")
    print("  it, and inference needs no scikit-learn at all.")
    return cmd_model(args)


def cmd_model(args) -> int:
    """nepcti model: show the trained model and score names with it."""
    from . import model as model_module

    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    trained = model_module.load(cfg)
    if trained is None:
        print("no model yet. train one with: nepcti train", file=sys.stderr)
        return 2

    print(_header("model"))
    print(f"  file          {model_module.model_path(cfg)}")
    print(f"  features      {len(trained.numeric_names)} measured, "
          f"{len(trained.ngram_coef)} letter patterns")
    print(f"  threshold     {trained.threshold:.4f}")
    print(f"  base rate     {trained.base_rate} assumed "
          f"(trained at {trained.train_base_rate})")
    print(f"  action        capped at {model_module.MAX_MODEL_ACTION}, "
          "whatever the policy says")

    ranked = sorted(
        zip(trained.numeric_names, trained.numeric_coef),
        key=lambda pair: -abs(pair[1]),
    )
    print(_header("what it weighs most"))
    for name, coefficient in ranked[:8]:
        print(f"  {name:24} {coefficient:+.3f}")

    grams = sorted(trained.ngram_coef.items(), key=lambda pair: -pair[1])
    print(_header("letter patterns that push a score up"))
    print("  " + "  ".join(f"{gram.strip() or '_'!r}" for gram, _ in grams[:12]))
    print(_header("letter patterns that push it down"))
    print("  " + "  ".join(f"{gram.strip() or '_'!r}" for gram, _ in grams[-12:]))

    if args.on:
        reference = model_module.Reference.from_db(conn)
        print(_header("scored"))
        for host in args.on:
            score = trained.score(host, reference)
            drivers = trained.explain(host, reference)
            mark = "over" if score >= trained.threshold else "under"
            print(f"  {_s(host):46} {score:.4f}  {mark} threshold")
            if drivers:
                print(f"  {'':46} {', '.join(drivers[:3])}")
    return 0


def cmd_reputation(args) -> int:
    """What somebody else already knows about an address or a name."""
    from . import reputation

    cfg = config_module.load(args.config)
    if args.address:
        row = reputation.geolocate(args.address)
        print(_header("where this address is, and whose network it is on"))
        if row["outcome"] != "ok":
            print(f"  {row['outcome']}: {row.get('detail', '')}")
            return 1
        print(f"  address       {row['address']}")
        print(f"  network       AS{row['asn']}  {_s(row['organisation'])}")
        print(f"  located       {_s(row['city'])}, {_s(row['region'])},"
              f" {_s(row['country'])}")
        print(f"  proxy or vpn  {'yes' if row['is_proxy'] else 'no'}")
        return 0

    if args.build_feed:
        out = str(cfg.out_dir / "suppression")
        print(_header("fetching the curated feed's hash index"))
        try:
            built = reputation.build_circl(out)
        except Exception as error:               # noqa: BLE001
            print(f"  the feed could not be fetched: {type(error).__name__}")
            return 1
        print(f"  {built['records']:,} indicators, {built['bytes']:,} bytes")
        if built["malformed"]:
            print(f"  {built['malformed']} lines were not usable")
        print(f"  written to {built['path']}")
        return 0

    index = reputation.CirclIndex(str(cfg.out_dir / "suppression" / "circl.bin"))
    conn = store.connect_readonly(str(cfg.db_path))
    try:
        found = reputation.check_ours(conn, index)
    finally:
        conn.close()
        index.close()
    print(_header("how much of this research a curated global feed already holds"))
    if not found["ran"]:
        print(f"  {found['reason']}")
        print("  run this with --build-feed first")
        return 1
    print(f"  checked against {found['indicators']:,} curated indicators\n")
    for label, key in (("confirmed indicators", "confirmed"),
                       ("research candidates", "candidates"),
                       ("distinct addresses", "addresses")):
        part = found[key]
        print(f"  {label:22} {len(part['hits'])} of {part['checked']} present")
    hits = found["addresses"]["hits"]
    if hits:
        print("\n  the addresses the feed does hold, which is the finding:")
        for hit in hits[:12]:
            geo = reputation.geolocate(hit["value"])
            network = (f"AS{geo['asn']} {geo['organisation']}"
                       if geo["outcome"] == "ok" else "network unknown")
            print(f"    {hit['value']:22} {_s(network)}")
        print("  shared hosting and edge infrastructure listed for other")
        print("  campaigns, rather than any host found here")
    return 0


def cmd_token(args) -> int:
    """nepcti token: create, list or revoke read-only API tokens."""
    from .web import api as web_api

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    web_api.init_schema(conn)

    if args.create:
        try:
            token = web_api.create_token(conn, args.create, actor="cli")
        except ValueError as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        print(_header(f"token for {args.create}"))
        print(f"  {token}")
        print("\n  This is the only time it is shown. Only its digest is stored.")
        print("  Give it to one client, and revoke it by name if that client changes.")
        print("  The API is read-only: no token can confirm, trust or change anything.")
        return 0
    if args.revoke:
        count = web_api.revoke_token(conn, args.revoke)
        print(f"revoked {count} token(s) named {args.revoke}")
        return 0

    rows = web_api.listing(conn)
    print(_header("api tokens"))
    print(f"  {'name':22} {'created':20} {'last used':20} {'calls':>7}  state")
    for row in rows:
        state = "revoked" if row["revoked"] else "active"
        print(f"  {_s(row['name']):22} {(row['created_at'] or '')[:19]:20} "
              f"{(row['last_used'] or '-')[:19]:20} {row['calls']:>7}  {state}")
    if not rows:
        print("  none yet. create one with: nepcti token --create <name>")
    return 0


def cmd_emit(args) -> int:
    """nepcti emit: write the output files for other systems, such as block lists and MISP events."""
    from . import emit

    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    out_dir = args.out or cfg.out_dir
    try:
        payload = emit.write_all(
            conn, out_dir, include_variants=not args.confirmed_only, zone=args.zone
        )
    except emit.EmitRefused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    except safety.UnsafeValue as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2

    print(_header("written"))
    print(f"  into          {out_dir}")
    counts = payload["counts"]
    print(f"  names         {counts['total']}  "
          f"({counts['block']} for blocking, {counts['alert']} for alerting)")
    print()
    for item in payload["files"]:
        print(f"  {item['file']:44} {item['bytes']:>8}  {item['sha256'][:12]}")
    print(_header("next"))
    print("  the tool writes files; the bank's own equipment enforces them.")
    print("  dns/named.conf.snippet, proxy/squid.conf.snippet,")
    print("  mail/rspamd.conf.snippet and siem/wazuh_rules.xml each say where")
    print("  they go and how to reload the service that reads them.")
    print("  manifest.json lists every file with its digest.")
    return 0


def cmd_posture(args) -> int:
    """nepcti posture: check SPF, DKIM and DMARC for every official domain."""
    from . import dnsq, posture

    cfg = config_module.load(args.config)
    conn = store.connect(cfg.db_path)
    posture.init_schema(conn)

    if args.report:
        return _posture_report(conn, posture, args)

    if not dnsq.available():
        print("error: this needs dnspython. pip install dnspython", file=sys.stderr)
        return 2

    resolver = dnsq.Resolver(
        timeout=args.timeout,
        nameservers=[args.resolver] if args.resolver else None,
    )
    print(_header("reading public DNS records"))
    print("  only SPF, DKIM and DMARC records are read. nothing is sent to any")
    print("  institution. the resolver operator can see these queries.")
    if args.resolver:
        print(f"  resolver      {args.resolver}")

    def progress(index, total, row):
        """Print one line per domain as the posture check runs."""
        mark = {"yes": "SPOOFABLE", "partly": "partly", "no": "protected",
                "unknown": "unknown"}[row["spoofable"]]
        print(f"  [{index:>3}/{total}] {row['domain']:34} {mark}")

    counts = posture.audit_all(
        conn, resolver, limit=args.limit, brand_id=args.brand,
        check_dkim=not args.skip_dkim, progress=progress,
    )
    print(_header("done"))
    for key, value in counts.items():
        print(f"  {key:22} {value}")
    return _posture_report(conn, posture, args)


def _posture_report(conn, posture, args) -> int:
    rows = posture.by_sector(conn)
    if not rows:
        print("\nnothing audited yet. run: nepcti posture")
        return 0

    print(_header("email authentication by sector"))
    print(f"  {'sector':18} {'doms':>5} {'reject':>7} {'quar':>5} {'p=none':>7} "
          f"{'absent':>7} {'spf':>5} {'dkim':>5} {'mx':>4} {'spoofable':>10}")
    for row in rows:
        print(f"  {(row['sector'] or 'unknown'):18} {row['domains']:>5} "
              f"{row['dmarc_reject']:>7} {row['dmarc_quarantine']:>5} "
              f"{row['dmarc_none']:>7} {row['dmarc_absent']:>7} "
              f"{row['spf_present']:>5} {row['dkim_found']:>5} "
              f"{row['has_mx']:>4} {row['spoofable']:>10}")

    totals = {key: sum(row[key] for row in rows) for key in rows[0] if key != "sector"}
    print(f"  {'all':18} {totals['domains']:>5} {totals['dmarc_reject']:>7} "
          f"{totals['dmarc_quarantine']:>5} {totals['dmarc_none']:>7} "
          f"{totals['dmarc_absent']:>7} {totals['spf_present']:>5} "
          f"{totals['dkim_found']:>5} {totals['has_mx']:>4} "
          f"{totals['spoofable']:>10}")
    if totals["incomplete"]:
        print(f"\n  {totals['incomplete']} domain(s) had lookups that did not "
              "complete and are counted as unknown, not as missing")

    spoofable = posture.listing(conn, spoofable=posture.DIRECTLY_SPOOFABLE)
    if spoofable:
        print(_header(f"can be spoofed directly, no lookalike needed ({len(spoofable)})"))
        for row in spoofable[: args.show]:
            reason = row["dmarc_problems"].split(" | ")[0] if row["dmarc_problems"] else ""
            print(f"  {row['domain']:34} {(row['brand_id'] or ''):6} {_s(reason)[:70]}")
        if len(spoofable) > args.show:
            print(f"  ... and {len(spoofable) - args.show} more")

    print(_header("how to read the DKIM column"))
    print("  DKIM records sit at <selector>._domainkey.<domain> and the selector")
    print("  is chosen by whoever set it up, so it cannot be enumerated. A domain")
    print("  not counted here may still sign its mail with a selector this tool")
    print("  did not try. The DMARC and SPF columns have no such limitation.")
    return 0


def cmd_prose(args) -> int:   # noqa: C901
    """The prose arm: hostile unstructured sources, read as text.

    Every subcommand here ends in the same place as the structured
    connectors. A hostname found in a post is written into the observation
    store as a lead and earns its verdict from its own evidence; what somebody
    asserted stays in the claims table for a person to read.
    """
    import pathlib

    from .prose import claims as claims_mod
    from .prose import collect as collect_mod
    from .prose import gate as gate_mod
    from .prose import handoff as handoff_mod
    from .prose import promote as promote_mod
    from .prose import register as register_mod
    from .prose import resolve as resolve_mod
    from .prose import store as prose_store
    from .prose import suppress as suppress_mod

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    prose_store.init_schema(conn)

    if args.action == "register":
        data = register_mod.build(conn)
        print(_header("the asset dictionary the prose arm matches against"))
        for key, value in data["counts"].items():
            print(f"  {key.replace('_', ' '):24} {value}")
        if data["ambiguous"]:
            print("\n  stems claimed by more than one institution, so a name"
                  " alone cannot\n  attribute a finding to a sector:")
            for stem, ids in sorted(data["ambiguous"].items()):
                cross = " (across sectors)" if stem in data["cross_sector"] else ""
                print(f"    {stem:16} {', '.join(ids)}{cross}")
        return 0

    if args.action == "fetch-data":
        from .prose import fetch as fetch_mod
        out = str(pathlib.Path(cfg.db_path).parent / "suppression")
        os.makedirs(out, exist_ok=True)
        print(_header("building the suppression datasets"))
        print("  Tranco's top million registrable domains and the MISP")
        print("  warninglists of known-good infrastructure, both free and")
        print("  keyless. Stored as sorted 8 byte digests rather than strings,")
        print("  because a million domains in a set costs about 70 MB for a")
        print("  tool that runs from cron and exits.\n")
        for name, result in (("tranco", fetch_mod.build_tranco(out)),
                             ("warninglists", fetch_mod.build_warninglists(out)),
                             ("ahmia", fetch_mod.build_ahmia(out))):
            print(f"  {name:14} {result.get('entries', 0):>9} entries  "
                  f"{result.get('bytes', 0) / 1_000_000:.1f} MB")
        return 0

    if args.action == "health":
        from .prose.sources import leaksite as leak
        from .prose.sources import telegram as tg
        print(_header("can each source answer, and is its silence real"))
        for src in (tg.Telegram({}), leak.LeakSite({})):
            health = src.health()
            print(f"  {src.name:12} {health.state:16} {health.detail}")
        return 0

    if args.action == "collect":
        channels = [c.strip() for c in (args.channels or "").split(",")
                    if c.strip()]
        if not channels:
            print("name at least one channel with --channels", file=sys.stderr)
            return 2
        gate = gate_mod.Gate.from_register(conn)
        resolver = resolve_mod.Resolver.from_register(conn)
        suppressor = suppress_mod.Suppressor.from_register(
            conn, data_dir=str(pathlib.Path(cfg.db_path).parent / "suppression"))
        from .prose import onions as onions_mod
        data_dir = pathlib.Path(cfg.db_path).parent / "suppression"
        banned = onions_mod.Blacklist(str(data_dir / "ahmia.bin"))
        if banned.ready:
            print(f"onion filter armed with {banned.count} banned digests")
        else:
            print("onion filter is NOT armed: run `nepcti prose fetch-data`."
                  " Nothing will be checked against Ahmia's blacklist.")
        result = collect_mod.collect(conn, channels, gate,
                                     suppressor=suppressor, resolver=resolver,
                                     pages=args.pages,
                                     out_dir=str(cfg.out_dir / "replay"),
                                     onion_filter=banned)
        print(f"health: {result['health']} {result.get('detail', '')}")
        for run in result.get("runs", []):
            print(f"  {run.get('channel', run.get('target', '?')):24}"
                  f" seen {run.get('seen', 0):4}"
                  f"  new {run.get('new', 0):4}"
                  f"  leads {run.get('indicators', 0):3}"
                  f"  claims {run.get('claims', 0):3}")
        promoted = promote_mod.promote(conn)
        print(f"\npromoted into the observation store: {promoted['promoted']}"
              f" ({promoted['new_observations']} not seen before)")
        if promoted["refused"]:
            print(f"  refused as uncanonicalisable: {len(promoted['refused'])}")
        return 0

    if args.action == "intake":
        from .prose import intake as intake_mod

        if not args.file:
            print("give the saved file with --file", file=sys.stderr)
            return 2
        gate = gate_mod.Gate.from_register(conn)
        resolver = resolve_mod.Resolver.from_register(conn)
        data_dir = pathlib.Path(cfg.db_path).parent / "suppression"
        suppressor = suppress_mod.Suppressor.from_register(
            conn, data_dir=str(data_dir))
        from .prose import onions as onions_mod
        banned = onions_mod.Blacklist(str(data_dir / "ahmia.bin"))
        print(_header("what an analyst saw, on a platform that permits nothing"))
        print("  This tool accepts no terms and holds no credential for these")
        print("  platforms. A person looked, in their own browser, under their")
        print("  own account, and handed over what they saw.\n")
        result = intake_mod.submit(
            conn, args.file, args.platform, gate,
            published_at=args.published, note=args.note,
            suppressor=suppressor, resolver=resolver, onion_filter=banned,
            invites=args.invites)
        if result["outcome"] != "ok":
            print(f"  {result['outcome']}: {result.get('detail', '')}")
            return 1
        print(f"  file        {_s(args.file)}")
        print(f"  kind        {result['kind']}")
        print(f"  platform    {result['platform']} (as stated by the analyst)")
        print(f"  sha256      {result['sha256']}")
        print(f"  dated       {result['published_at'] or 'not stated, so left empty'}")
        if result.get("detail"):
            print(f"  reading     {_s(result['detail'])}")
        if result.get("already_seen"):
            print("  this exact file was handed over before, so it was recorded")
            print("  once and not counted as a second sighting")
            return 0
        analysed = result["analysis"] or {}
        print(f"  relevant    {'yes' if analysed.get('relevant') else 'no'}")
        print(f"  indicators  {len(analysed.get('indicators') or [])}")
        print(f"  claims      {len(analysed.get('claims') or [])}")
        print("\n  the page body is not stored: what survives is the claims and")
        print("  indicators, plus the file's hash so the analyst can prove")
        print("  later which file produced a finding")
        return 0

    if args.action == "invite":
        from .prose import discord as discord_mod

        targets = [t.strip() for t in (args.channels or "").split(",") if t.strip()]
        if not targets:
            print("give one or more invite links or codes with --channels",
                  file=sys.stderr)
            return 2
        print(_header("what an invite points at, without joining anything"))
        print("  There is no Discord connector: nothing lists or searches")
        print("  servers without an account, and nobody adds a monitoring bot")
        print("  to a server worth monitoring. This is one step on a link that")
        print("  arrived from a source already built.\n")
        for target in targets:
            codes = discord_mod.codes_in(target) or [target]
            for code in codes:
                row = discord_mod.resolve(code)
                if row["outcome"] != "ok":
                    print(f"  {code:24} {row['outcome']}: {row.get('detail', '')}")
                    continue
                print(f"  {code:24} {_s(row['name'])}")
                print(f"  {'':24} created {row['created_at']}"
                      f"  members {row.get('members')}"
                      f"  online {row.get('online')}")
                if row.get("description"):
                    print(f"  {'':24} {_s(row['description'])[:70]}")
                print(f"  {'':24} the creation time comes from the id, not from")
                print(f"  {'':24} anything the server claims, and it is a")
                print(f"  {'':24} time-to-detection figure of the same shape as")
                print(f"  {'':24} a certificate date")
        return 0

    if args.action == "reddit":
        targets = [t.strip() for t in (args.channels or "").split(",") if t.strip()]
        if not targets:
            print("name a subreddit, `subreddit:term`, or a term with --archive,"
                  " using --channels", file=sys.stderr)
            return 2
        gate = gate_mod.Gate.from_register(conn)
        resolver = resolve_mod.Resolver.from_register(conn)
        suppressor = suppress_mod.Suppressor.from_register(
            conn, data_dir=str(pathlib.Path(cfg.db_path).parent / "suppression"))
        from .prose import onions as onions_mod
        data_dir = pathlib.Path(cfg.db_path).parent / "suppression"
        banned = onions_mod.Blacklist(str(data_dir / "ahmia.bin"))
        result = collect_mod.collect_reddit(
            conn, targets, gate, suppressor=suppressor, resolver=resolver,
            out_dir=str(cfg.out_dir / "replay"), onion_filter=banned,
            archive=args.archive, invites=args.invites)
        print(_header("reddit"))
        for run in result["runs"]:
            print(f"  {run['target']:28} {run['source']:16} {run['outcome']:16}"
                  f" seen {run['seen']:4} new {run['new']:4}"
                  f" leads {run.get('indicators', 0):3}"
                  f" claims {run.get('claims', 0):3}")
            if run.get("detail"):
                print(f"       {run['detail'][:90]}")
        promoted = promote_mod.promote(conn)
        print(f"\npromoted into the observation store: {promoted['promoted']}"
              f" ({promoted['new_observations']} not seen before)")
        print("  the near-live archive cannot search across all of Reddit, and")
        print("  the global one runs about seven weeks behind, so a target is")
        print("  routed to whichever can answer it")
        return 0

    if args.action == "promote":
        result = promote_mod.promote(conn, limit=args.limit)
        print(f"promoted {result['promoted']} leads, "
              f"{result['new_observations']} of them new")
        for row in result["refused"]:
            print(f"  refused {row['value']}: {row['reason']}")
        return 0

    if args.action == "fixtures":
        from . import requirements as req_fix
        print(_header("each requirement's own examples, against its own reach"))
        failures = 0
        for row in sorted(req_fix.listing(conn), key=lambda r: r["id"]):
            out = req_fix.check_fixtures(conn, row)
            if not out["ran"]:
                print(f"  {row['id']:8} not evaluated: {out['reason']}")
                continue
            if not out["results"]:
                # Silence here would read as a pass. A requirement with no
                # examples has never been run against anything.
                print(f"  {row['id']:8} NONE ships no fixtures, so nothing"
                      f" about its reach has been tested")
                failures += 1
                continue
            for item in out["results"]:
                mark = "ok  " if item["ok"] else "FAIL"
                print(f"  {row['id']:8} {mark} {item['value']:38}"
                      f" expected {'reached' if item['expected'] else 'missed':7}"
                      f" {('by ' + item['by']) if item['by'] else ''}")
            failures += len(out["failures"])
        print(f"\n  {failures} fixture failures")
        print("  a requirement whose selectors reach nothing looks exactly like")
        print("  a quiet week, which is what these exist to tell apart")
        return 2 if failures else 0

    if args.action == "retention":
        from .prose import retain as retain_mod
        windows = {}
        if args.replay_days:
            windows["replay_days"] = args.replay_days
        proposal = retain_mod.plan(conn, **windows)
        print(_header("retention"))
        w = proposal["windows"]
        print(f"  raw responses kept for      {w['replay_days']} days")
        print(f"  dropped item rows kept for  {w['dropped_days']} days")
        print(f"  other item rows kept for    {w['processed_days']} days")
        print("  indicators are never deleted: ageing reduces certainty, not")
        print("  membership, because the page dies and the name does not\n")
        print(f"  past its window now: {proposal['replay_files']} raw responses,"
              f" {proposal['dropped_items']} dropped rows,"
              f" {proposal['processed_items']} other rows")
        if not args.apply:
            print("\n  nothing was deleted. pass --apply to run it")
            return 0
        done = retain_mod.sweep(conn, **windows)
        print(f"\n  deleted {done['replay_files_removed']} raw responses"
              f" ({done['replay_files_already_gone']} were already gone),"
              f" {done['dropped_items_removed']} dropped rows and"
              f" {done['processed_items_removed']} other rows")
        print("  an item a claim or a lead still points at was kept, because")
        print("  the row is the provenance of both")
        return 0

    if args.action == "queue":
        rows = claims_mod.queue(conn, limit=args.limit)
        if not rows:
            print("no claim is waiting for a person")
            return 0
        print(_header("what an unreliable party asserted, for a person to read"))
        for row in rows:
            flag = " (ambiguous)" if row.get("ambiguous") else ""
            print(f"  {row.get('reliability', '?'):3} "
                  f"{row.get('credibility', '?')}  "
                  f"{(row.get('claim_type') or ''):18} "
                  f"{(row.get('asset_id') or '-'):8}{flag}")
            print(f"       {row.get('ref') or ''}")
        return 0

    if args.action == "handoff":
        result = handoff_mod.hand_off(conn, args.out or str(cfg.out_dir))
        for name, part in result.items():
            if isinstance(part, dict) and "path" in part:
                print(f"  {name:12} {part.get('rows', 0):5} rows  {part['path']}")
        return 0

    print(f"unknown action: {args.action}", file=sys.stderr)
    return 2


def cmd_watch(args) -> int:
    """What certificates have been issued since the last look.

    The gap this closes is the headline one: a confirmed host in this
    project's own data held a valid certificate for 29 days before a person
    found it, and for a name with no registration event the certificate is the
    first moment the world can know.
    """
    from . import watch as watch_module
    from .connect import crtsh

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)

    if args.action == "state":
        rows = watch_module.state(conn)
        if not rows:
            print("no keyword has been swept yet")
            return 0
        print(_header("where each keyword's watch stands"))
        print(f"  {'keyword':24} {'marker':14} last looked")
        for row in rows:
            mark = row["cursor"] or "-"
            when = (row["last_run_at"] or "")[:19]
            ok = "" if row["last_success_at"] else "   (last attempt failed)"
            print(f"  {row['keyword']:24} {mark:14} {when}{ok}")
        return 0

    connector = crtsh.CrtShConnector(
        {"timeout": float(args.timeout)})
    keywords = [k.strip() for k in (args.keywords or "").split(",") if k.strip()]
    result = watch_module.sweep(conn, connector, limit=args.limit,
                                keywords=keywords or None)
    print(_header("certificate issuance watch"))
    for row in result["results"]:
        if row["status"] not in ("ok", "empty_verified", "empty_unverified"):
            print(f"  {row['keyword']:24} {row['status']}: "
                  f"{(row.get('detail') or '')[:50]}")
            continue
        note = "  (first look, so nothing is news)" if row.get("first_sweep") else ""
        print(f"  {row['keyword']:24} seen {row.get('seen', 0):4}"
              f"  new {row['new']:3}  stored {row.get('names_stored', 0):3}{note}")
    print(f"\n{result['new_names']} new names from {result['keywords']} keywords,"
          f" {result['failed']} failed, {result['first_sweeps']} first looks")
    if result.get("lag_hours"):
        lag = result["lag_hours"]
        print(f"issued to seen, in hours: min {lag['min']}, "
              f"median {lag['median']}, max {lag['max']}")
        print("the baseline to beat is 29 days, which is how long a confirmed")
        print("host in this project's data held a certificate unnoticed")
    return 0


def cmd_passwd(args) -> int:
    """nepcti passwd: set or change a console password, which also ends that user's sessions."""
    import getpass

    from .web import security as web_security

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    web_security.init_schema(conn)
    password = getpass.getpass("New console password: ")
    again = getpass.getpass("Again: ")
    if password != again:
        print("error: the two passwords did not match", file=sys.stderr)
        return 2
    try:
        web_security.set_password(conn, args.user, password)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"password set for {args.user}")
    return 0


def cmd_serve(args) -> int:
    """nepcti serve: run the analyst console, refusing non-local addresses unless TLS is in front."""
    from .web import create_app
    from .web import security as web_security

    cfg = config_module.load(args.config)
    conn = store.init_db(cfg.db_path)
    web_security.init_schema(conn)
    if not web_security.has_user(conn):
        print("no console account yet. run: nepcti passwd --user <name>",
              file=sys.stderr)
    conn.close()

    if args.host not in web_security.LOCAL_HOSTS and not args.behind_tls:
        print(f"error: {args.host} would expose the console beyond this machine, "
              "with passwords sent in the clear. put it behind a TLS proxy and "
              "pass --behind-tls.", file=sys.stderr)
        return 2
    app = create_app(args.config, behind_tls=args.behind_tls,
                     allowed_hosts=[args.host, *args.allow_host])
    print(f"console on http://{args.host}:{args.port}")
    try:
        from waitress import serve
    except ImportError:
        print("note: waitress is not installed, so Flask's development server "
              "is used. pip install waitress", file=sys.stderr)
        app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
        return 0
    serve(app, host=args.host, port=args.port, threads=8, ident=None,
          max_request_body_size=3 * 1024 * 1024)
    return 0


def main(argv=None) -> int:
    # Windows consoles default to a legacy code page that cannot print a
    # Cyrillic or zero-width character, which is exactly what a lookalike
    # contains. Printing must never be what makes a check crash.
    """Parse the command line and run the chosen subcommand; returns the exit code."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(prog="nepcti", description=__doc__)
    parser.add_argument("--config", help="path to a config file")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the database").set_defaults(func=cmd_init)
    sub.add_parser("ingest", help="load the research data").set_defaults(func=cmd_ingest)
    sub.add_parser("stats", help="show database contents").set_defaults(func=cmd_stats)

    check = sub.add_parser("check", help="analyse a hostname or URL")
    check.add_argument("target")
    check.add_argument("--json", action="store_true", help="machine readable output")
    check.set_defaults(func=cmd_check)

    gen = sub.add_parser("variants", help="generate lookalike names for the brands")
    gen.add_argument("--brand", help="limit to one brand id, such as CB03")
    gen.add_argument("--max-per-domain", type=int, default=variants.MAX_VARIANTS_PER_BASE)
    gen.add_argument("--reset", action="store_true", help="clear stored variants first")
    gen.set_defaults(func=cmd_variants)

    decide = sub.add_parser("verdict", help="decide what to do about a name")
    decide.add_argument("target")
    decide.add_argument("--asset", default=policy_module.DEFAULT_ASSET_CLASS,
                        help="class of machine the policy applies to")
    decide.add_argument("--json", action="store_true")
    decide.set_defaults(func=cmd_verdict)

    asset = sub.add_parser("asset", help="declare what this institution protects")
    asset.add_argument("--type", choices=sorted(assets.TYPES))
    asset.add_argument("--add", metavar="VALUE", help="record one asset")
    asset.add_argument("--retire", metavar="ID", help="retire an asset, keeping its history")
    asset.add_argument("--import-csv", metavar="PATH", help="load assets from a CSV file")
    asset.add_argument("--load-sample", action="store_true",
                       help="load the research target list as sample data")
    asset.add_argument("--ambiguous", action="store_true",
                       help="brand words more than one institution claims")
    asset.add_argument("--owner", help="the business unit responsible")
    asset.add_argument("--sector", choices=sorted(assets.SECTORS))
    asset.add_argument("--criticality", type=int, default=2, choices=(1, 2, 3))
    asset.add_argument("--verified", action="store_true",
                       help="someone has confirmed the institution owns this")
    asset.add_argument("--all", action="store_true", help="include retired assets")
    asset.add_argument("--note", default="")
    asset.add_argument("--actor", default="analyst")
    asset.set_defaults(func=cmd_asset)

    requirement = sub.add_parser("requirement",
                                 help="the questions this institution needs answered")
    requirement.add_argument("--load", metavar="DIR", help="load a pack directory")
    requirement.add_argument("--audit", metavar="DIR",
                             help="check a pack for problems a single file cannot show")
    requirement.add_argument("--enable", metavar="ID")
    requirement.add_argument("--disable", metavar="ID")
    requirement.add_argument("--why", action="store_true",
                             help="show why each requirement has its status")
    requirement.add_argument("--note", default="")
    requirement.add_argument("--actor", default="analyst")
    requirement.set_defaults(func=cmd_requirement)

    source = sub.add_parser("source", help="the connectors that collect data")
    source.add_argument("--check", metavar="ID",
                        help="run one connector's health check")
    source.set_defaults(func=cmd_source)

    runner = sub.add_parser("run", help="collect for the requirements that are due")
    runner.add_argument("--due", action="store_true",
                        help="only requirements whose schedule says so")
    runner.add_argument("--budget", type=int,
                        help="cap the whole run; the default gives each "
                             "connector what its own rate allows")
    runner.add_argument("--minutes", type=int, default=30,
                        help="how long this run may take")
    runner.add_argument("--dry-run", action="store_true",
                        help="plan it and show the shape, without asking anything")
    runner.add_argument("--actor", default="scheduler")
    runner.set_defaults(func=cmd_run)

    trusted = sub.add_parser("trust", help="list or change the trusted entries")
    trusted.add_argument("--add", metavar="DOMAIN", help="mark a domain as safe")
    trusted.add_argument("--remove", metavar="DOMAIN")
    trusted.add_argument("--kind", default=trust.LEGITIMATE,
                         choices=[trust.LEGITIMATE, trust.PERMITTED])
    trusted.add_argument("--scope", default=trust.GLOBAL,
                         help="global, or a class of machine")
    trusted.add_argument("--subtree", action="store_true",
                         help="also trust everything below this domain")
    trusted.add_argument("--actor", default="cli", help="who is making the change")
    trusted.add_argument("--note", help="why")
    trusted.set_defaults(func=cmd_trust)

    ok = sub.add_parser("confirm", help="record a human confirmation")
    ok.add_argument("target")
    ok.add_argument("--label", required=True,
                    choices=["phishing", "suspicious", "brand_abuse",
                             "phishing_other_target"])
    ok.add_argument("--confidence", default="medium",
                    choices=["high", "medium", "low"])
    ok.add_argument("--actor", default="cli")
    ok.add_argument("--reason")
    ok.set_defaults(func=cmd_confirm)

    no = sub.add_parser("reject", help="record that a flagged name is harmless")
    no.add_argument("target")
    no.add_argument("--actor", default="cli")
    no.add_argument("--reason")
    no.add_argument("--trust", action="store_true",
                    help="also add it to the known legitimate list")
    no.add_argument("--subtree", action="store_true")
    no.set_defaults(func=cmd_reject)

    queue = sub.add_parser("review", help="what is waiting for a decision")
    queue.add_argument("--asset", default=policy_module.DEFAULT_ASSET_CLASS)
    queue.add_argument("--limit", type=int, default=25)
    queue.set_defaults(func=cmd_review)

    age = sub.add_parser("age", help="age indicators past their time to live")
    age.add_argument("--actor", default="cli")
    age.add_argument("--limit", type=int, default=25)
    age.set_defaults(func=cmd_age)

    log = sub.add_parser("audit", help="read the audit log")
    log.add_argument("--host")
    log.add_argument("--action")
    log.add_argument("--exceptions", action="store_true",
                     help="only entries where a person overruled a rule")
    log.add_argument("--limit", type=int, default=25)
    log.set_defaults(func=cmd_audit)

    fb = sub.add_parser("feedback",
                        help="did any of this help: the sixth lifecycle step")
    fb.add_argument("--days", type=int, default=7)
    fb.add_argument("--matrix", action="store_true",
                    help="which sources answer which requirements")
    fb.set_defaults(func=cmd_feedback)

    rpt = sub.add_parser("report", help="a management report for whoever decides")
    rpt.add_argument("--hours", type=float, default=168.0)
    rpt.add_argument("--out", default="", help="write to a file instead of stdout")
    rpt.set_defaults(func=cmd_report)

    adv = sub.add_parser("advisory", help="customer-facing text for one finding")
    adv.add_argument("host")
    adv.add_argument("--kind", default="phishing",
                     choices=["phishing", "brand_abuse", "fake_app"])
    adv.add_argument("--institution", default="")
    adv.add_argument("--channel", default="")
    adv.set_defaults(func=cmd_advisory)

    txt = sub.add_parser("text",
                         help="extract indicators from free text, or - for stdin")
    txt.add_argument("path")
    txt.set_defaults(func=cmd_text)

    nws = sub.add_parser("news", help="what changed since the last run")
    nws.add_argument("--hours", type=float, default=None,
                     help="compare against this many hours ago instead")
    nws.add_argument("--since", default="", help="compare against this timestamp")
    nws.add_argument("--limit", type=int, default=20)
    nws.set_defaults(func=cmd_news)

    sch = sub.add_parser("schedule", help="what is due, and how to run it from cron")
    sch.add_argument("--cron", action="store_true", help="print a crontab line")
    sch.set_defaults(func=cmd_schedule)

    reg = sub.add_parser("registration",
                         help="look up registration dates by RDAP or the .np registry")
    reg.add_argument("--limit", type=int, default=100)
    reg.add_argument("--coverage", action="store_true",
                     help="report how many names have a date, a floor, or neither")
    reg.set_defaults(func=cmd_registration)

    enr = sub.add_parser("enrich", help="add DNS facts and a triage class to collected names")
    enr.add_argument("--limit", type=int, default=500)
    enr.add_argument("--refresh", action="store_true",
                     help="re-enrich names already seen, to repair a resolver outage")
    enr.add_argument("--reclassify", action="store_true",
                     help="re-run triage over stored facts, querying nothing")
    enr.set_defaults(func=cmd_enrich)

    rnk = sub.add_parser("rank", help="score every collected name with the model, the last analysis step")
    rnk.add_argument("--top", type=int, default=15)
    rnk.set_defaults(func=cmd_rank)

    que = sub.add_parser("queue", help="what needs a decision, most serious first")
    que.add_argument("--priority", default="", choices=["", "high", "medium", "low"])
    que.add_argument("--limit", type=int, default=50)
    que.set_defaults(func=cmd_queue)

    cmp_ = sub.add_parser("campaigns", help="names grouped by the infrastructure they share")
    cmp_.add_argument("--minimum", type=int, default=2)
    cmp_.add_argument("--limit", type=int, default=20)
    cmp_.add_argument("--names", action="store_true", help="list the member names")
    cmp_.set_defaults(func=cmd_campaigns)

    lrn = sub.add_parser("learn", help="read resolver logs to discover what a network reaches")
    lrn.add_argument("path", nargs="*", help="log files, plain or .gz")
    lrn.add_argument("--source", help="label for where these logs came from")
    lrn.add_argument("--limit", type=int, default=30)
    lrn.set_defaults(func=cmd_learn)

    prm = sub.add_parser("permit", help="put an observed name on a permitted list")
    prm.add_argument("promote", metavar="DOMAIN")
    prm.add_argument("--asset", default="payment_workstation")
    prm.add_argument("--actor", default="cli")
    prm.add_argument("--reason")
    prm.set_defaults(func=cmd_promote)

    shd = sub.add_parser("shadow", help="what enforcement would have done, without doing it")
    shd.add_argument("--asset", default=policy_module.DEFAULT_ASSET_CLASS)
    shd.add_argument("--limit", type=int, default=30)
    shd.set_defaults(func=cmd_shadow)

    fit = sub.add_parser("train", help="train the model on public hostname data")
    fit.add_argument("--data", help="path to the training csv")
    fit.add_argument("--base-rate", type=float, default=0.01,
                     help="assumed share of phishing in the live stream")
    fit.add_argument("--fpr-budget", type=float, default=0.001,
                     help="tolerated false positive rate on benign names")
    fit.add_argument("--on", nargs="*", help="hostnames to score after training")
    fit.set_defaults(func=cmd_train)

    mdl = sub.add_parser("model", help="show the model and score names with it")
    mdl.add_argument("--on", nargs="*", help="hostnames to score")
    mdl.set_defaults(func=cmd_model)

    rep = sub.add_parser(
        "reputation",
        help="what free sources already know about an address or a name")
    rep.add_argument("--address", default="",
                     help="geolocate one address, keyless")
    rep.add_argument("--build-feed", action="store_true",
                     help="fetch the CIRCL OSINT feed's hash index")
    rep.set_defaults(func=cmd_reputation)

    tok = sub.add_parser("token", help="manage read-only API tokens")
    tok.add_argument("--create", metavar="NAME")
    tok.add_argument("--revoke", metavar="NAME")
    tok.set_defaults(func=cmd_token)

    out = sub.add_parser("emit", help="write the output files for other systems")
    out.add_argument("--out", help="directory to write into")
    out.add_argument("--zone", default="rpz.nepcti.local",
                     help="name of the response policy zone")
    out.add_argument("--confirmed-only", action="store_true",
                     help="leave out generated lookalikes that were never reviewed")
    out.set_defaults(func=cmd_emit)

    post = sub.add_parser(
        "posture", help="check SPF, DKIM and DMARC on the protected domains"
    )
    post.add_argument("--report", action="store_true",
                      help="show the last results without looking anything up")
    post.add_argument("--brand", help="limit to one brand id")
    post.add_argument("--limit", type=int, help="stop after this many domains")
    post.add_argument("--timeout", type=float, default=3.0)
    post.add_argument("--resolver", help="resolver address to use, such as 1.1.1.1")
    post.add_argument("--skip-dkim", action="store_true",
                      help="skip the common-selector DKIM probe")
    post.add_argument("--show", type=int, default=25)
    post.set_defaults(func=cmd_posture)

    prose = sub.add_parser(
        "prose", help="hostile unstructured sources: channels, leak sites, posts")
    prose.add_argument("action", choices=["register", "health", "collect",
                                          "promote", "queue", "handoff",
                                          "fetch-data", "retention",
                                          "fixtures", "reddit",
                                          "invite", "intake"])
    prose.add_argument("--channels", default="",
                       help="comma separated public channel names")
    prose.add_argument("--pages", type=int, default=1,
                       help="how far back to page, twenty posts at a time")
    prose.add_argument("--limit", type=int, default=100)
    prose.add_argument("--out", default="")
    prose.add_argument("--apply", action="store_true",
                       help="actually delete what the retention window covers")
    prose.add_argument("--file", default="",
                       help="a saved page, paste, recorded session or"
                            " picture of a QR code to read")
    prose.add_argument("--platform", default="",
                       help="which platform the analyst saw it on; nothing"
                            " here can tell, so it is not guessed")
    prose.add_argument("--published", default="",
                       help="the date the analyst says the post carried;"
                            " left empty when they do not say")
    prose.add_argument("--note", default="",
                       help="how the analyst came across it")
    prose.add_argument("--invites", action="store_true",
                       help="resolve any discord.gg link a relevant post"
                            " carries, which needs no account")
    prose.add_argument("--archive", action="store_true",
                       help="search all of Reddit through the historical"
                            " archive, which runs weeks behind")
    prose.add_argument("--replay-days", type=int, default=0,
                       help="override the raw-response window for this run")
    prose.set_defaults(func=cmd_prose)

    wat = sub.add_parser(
        "watch", help="what certificates have been issued since the last look")
    wat.add_argument("action", choices=["sweep", "state"])
    wat.add_argument("--keywords", default="",
                     help="comma separated, or omit for the round robin")
    wat.add_argument("--limit", type=int, default=10,
                     help="how many keywords this sweep may spend")
    wat.add_argument("--timeout", default="60")
    wat.set_defaults(func=cmd_watch)

    pw = sub.add_parser("passwd", help="set the console password")
    pw.add_argument("--user", required=True)
    pw.set_defaults(func=cmd_passwd)

    web = sub.add_parser("serve", help="run the analyst console")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8787)
    web.add_argument("--behind-tls", action="store_true",
                     help="set the secure cookie flag, for use behind a TLS proxy")
    web.add_argument("--allow-host", action="append", default=[], metavar="NAME",
                     help="another hostname the console answers to, such as the "
                          "TLS proxy's")
    web.set_defaults(func=cmd_serve)

    check_gate = sub.add_parser("gate", help="find which generated names really exist")
    check_gate.add_argument(
        "--resolve", action="store_true", help="look names up in DNS (off by default)"
    )
    check_gate.add_argument("--max-lookups", type=int, default=gate.MAX_LOOKUPS)
    check_gate.set_defaults(func=cmd_gate)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
