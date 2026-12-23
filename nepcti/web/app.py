"""The analyst console. A view onto the engine, holding no logic of its own."""

from __future__ import annotations

import datetime as dt
import io
import threading

from flask import (
    Flask, abort, flash, g, redirect, render_template, request, session, url_for
)

import json
from pathlib import Path

from .. import audit, config as config_module, policy as policy_module
from .. import posture as posture_module
from .. import review, rules, safety, store, trust
from . import api as api_module
from . import nav
from . import security

# One run at a time, held in the process rather than the database, because it
# describes this console's own activity and not the institution's data. A
# second worker would show nothing here, which is correct: the thing it would
# contend for is the budget, and that is spent in the database.
_run_state: dict = {"running": False, "error": "", "planned": 0, "actor": "",
                    "started_at": "", "finished_at": ""}


def req_state_connectors() -> list:
    """The connector ids a run may spend budget on."""
    from .. import requirements as req_module

    return sorted((req_module.installed_connectors() or {}))

ACTION_ORDER = {"block": 0, "alert": 1, "monitor": 2, "allow": 3}


def _shared_infrastructure(conn, limit=8):
    from .. import normalise

    try:
        return normalise.shared(conn)[:limit]
    except Exception:
        return []


def normalise_summary(conn):
    """Template filter: summary of names marked as the institution's own."""
    from .. import normalise

    return normalise.summary(conn)


SOURCE_LABELS = {
    "appstore": "Google Play", "archive": "Research replay", "crtsh": "crt.sh",
    "dns": "DNS", "hibp_domain": "Have I Been Pwned", "leaksite": "ransomware.live",
    "npregistry": ".np registry", "nrd": "New domains", "onion": "Tor crawler",
    "onionsearch": "OnionLand", "openphish": "OpenPhish", "ransomlook": "RansomLook",
    "rdap": "RDAP", "reddit": "Reddit", "search": "SearXNG",
    "telegram": "Telegram", "urlscan": "urlscan.io",
}

FOLDERS = {
    "dns": "DNS resolvers: BIND, Unbound, dnsmasq, Pi-hole",
    "proxy": "Web proxy and browsers",
    "mail": "Mail gateways: Postfix, Rspamd",
    "siem": "SIEMs: Wazuh, Splunk, Elastic, CEF",
    "sigma": "Sigma detection rules, one per name",
    "misp-feed": "MISP feed another instance can subscribe to",
    "sharing": "STIX 2.1 bundle for sharing platforms",
    "mobile": "Mobile allow-list of official domains",
    "": "Manifest of every file with its digest",
}


def source_label(source_id, fallback=None):
    """Template filter: the readable name of a collection source."""
    return SOURCE_LABELS.get(source_id, fallback or source_id)


def short_reason(text):
    """The part of a triage meaning before its explanation, for a list row."""
    text = text or ""
    return text.split(":", 1)[0].strip() or text


def files_by_folder(files):
    """Template filter: group output files by their top-level folder."""
    groups = {}
    for item in files or []:
        name = item.get("file", "")
        folder = name.split("/", 1)[0] if "/" in name else ""
        groups.setdefault(folder, []).append(item)
    order = list(FOLDERS)
    return [
        {"folder": folder, "label": FOLDERS.get(folder, folder),
         "items": items, "bytes": sum(int(i.get("bytes") or 0) for i in items)}
        for folder, items in sorted(
            groups.items(),
            key=lambda kv: order.index(kv[0]) if kv[0] in order else len(order))
    ]


def create_app(config_path=None, behind_tls: bool = False,
               allowed_hosts=()) -> Flask:
    """Build the analyst console as a Flask application.

    Only the hosts in allowed_hosts are answered, every form is protected
    against cross-site forgery, and every page except the login page needs a
    signed-in user.
    """
    cfg = config_module.load(config_path)
    app = Flask(__name__)
    security.configure(app, cfg.db_path.parent, behind_tls=behind_tls)
    app.config["NEPCTI"] = cfg
    app.jinja_env.tests["match"] = (
        lambda value, pattern: __import__("re").match(pattern, value or "") is not None)
    app.jinja_env.filters["srcname"] = source_label
    app.jinja_env.filters["short_reason"] = short_reason
    app.jinja_env.filters["by_folder"] = files_by_folder

    hosts = security.LOCAL_HOSTS | {str(name).lower() for name in allowed_hosts}

    def connect():
        """Open a database connection for one request."""
        conn = store.connect(cfg.db_path)
        security.init_schema(conn)
        return conn

    @app.before_request
    def before():
        """Check the Host header, open the database and load the signed-in user and policy."""
        if not security.host_is_allowed(hosts):
            abort(400, "This console does not answer to that address.")
        g.conn = connect()
        g.user = security.current_user(g.conn)
        g.policy = policy_module.load()
        # These two were run by the overview page, so every other page silently
        # depended on somebody having visited it first.
        posture_module.init_schema(g.conn)
        api_module.init_schema(g.conn)
        # The API authenticates with a bearer token and refuses the session
        # cookie, so a CSRF token would be meaningless there. Every browser
        # form still needs one.
        if request.blueprint == "api":
            return None
        if request.method == "POST":
            if security.from_another_site() or not security.csrf_ok():
                abort(400, "This form has expired. Load the page again.")
        return None

    @app.teardown_request
    def teardown(error=None):
        """Close the request's database connection."""
        conn = g.pop("conn", None)
        if conn is not None:
            conn.close()

    @app.after_request
    def after(response):
        """Add the security headers to the response."""
        return security.apply_headers(response)

    @app.context_processor
    def globals_for_templates():
        """Values every template can use: the form token, the user and the machine types."""
        return {
            "csrf_token": security.csrf_token,
            "user": getattr(g, "user", None),
            "asset_classes": g.policy.asset_classes if hasattr(g, "policy") else [],
            "clean": safety.strip_control,
            "screens": nav.SCREENS,
            "current_screen": nav.screen_for(request.endpoint),
            "current_panels": nav.panels_for(request.endpoint),
        }

    app.register_blueprint(api_module.build(connect))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    @app.errorhandler(500)
    def errors(error):
        """Show a plain error page that never reveals internal details."""
        code = getattr(error, "code", 500)
        message = getattr(error, "description", "Something went wrong.")
        if code == 500:
            message = "Something went wrong. Nothing was changed."
        # A path under /api never reaches the blueprint when no route matched,
        # so the JSON answer has to be given here or a machine client gets HTML.
        if request.path.startswith("/api/"):
            from flask import jsonify

            return jsonify({"error": message}), code
        return render_template("error.html", code=code, message=message), code

    # --- sign in ------------------------------------------------------------

    @app.route("/login", methods=["GET", "POST"])
    def login():
        """GET shows the sign-in form; POST checks the password with rate limiting."""
        if g.user:
            return redirect(url_for("requirements_page"))
        if not security.has_user(g.conn):
            return render_template("setup.html"), 503
        if request.method == "POST":
            address = request.remote_addr or "unknown"
            row, problem = security.authenticate(
                g.conn,
                request.form.get("username", ""),
                request.form.get("password", ""),
                address,
            )
            if problem:
                return render_template("login.html", problem=problem), 401
            security.start_session(g.conn, row["username"], address)
            return redirect(url_for("requirements_page"))
        return render_template("login.html", problem=None)

    @app.post("/logout")
    def logout():
        """Sign out and go back to the login page."""
        security.end_session(g.conn, request.remote_addr or "unknown")
        flash("Signed out.")
        return redirect(url_for("login"))

    # --- check a name -------------------------------------------------------

    @app.route("/", methods=["GET"])
    @security.login_required
    def home():
        """What is happening: findings, what waits for a person, and whether
        collection works. Findings and the lifecycle, never traffic counts."""
        from .. import enrich as enrich_module
        from .. import requirements as req_module
        from ..connect.registry import describe_all

        threats = [dict(row) for row in g.conn.execute(
            """SELECT i.host, i.label, i.sector, i.status, i.to_ids,
                      i.confidence, i.first_seen, i.detected_by,
                      b.short_name AS target
                 FROM indicators i LEFT JOIN brands b ON b.id = i.target_id
                WHERE i.kind = 'indicator'""")]
        rank = {"phishing": 0, "suspicious": 1, "brand_abuse": 2,
                "phishing_other_target": 3}
        threats.sort(key=lambda r: (rank.get(r["label"], 9),
                                    r["first_seen"] or ""))
        tally = {key: sum(1 for r in threats if r["label"] == key)
                 for key in rank}
        watchlist = g.conn.execute(
            "SELECT COUNT(*) AS n FROM indicators WHERE kind = 'watchlist'"
        ).fetchone()["n"]

        waiting = review.queue(g.conn, limit=10_000, pol=g.policy)
        triage = enrich_module.summary(g.conn)
        urgent = enrich_module.queue(g.conn, priority=enrich_module.HIGH,
                                     limit=5)
        board = req_module.board(g.conn, req_module.installed_connectors())
        watching = [r for r in board if r["enabled"]]

        run = g.conn.execute(
            """SELECT started_at, finished_at, status, observations
                 FROM collection_runs ORDER BY started_at DESC LIMIT 1"""
        ).fetchone()
        sources = describe_all(cfg.connectors)
        ready = [s for s in sources if s["configured"]]
        last_share = _last_emit(cfg).get("generated_at")
        collected = g.conn.execute(
            "SELECT COUNT(*) AS n FROM collection_observations"
        ).fetchone()["n"]

        cycle = [
            {"step": "Watch for", "count": len(watching),
             "unit": f"of {len(board)} questions switched on",
             "href": url_for("requirements_page")},
            {"step": "Collect", "count": collected,
             "unit": "names and addresses gathered",
             "href": url_for("requirements_page")},
            {"step": "Check", "count": triage["enriched"],
             "unit": f"of {triage['total']} checked against DNS",
             "href": url_for("decision_queue")},
            {"step": "You decide", "count": len(waiting),
             "unit": "names the rules want you to confirm or reject",
             "href": url_for("review_queue"), "you": True},
            {"step": "Share", "count": sum(1 for r in threats if r["to_ids"]),
             "unit": "confirmed threats ready to block",
             "href": url_for("outputs_page")},
            {"step": "Learn", "count": len(ready),
             "unit": f"of {len(sources)} sources ready to use",
             "href": url_for("feedback_page")},
        ]
        return render_template(
            "overview.html", threats=threats, tally=tally,
            watchlist=watchlist, waiting=waiting[:5],
            waiting_total=len(waiting), urgent=urgent,
            urgent_total=triage["priorities"].get(enrich_module.HIGH, 0),
            cycle=cycle, run=run, sources=sources, ready=len(ready),
            last_share=last_share, board=board,
        )

    @app.route("/requirements", methods=["GET"])
    @security.login_required
    def requirements_page():
        """The Questions page: uploaded requirements, their sources and collection status."""
        from .. import enrich as enrich_module
        from .. import feedback as feedback_module
        from .. import news as news_module
        from .. import plan as plan_module
        from .. import requirements as req_module

        board = req_module.board(g.conn, req_module.installed_connectors())
        answers = {}
        for row in board:
            answers[row["id"]] = g.conn.execute(
                """SELECT COUNT(*) AS n FROM collection_observations
                   WHERE requirement_ids LIKE ?""",
                (f'%"{row["id"]}"%',),
            ).fetchone()["n"]

        runs = g.conn.execute(
            """SELECT id, started_at, finished_at, status, issued, observations
               FROM collection_runs ORDER BY started_at DESC LIMIT 5"""
        ).fetchall()
        statuses = g.conn.execute(
            """SELECT status, COUNT(*) AS n FROM query_log
               GROUP BY status ORDER BY n DESC"""
        ).fetchall()
        from ..connect.registry import describe_all

        collectors = {row["id"]: row for row in describe_all(cfg.connectors)}
        return render_template(
            "requirements.html",
            collectors=collectors,
            board=board,
            run_state=dict(_run_state),
            answers=answers,
            runs=runs,
            statuses=statuses,
            due=[r["id"] for r in plan_module.due(g.conn)],
            observations=normalise_summary(g.conn),
            shared=_shared_infrastructure(g.conn),
            news=news_module.report(g.conn),
            matrix=feedback_module.coverage_matrix(g.conn),
            triage=enrich_module.summary(g.conn),
            meanings=enrich_module.MEANING,
            waiting=enrich_module.queue(g.conn, priority=enrich_module.HIGH,
                                        limit=10),
        )

    # --- one screen for the names waiting for a person ----------------------
    #
    # Three tabs shipped here, which is D3, and the measurement of 30 November
    # 2026 settled whether they were really one thing: every one of the 387
    # candidates the review queue evaluates is already in the observation
    # store, and 92 of the 93 indicators are too, so these are three filters
    # over one population rather than three queues. One view renders all
    # three, and the three paths are kept because a URL is bookmarked and an
    # endpoint name is an interface.

    DECISION_STATES = (
        ("decide", "Confirm or reject", "review_queue"),
        ("triage", "Not yet checked", "decision_queue"),
        ("decided", "Decided", "indicators_page"),
    )

    def _triage_groups(wanted, limit):
        """The collected names grouped by the question each one answers."""
        from .. import enrich as enrich_module
        from .. import requirements as req_module

        items = enrich_module.queue(g.conn, priority=wanted, limit=limit)
        questions = {row["id"]: row["question"]
                     for row in req_module.listing(g.conn)}

        # Grouped by requirement, so an analyst reads questions rather than a
        # table of names. A name no requirement claims is grouped under its
        # own heading rather than hidden.
        grouped: dict = {}
        for item in items:
            for key in item["requirement_ids"] or ["(no requirement)"]:
                bucket = grouped.setdefault(key, {
                    "id": key,
                    "question": questions.get(key, "collected before any "
                                                    "requirement claimed it"),
                    "items": [],
                })
                bucket["items"].append(item)

        order = {enrich_module.HIGH: 0, enrich_module.MEDIUM: 1,
                 enrich_module.LOW: 2}
        groups = sorted(
            grouped.values(),
            key=lambda bucket: (min(order.get(entry["priority"], 3)
                                    for entry in bucket["items"]),
                                bucket["id"]))
        urgent = len([item for item in items
                      if item["priority"] == enrich_module.HIGH])
        return groups, len(items), urgent

    def _claims_waiting(limit: int = 20):
        """What an unreliable party asserted, if the prose arm has run.

        Claims are kept out of the indicator path on purpose: an assertion is
        not evidence, and only a person moves one. They are read here, not
        written, and the table is checked for rather than created, because a
        page load must never migrate somebody's database.
        """
        present = g.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table'"
            " AND name = 'claims'").fetchone()
        if not present:
            return []
        from ..prose import claims as claims_mod

        return claims_mod.queue(g.conn, limit=limit)

    def _decision_screen(state):
        from .. import decay
        from .. import enrich as enrich_module

        context = {
            "state": state,
            "states": DECISION_STATES,
            # Cheap and exact. The waiting count is not here on purpose: it
            # costs a rules evaluation per candidate, which is the decide
            # state's own work, so it is reported there instead of guessed
            # here.
            "triage_total": g.conn.execute(
                "SELECT COUNT(*) AS c FROM collection_observations "
                "WHERE type = 'hostname' AND status IN ('new', 'open')"
            ).fetchone()["c"],
            # Both kinds, because the filter above says "decided" and a
            # watchlist entry has been decided too. The per-kind numbers go
            # next to the per-kind links, where an earlier version showed the
            # indicator count above a table of eighty watchlist rows.
            "decided_total": g.conn.execute(
                "SELECT COUNT(*) AS c FROM indicators"
            ).fetchone()["c"],
            "decide_total": len(review.queue(g.conn, limit=10_000,
                                             pol=g.policy)),
            "kind_counts": {
                row["kind"]: row["c"] for row in g.conn.execute(
                    "SELECT kind, COUNT(*) AS c FROM indicators GROUP BY kind")
            },
        }

        if state == "triage":
            wanted = request.args.get("priority", "")
            if wanted not in ("", enrich_module.HIGH, enrich_module.MEDIUM,
                              enrich_module.LOW):
                wanted = ""
            # The cap is a page-weight decision, so the page says what it
            # cost. Without this the filter read 896 above three hundred rows.
            show_all = request.args.get("all") == "1"
            groups, total, urgent = _triage_groups(
                wanted, 10_000 if show_all else 300)
            matching = g.conn.execute(
                "SELECT COUNT(*) AS c FROM collection_observations "
                "WHERE type = 'hostname' AND status IN ('new', 'open')"
                + (" AND COALESCE(triage_priority, 'medium') = ?" if wanted else ""),
                (wanted,) if wanted else (),
            ).fetchone()["c"]
            # IR-07, which had a command-line answer and no screen. The data
            # was there: enrich writes an `ip` observation and an
            # `observed_for` link for every address it sees, and the grouping
            # is the same function the `campaigns` command uses. What was
            # missing was that an address carries no triage class, so the
            # queue above filters it out and the project's own headline
            # finding, 318 hosts on one address across 21 brand groups, could
            # not be seen here at all.
            context.update(groups=groups, total=total, urgent=urgent,
                           priority=wanted, matching=matching,
                           show_all=show_all,
                           shared=enrich_module.campaigns(g.conn)[:12])

        elif state == "decide":
            asset = request.args.get("asset") or policy_module.DEFAULT_ASSET_CLASS
            if asset not in g.policy.asset_classes:
                asset = policy_module.DEFAULT_ASSET_CLASS
            # Every name that scores block or alert, then the page's own cap,
            # so the difference can be shown rather than hidden. The earlier
            # screen asked for forty and said nothing about the rest.
            every = review.queue(g.conn, asset_class=asset, limit=10_000,
                                 pol=g.policy)
            show_all = request.args.get("all") == "1"
            shown = every if show_all else every[:40]
            context.update(items=shown, asset=asset, waiting=len(every),
                           show_all=show_all, claims=_claims_waiting())

        else:
            kind = request.args.get("kind")
            if kind not in ("indicator", "watchlist"):
                kind = "indicator"
            status = request.args.get("status")
            if status not in (decay.ACTIVE, decay.STALE, decay.RETIRED):
                status = None
            query = "SELECT * FROM indicators WHERE kind = ?"
            params: list = [kind]
            if status:
                query += " AND status = ?"
                params.append(status)
            search = safety.truncate_input(request.args.get("q", "")).strip().lower()
            if search:
                query += " AND host LIKE ?"
                params.append(f"%{search}%")
            query += " ORDER BY to_ids DESC, host LIMIT 500"
            context.update(rows=[dict(row) for row in g.conn.execute(query, params)],
                           kind=kind, status=status, q=search)

        return render_template("decide.html", **context)

    @app.route("/queue", methods=["GET"])
    @security.login_required
    def decision_queue():
        """What needs a person today, grouped by the question it answers.

        The governing rule of DESIGN.md section 16: show only what needs a
        decision. Everything else is searchable, not displayed.
        """
        return _decision_screen("triage")

    @app.route("/review", methods=["GET"])
    @security.login_required
    def review_queue():
        """The review screen for names waiting for a decision."""
        return _decision_screen("decide")

    @app.route("/indicators", methods=["GET"])
    @security.login_required
    def indicators_page():
        """The review screen for names already decided."""
        return _decision_screen("decided")

    # --- the front door -----------------------------------------------------
    #
    # D2: there was no way, in the console, to upload a requirement, enable
    # one, or start a run. A stakeholder could only read results somebody
    # produced in a terminal, which made the framework a viewer.
    #
    # Everything here goes through the same loader the command line uses, so
    # validation, reconciliation and versioning cannot drift between the two.

    @app.post("/requirements/upload")
    @security.login_required
    def requirements_upload():
        """Accept an uploaded requirement pack (YAML or a zip of YAML files) and load it."""
        import tempfile
        import zipfile

        from .. import requirements as req_module

        upload = request.files.get("pack")
        if upload is None or not upload.filename:
            flash("Choose a .yml file or a .zip of them first.")
            return redirect(url_for("requirements_page"))

        try:
            name = safety.safe_filename_part(upload.filename)
        except safety.UnsafeValue:
            name = ""
        if not name.endswith((".yml", ".yaml", ".zip")):
            flash("A requirement pack is .yml, .yaml or a .zip of them.")
            return redirect(url_for("requirements_page"))

        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "pack"
            target.mkdir()
            raw = upload.read(2 * 1024 * 1024)
            if upload.read(1):
                flash("That file is larger than 2 MB, which no requirement is.")
                return redirect(url_for("requirements_page"))

            if name.endswith(".zip"):
                try:
                    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                        for member in archive.infolist()[:200]:
                            if member.is_dir():
                                continue
                            # An entry naming an absolute path or `..` is
                            # refused, not cleaned: a zip that tries to write
                            # outside its directory is telling us something
                            # about itself.
                            if member.filename.startswith("/") or ".." in member.filename:
                                flash("That zip contains a path outside itself,"
                                      " so nothing was loaded.")
                                return redirect(url_for("requirements_page"))
                            inner = safety.safe_filename_part(
                                member.filename.rsplit("/", 1)[-1])
                            if not inner.endswith((".yml", ".yaml")):
                                continue
                            with archive.open(member) as handle:
                                (target / inner).write_bytes(handle.read(512 * 1024))
                except (zipfile.BadZipFile, safety.UnsafeValue,
                        RuntimeError, NotImplementedError):
                    flash("That is not a readable zip file.")
                    return redirect(url_for("requirements_page"))
            else:
                (target / name).write_bytes(raw)

            try:
                report = req_module.load_pack(
                    conn=g.conn, directory=target,
                    actor=g.user, pack=request.form.get("pack_name") or name)
            except req_module.RequirementError as error:
                flash(f"Nothing was loaded. {error}")
                return redirect(url_for("requirements_page"))

        audit.record(g.conn, g.user, "requirement_upload",
                     reason=f"uploaded {name}", detail=report)
        parts = [f"{report['created']} new", f"{report['updated']} updated",
                 f"{report['unchanged']} unchanged",
                 f"{report['retired']} retired"]
        note = ", ".join(parts)
        if report["errors"]:
            note += ". Refused: " + "; ".join(report["errors"][:3])
        flash(f"Loaded {name}: {note}. A new requirement arrives switched off,"
              f" so nothing started collecting by itself.")
        return redirect(url_for("requirements_page"))

    @app.post("/requirements/<requirement_id>/enable")
    @security.login_required
    def requirements_enable(requirement_id):
        """Switch one requirement on or off."""
        from .. import requirements as req_module

        wanted = request.form.get("enabled") == "1"
        try:
            req_module.set_enabled(g.conn, requirement_id, wanted, actor=g.user)
        except req_module.RequirementError as error:
            flash(str(error))
            return redirect(url_for("requirements_page"))
        flash(f"{requirement_id} is now {'enabled' if wanted else 'switched off'}.")
        return redirect(url_for("requirements_page"))

    @app.post("/requirements/run")
    @security.login_required
    def requirements_run():
        """Start a collection run for what is due, in the background.

        A run takes minutes, so this must not block the request. It also must
        not start a second one: the budget is spent once, and two runs in one
        day can spend a daily allowance twice.
        """
        from .. import plan as plan_module

        if _run_state.get("running"):
            flash("A run is already going. Its progress is on this page.")
            return redirect(url_for("requirements_page"))

        minutes = request.form.get("minutes") or "10"
        try:
            minutes = max(1, min(120, int(minutes)))
        except ValueError:
            minutes = 10

        def work():
            """Run the collection in the background with its own database connection."""
            conn = connect()
            try:
                # `minutes` and the operator's settings, both ignored until
                # 8 Dec 2026: a dict was passed as the budget, which the
                # planner does not read, so every run planned for 30 minutes
                # and without any key, channel or onion switch.
                built = plan_module.build(conn, minutes=minutes,
                                          settings=cfg.connectors)
                _run_state["planned"] = built.get("planned", 0)
                plan_module.execute(conn, built, actor=_run_state["actor"],
                                    settings=cfg.connectors,
                                    deadline_seconds=minutes * 60)
            except Exception as error:          # noqa: BLE001
                # The boundary of a background thread. Swallowing here would
                # leave the console saying "running" forever, so the reason is
                # recorded and the state is cleared.
                _run_state["error"] = str(error)[:300]
            finally:
                _run_state["running"] = False
                _run_state["finished_at"] = dt.datetime.now(
                    dt.timezone.utc).isoformat(timespec="seconds")
                conn.close()

        _run_state.update({"running": True, "error": "", "planned": 0,
                           "actor": g.user, "finished_at": "",
                           "started_at": dt.datetime.now(
                               dt.timezone.utc).isoformat(timespec="seconds")})
        audit.record(g.conn, g.user, "run_start",
                     reason=f"collection run, {minutes} minute budget")
        threading.Thread(target=work, daemon=True).start()
        flash(f"Started a run with a {minutes} minute budget. It continues in"
              f" the background and this page shows what it did.")
        return redirect(url_for("requirements_page"))

    @app.route("/observation/<observation_id>", methods=["GET"])
    @security.login_required
    def observation_page(observation_id):
        """The evidence chain for one name, on one screen.

        Requirement, selector, connector, what each source said, the
        enrichment, the verdict and how it changed. An analyst asked to
        confirm something should not have to reconstruct why it was surfaced.
        """
        from .. import enrich as enrich_module
        from .. import requirements as req_module

        row = g.conn.execute(
            "SELECT * FROM collection_observations WHERE id = ?",
            (observation_id,),
        ).fetchone()
        if row is None:
            abort(404)

        facts = {}
        try:
            facts = json.loads(row["enrichment"] or "{}")
        except ValueError:
            facts = {}
        triage = facts.get("triage") or {}

        requirement_ids = json.loads(row["requirement_ids"] or "[]")
        questions = {item["id"]: item["question"]
                     for item in req_module.listing(g.conn)}

        queries = g.conn.execute(
            """SELECT connector, selector_type, selector_value, status,
                      observations, detail, started_at, duration_ms
                 FROM query_log WHERE selector_value = ?
                ORDER BY started_at DESC LIMIT 20""",
            (row["canonical"],),
        ).fetchall()

        history = g.conn.execute(
            """SELECT previous_class, class, priority, at FROM verdict_history
                WHERE obs_id = ? ORDER BY rowid DESC LIMIT 20""",
            (observation_id,),
        ).fetchall()

        links = g.conn.execute(
            """SELECT o.canonical AS value, o.type AS type, l.kind AS kind
                 FROM observation_links l
                 JOIN collection_observations o ON o.id = l.to_id
                WHERE l.from_id = ? ORDER BY l.kind, o.canonical LIMIT 50""",
            (observation_id,),
        ).fetchall()

        neighbours = []
        for link in links:
            if link["kind"] != "resolves_to":
                continue
            neighbours = g.conn.execute(
                """SELECT f.canonical AS value FROM observation_links l
                     JOIN collection_observations f ON f.id = l.from_id
                     JOIN collection_observations o ON o.id = l.to_id
                    WHERE o.canonical = ? AND l.kind = 'resolves_to'
                      AND f.id != ? LIMIT 25""",
                (link["value"], observation_id),
            ).fetchall()
            break

        # What the deterministic engine says, which is the only thing that
        # can reach a blocking output. Shown here because the design's
        # evidence chain runs requirement, selector, connector, observation,
        # enrichment, rules, score, and the rules are the part that acts.
        try:
            verdict = rules.evaluate(g.conn, row["canonical"], pol=g.policy)
        except Exception:                               # noqa: BLE001
            verdict = None
        decided = g.conn.execute(
            """SELECT kind, label, confidence, to_ids, status, added_at
                 FROM indicators WHERE host = ?""", (row["canonical"],)).fetchone()

        return render_template(
            "observation.html",
            decided=decided,
            row=row,
            facts=facts,
            triage=triage,
            sources=json.loads(row["sources"] or "[]"),
            requirements=[{"id": item, "question": questions.get(item, "")}
                          for item in requirement_ids],
            queries=queries,
            history=history,
            links=links,
            neighbours=neighbours,
            minimised=json.loads(row["minimised"] or "[]"),
            flags=json.loads(row["flags"] or "[]"),
            verdict=verdict,
            meanings=enrich_module.MEANING,
        )

    @app.route("/feedback", methods=["GET"])
    @security.login_required
    def feedback_page():
        """Was any of this worth doing: the sixth lifecycle step."""
        from .. import feedback as feedback_module

        days = request.args.get("days", "7")
        try:
            days = max(1, min(90, int(days)))
        except ValueError:
            days = 7

        data = feedback_module.report(g.conn, days=days)
        return render_template("feedback.html", data=data, days=days,
                               page=feedback_module.summarise(data))


    @app.route("/brands", methods=["GET"])
    @security.login_required
    def brands_page():
        """The Setup page listing the protected institutions."""
        rows = [dict(row) for row in g.conn.execute(
            "SELECT b.id, b.name, b.sector, "
            " (SELECT COUNT(*) FROM official_domains o WHERE o.brand_id = b.id) AS domains, "
            " (SELECT COUNT(DISTINCT v.host) FROM variants v WHERE v.brand_id = b.id) AS variants, "
            " (SELECT COUNT(DISTINCT v.host) FROM variants v WHERE v.brand_id = b.id "
            "   AND v.exists_dns = 1) AS registered, "
            " (SELECT COUNT(*) FROM indicators i WHERE i.target_id = b.id) AS indicators "
            "FROM brands b ORDER BY b.sector, b.id"
        )]
        sector = request.args.get("sector")
        if sector:
            rows = [row for row in rows if row["sector"] == sector]
        sectors = sorted({row["sector"] for row in rows} if sector else
                         {r["sector"] for r in g.conn.execute(
                             "SELECT DISTINCT sector FROM brands")})
        return render_template("brands.html", rows=rows, sectors=sectors,
                               sector=sector)

    @app.route("/brands/<brand_id>", methods=["GET"])
    @security.login_required
    def brand_page(brand_id):

        """One institution's domains, indicators and lookalikes."""
        brand_id = safety.strip_control(brand_id)[:20]
        brand = g.conn.execute(
            "SELECT * FROM brands WHERE id = ?", (brand_id,)
        ).fetchone()
        if not brand:
            abort(404, "No institution with that id.")
        posture_module.init_schema(g.conn)
        algorithm = request.args.get("algorithm")
        query = ("SELECT host, algorithm, base_domain, exists_dns, checked_at "
                 "FROM variants WHERE brand_id = ?")
        params = [brand_id]
        if request.args.get("registered") == "1":
            query += " AND exists_dns = 1"
        if algorithm:
            query += " AND algorithm = ?"
            params.append(safety.strip_control(algorithm)[:40])
        query += " ORDER BY exists_dns DESC, host LIMIT 300"
        return render_template(
            "brand.html",
            brand=dict(brand),
            domains=[dict(r) for r in g.conn.execute(
                "SELECT * FROM official_domains WHERE brand_id = ?", (brand_id,))],
            posture=[dict(r) for r in g.conn.execute(
                "SELECT * FROM posture WHERE brand_id = ?", (brand_id,))],
            indicators=[dict(r) for r in g.conn.execute(
                "SELECT * FROM indicators WHERE target_id = ? ORDER BY host",
                (brand_id,))],
            variants=[dict(r) for r in g.conn.execute(query, params)],
            algorithms=[dict(r) for r in g.conn.execute(
                "SELECT algorithm, COUNT(*) AS n, "
                " SUM(CASE WHEN exists_dns = 1 THEN 1 ELSE 0 END) AS registered "
                "FROM variants WHERE brand_id = ? GROUP BY algorithm "
                "ORDER BY n DESC", (brand_id,))],
            algorithm=algorithm,
            registered_only=request.args.get("registered") == "1",
        )

    # Outputs and Integrations were two screens saying the same thing twice,
    # which is the second half of D3: one writes the files and the other says
    # where to paste them, and both opened by explaining that this tool
    # enforces nothing itself. One page now, and both paths still answer.

    def _outputs_screen():
        from .. import emit, integrate

        integrate.init_schema(g.conn)
        try:
            entries = emit.selection(g.conn)
            counts = {"block": len(emit.blocks(entries)),
                      "alert": len(emit.alerts(entries))}
        except Exception:
            counts = {"block": 0, "alert": 0}

        groups: list = []
        for item in integrate.recipes(cfg.out_dir, request.host_url.rstrip("/")):
            group = next((row for row in groups if row["name"] == item["group"]), None)
            if group is None:
                group = {"name": item["group"], "items": []}
                groups.append(group)
            group["items"].append(item)

        return render_template(
            "outputs.html",
            last=_last_emit(cfg),
            out_dir=str(cfg.out_dir),
            groups=groups,
            counts=counts,
            settings=integrate.get(g.conn, "siem", {}) or {},
            test=session.pop("siem_test", None),
        )

    @app.route("/outputs", methods=["GET"])
    @security.login_required
    def outputs_page():
        """The Share page: the output files written for other systems."""
        return _outputs_screen()

    @app.route("/integrations", methods=["GET"])
    @security.login_required
    def integrations_page():
        """A second address for the Share page."""
        return _outputs_screen()

    @app.post("/outputs/write")
    @security.login_required
    def outputs_write():
        """Write the output files, optionally only confirmed blocks."""
        from .. import emit

        try:
            payload = emit.write_all(
                g.conn, cfg.out_dir,
                include_variants=not request.form.get("confirmed_only"),
            )
        except (emit.EmitRefused, safety.UnsafeValue) as error:
            flash(f"Nothing was written. {error}")
            return redirect(url_for("outputs_page"))
        audit.record(g.conn, g.user, "emit", reason=f"wrote {len(payload['files'])} files",
                     detail=payload["counts"])
        flash(
            f"Wrote {len(payload['files'])} files: "
            f"{payload['counts']['block']} names for blocking and "
            f"{payload['counts']['alert']} for alerting."
        )
        return redirect(url_for("outputs_page"))

    @app.route("/policy", methods=["GET"])
    @security.login_required
    def policy_page():
        """The rule policy: what each rule does on each type of machine."""
        rows = []
        for rule_id in sorted(_all_rule_ids(g.policy)):
            rows.append({
                "rule": rule_id,
                "actions": {
                    name: g.policy.action_for(name, rule_id)
                    for name in g.policy.asset_classes
                },
            })
        return render_template(
            "policy.html", rows=rows,
            defaults={name: g.policy.default_action(name)
                      for name in g.policy.asset_classes},
            descriptions={name: g.policy.describe(name)
                          for name in g.policy.asset_classes},
            path=str(config_module.ROOT / "config" / "policy.json"),
        )

    @app.route("/tokens", methods=["GET"])
    @security.login_required
    def tokens_page():
        """The API tokens page; a new token is shown once and never again."""
        api_module.init_schema(g.conn)
        return render_template("tokens.html", rows=api_module.listing(g.conn),
                               created=session.pop("new_token", None))

    @app.post("/tokens/create")
    @security.login_required
    def tokens_create():
        """Create a read-only API token and record who created it."""
        name = safety.truncate_input(request.form.get("name", "")).strip()
        try:
            token = api_module.create_token(g.conn, name, actor=g.user)
        except ValueError as error:
            abort(400, str(error))
        audit.record(g.conn, g.user, "token_create", reason=f"named {name}")
        session["new_token"] = token
        flash("Token created. It is shown once below.")
        return redirect(url_for("tokens_page"))

    @app.post("/tokens/revoke")
    @security.login_required
    def tokens_revoke():
        """Revoke an API token by name and record it in the audit log."""
        name = safety.truncate_input(request.form.get("name", "")).strip()
        count = api_module.revoke_token(g.conn, name)
        if count:
            audit.record(g.conn, g.user, "token_revoke", reason=f"named {name}")
        flash(f"Revoked {count} token.")
        return redirect(url_for("tokens_page"))

    @app.route("/check", methods=["GET"])
    @security.login_required
    def check():
        """Check one name: the verdict, the rules that fired and the model score."""
        target = safety.truncate_input(request.args.get("q", "")).strip()
        asset = request.args.get("asset") or policy_module.DEFAULT_ASSET_CLASS
        if asset not in g.policy.asset_classes:
            asset = policy_module.DEFAULT_ASSET_CLASS

        verdict = analysis = None
        known = []
        if target:
            verdict = rules.evaluate(g.conn, target, asset, pol=g.policy)
            analysis = verdict.analysis
            known = _known_rows(g.conn, verdict.host)

        return render_template(
            "check.html", target=target, asset=asset, verdict=verdict,
            analysis=analysis, known=known, counts=_counts(g.conn),
        )

    @app.post("/integrations/test")
    @security.login_required
    def integrations_test():
        """Save the SIEM destination after checking it, then send it a test event."""
        from .. import integrate

        host = safety.truncate_input(request.form.get("host", "")).strip()
        port = safety.truncate_input(request.form.get("port", "")).strip()
        protocol = request.form.get("protocol", "udp")
        checked_host, checked_port, problem = integrate.valid_destination(host, port)
        if problem:
            session["siem_test"] = {"ok": False, "detail": problem, "sent": ""}
            return redirect(url_for("integrations_page"))

        integrate.put(g.conn, "siem", {
            "host": checked_host, "port": checked_port, "protocol": protocol,
        }, actor=g.user)
        session["siem_test"] = integrate.test_event(
            checked_host, checked_port, protocol, actor=g.user, conn=g.conn
        )
        return redirect(url_for("integrations_page"))

    # --- learning and shadow mode -------------------------------------------

    @app.route("/learning", methods=["GET"])
    @security.login_required
    def learning_page():
        """What the network reaches, from resolver logs, and what enforcement would do."""
        from .. import observe

        observe.init_schema(g.conn)
        asset = request.args.get("asset") or policy_module.DEFAULT_ASSET_CLASS
        if asset not in g.policy.asset_classes:
            asset = policy_module.DEFAULT_ASSET_CLASS
        return render_template(
            "learning.html",
            report=observe.summary(g.conn, limit=25),
            shadow=observe.shadow(g.conn, asset, limit=40, pol=g.policy),
            asset=asset,
        )

    @app.post("/learning/promote")
    @security.login_required
    def learning_promote():
        """Permit an observed name for one type of machine, with a reason."""
        from .. import observe

        host = safety.truncate_input(request.form.get("host", "")).strip()
        asset = request.form.get("asset", "")
        reason = safety.truncate_input(request.form.get("reason", "")).strip()
        if asset not in g.policy.asset_classes:
            abort(400, "Choose a class of machine.")
        if not reason:
            abort(400, "Say why the bank needs this name. It goes in the log.")
        try:
            result = observe.promote(g.conn, host, asset, actor=g.user, reason=reason)
        except safety.UnsafeValue as error:
            abort(400, str(error))
        flash(f"Permitted {result['domain']} on {asset}, including subdomains.")
        return redirect(request.form.get("back") or url_for("learning_page"))

    # --- email posture ------------------------------------------------------

    @app.route("/posture", methods=["GET"])
    @security.login_required
    def posture_page():

        """Email spoofing exposure (SPF, DKIM, DMARC) of the official domains."""
        posture_module.init_schema(g.conn)
        wanted = request.args.get("spoofable")
        if wanted not in ("yes", "no", "partly", "unknown"):
            wanted = None
        return render_template(
            "posture.html",
            sectors=posture_module.by_sector(g.conn),
            rows=posture_module.listing(g.conn, spoofable=wanted),
            filter_spoofable=wanted,
        )

    # --- review queue -------------------------------------------------------


    @app.post("/review/decide")
    @security.login_required
    def decide():
        """Record the analyst's decision on a name: confirm, reject or trust, with a reason."""
        host = safety.truncate_input(request.form.get("host", "")).strip()
        choice = request.form.get("choice", "")
        reason = safety.truncate_input(request.form.get("reason", "")).strip()
        label = request.form.get("label", "suspicious")
        if not host:
            abort(400, "No name was given.")

        if choice == "confirm":
            if label not in review.TO_IDS_LABELS | {"suspicious", "brand_abuse"}:
                abort(400, "That is not a label the engine recognises.")
            result = review.confirm(
                g.conn, host, label, actor=g.user, confidence="medium", reason=reason
            )
            flagged = "and flagged for blocking" if result["flagged_for_detection"] else \
                      "without a blocking flag"
            from .. import dispatch as dispatch_module

            sent = dispatch_module.dispatch(g.conn, result["host"], cfg.out_dir,
                                            actor=g.user)
            note = ""
            if sent["written"]:
                note = (" Wrote " + ", ".join(
                    w["file"].rsplit("/", 1)[-1] for w in sent["written"]) + ".")
            if sent["stale"]:
                note += (" These are now out of date and `nepcti emit` rebuilds"
                         " them: " + ", ".join(sent["stale"]) + ".")
            for skipped in sent["skipped"]:
                note += " Not written: " + skipped + "."
            flash(f"Confirmed {result['host']} as {label}, {flagged}.{note}")
        elif choice == "reject":
            if not reason:
                abort(400, "A rejection needs a reason, because it overrules a rule.")
            result = review.reject(
                g.conn, host, actor=g.user, reason=reason,
                add_to_trust=bool(request.form.get("trust")),
                subtree=bool(request.form.get("subtree")),
            )
            overruled = ", ".join(result["rules_overruled"]) or "no rules"
            flash(f"Rejected {result['host']}. Overruled {overruled}, and it is on record.")
        else:
            abort(400, "Choose confirm or reject.")
        return redirect(request.form.get("back") or url_for("review_queue"))

    # --- trusted names ------------------------------------------------------

    @app.route("/trust", methods=["GET"])
    @security.login_required
    def trust_list():
        """List trusted or permitted names."""
        kind = request.args.get("kind") or trust.LEGITIMATE
        if kind not in (trust.LEGITIMATE, trust.PERMITTED):
            kind = trust.LEGITIMATE
        rows = trust.listing(g.conn, kind=kind, limit=500)
        return render_template("trust.html", rows=rows, kind=kind)

    @app.post("/trust/add")
    @security.login_required
    def trust_add():
        """Add a trusted or permitted name, with a reason, and record it."""
        domain = safety.truncate_input(request.form.get("domain", "")).strip()
        reason = safety.truncate_input(request.form.get("reason", "")).strip()
        kind = request.form.get("kind", trust.LEGITIMATE)
        scope = request.form.get("scope", trust.GLOBAL)
        if kind not in (trust.LEGITIMATE, trust.PERMITTED):
            abort(400, "Unknown kind of trust.")
        if kind == trust.PERMITTED and scope not in g.policy.asset_classes:
            abort(400, "A permitted entry needs a class of machine.")
        if not reason:
            abort(400, "Say why this name is trusted. It is written to the log.")
        try:
            result = review.trust_domain(
                g.conn, domain, actor=g.user, kind=kind,
                scope=trust.GLOBAL if kind == trust.LEGITIMATE else scope,
                subtree=bool(request.form.get("subtree")), reason=reason,
            )
        except safety.UnsafeValue as error:
            abort(400, str(error))
        if result["overridden"]:
            flash(
                f"Trusted {result['domain']}. This overruled "
                f"{', '.join(result['overridden'])}, recorded as an exception."
            )
        else:
            flash(f"Trusted {result['domain']}.")
        return redirect(url_for("trust_list", kind=kind))

    @app.post("/trust/remove")
    @security.login_required
    def trust_remove():
        """Remove a trusted or permitted name and record it."""
        domain = safety.truncate_input(request.form.get("domain", "")).strip()
        kind = request.form.get("kind", trust.LEGITIMATE)
        scope = request.form.get("scope", trust.GLOBAL)
        removed = trust.remove(
            g.conn, domain, kind=kind, scope=scope, actor=g.user,
            note="removed from the console",
        )
        flash(f"Removed {removed} entry." if removed else "Nothing to remove.")
        return redirect(url_for("trust_list", kind=kind))

    # --- the log ------------------------------------------------------------

    @app.route("/audit", methods=["GET"])
    @security.login_required
    def audit_log():
        """The append-only log of every decision, or only the overrides."""
        only_exceptions = request.args.get("exceptions") == "1"
        rows = (
            audit.exceptions(g.conn, limit=200) if only_exceptions
            else audit.listing(g.conn, limit=200)
        )
        return render_template(
            "audit.html", rows=rows, only_exceptions=only_exceptions
        )

    return app


def _all_rule_ids(pol) -> set:
    found = set()
    for name in pol.asset_classes:
        found |= set(pol._profile(name).get("rules", {}))
    return found


def _last_emit(cfg) -> dict:
    """What the last emit wrote, read from its own manifest."""
    path = Path(cfg.out_dir) / "manifest.json"
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _counts(conn) -> dict:
    counts = {
        "indicators": conn.execute(
            "SELECT COUNT(*) AS n FROM indicators WHERE kind = 'indicator' "
            "AND status IN ('active', 'stale')"
        ).fetchone()["n"],
        "flagged": conn.execute(
            "SELECT COUNT(*) AS n FROM indicators WHERE to_ids = 1 "
            "AND status IN ('active', 'stale')"
        ).fetchone()["n"],
        "stale": conn.execute(
            "SELECT COUNT(*) AS n FROM indicators WHERE status = 'stale'"
        ).fetchone()["n"],
        "trusted": conn.execute("SELECT COUNT(*) AS n FROM allowlist").fetchone()["n"],
        "brands": conn.execute("SELECT COUNT(*) AS n FROM brands").fetchone()["n"],
        "variants": conn.execute(
            "SELECT COUNT(DISTINCT host) AS n FROM variants"
        ).fetchone()["n"],
    }
    return counts


def _known_rows(conn, host: str) -> list:
    notes = []
    row = conn.execute(
        "SELECT kind, label, confidence, to_ids, status, expires_at "
        "FROM indicators WHERE host = ?", (host,)
    ).fetchone()
    if row:
        notes.append({
            "what": f"Known {row['kind']}",
            "detail": f"{row['label'] or 'unlabelled'}, {row['confidence'] or 'no'} "
                      f"confidence, status {row['status']}"
                      + (", flagged for blocking" if row["to_ids"] else ""),
        })
    row = conn.execute(
        "SELECT brand_id FROM official_domains WHERE domain = ?", (host,)
    ).fetchone()
    if row:
        notes.append({"what": "Official domain", "detail": f"belongs to {row['brand_id']}"})
    row = conn.execute(
        "SELECT label, priority FROM labels WHERE host = ?", (host,)
    ).fetchone()
    if row:
        notes.append({
            "what": "Analyst label from the research set",
            "detail": f"{row['label']}, priority {row['priority']}",
        })
    row = conn.execute(
        "SELECT base_domain, algorithm, exists_dns FROM variants WHERE host = ? LIMIT 1",
        (host,),
    ).fetchone()
    if row:
        seen = "and it is registered" if row["exists_dns"] else "not seen to resolve"
        notes.append({
            "what": "Generated by this tool",
            "detail": f"as a {row['algorithm']} lookalike of {row['base_domain']}, {seen}",
        })
    return notes
