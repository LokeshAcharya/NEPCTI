"""The runner: one call that fetches, stores, checkpoints and analyses.

This module exists because its absence hid three bugs. Every test wired the
stages together by hand, so nothing in the tool ever called `walk_back`, which
is the backward paging that is the whole reason the preview tier is useful;
nothing ever persisted a checkpoint, although stage 1 claimed a per-channel
one; and nothing counted a prompt-injection attempt, although the detector was
written and tested. A dead-code scan found all three at once.

The lesson is worth the module: **a stage is not built until something calls
it from end to end.** Tests that assemble the parts themselves prove each part
works and prove nothing about whether anything uses them.
"""
from __future__ import annotations

import datetime as dt
import json

from .. import text as textmod
from . import pipeline, qr, refuse, source, store
from .sources import telegram as tg


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def decode_images(conn, src, item_id: str, item, gate, suppressor=None,
                  resolver=None, onion_filter=None, invites: bool = False) -> dict:
    """Read the QR codes in a post's pictures, then throw the pictures away.

    A QR code is how a lure gets a URL past a text filter and in front of a
    phone camera, and nothing else in this pipeline looks at an image. The
    minimisation rule forbids **storing** a picture; it does not forbid
    reading one, keeping what it was hiding, and discarding the bytes. So the
    image never reaches the database and the payload goes through the same
    gate, suppression and grading as any other text.
    """
    found = {"images": 0, "payloads": 0, "relevant": 0}
    if not qr.available():
        return found
    for url in (item.images or ())[:4]:
        raw = tg.fetch_image(src, url)
        if not raw:
            continue
        found["images"] += 1
        for payload in qr.decode_image(raw)[:4]:
            found["payloads"] += 1
            analysed = pipeline.process(conn, item_id, src.name, payload,
                                        gate, suppressor, resolver,
                                        onion_filter, invites=invites)
            if analysed["relevant"]:
                found["relevant"] += 1
        del raw
    if found["images"]:
        conn.execute(
            "UPDATE prose_items SET minimised = ? WHERE id = ?",
            (json.dumps(["text", "author", "image"]), item_id))
    return found


def collect_channel(conn, src, channel: str, gate, suppressor=None,
                    resolver=None, pages: int = 1,
                    breaker: source.Breaker | None = None,
                    out_dir: str = "data/replay",
                    images: bool = False,
                    onion_filter=None, invites: bool = False) -> dict:
    """One channel: page back from the checkpoint, store, analyse, advance.

    The checkpoint is the lowest post id already seen. Paging starts there, so
    a second run reaches further back rather than refetching the same page, and
    a channel that has not moved costs one request.
    """
    breaker = breaker or source.Breaker(conn)
    if breaker.is_open(src.name):
        store.record_fetch(conn, src.name, channel, source.RATE_LIMITED,
                           "breaker open")
        return {"channel": channel, "outcome": "breaker_open", "new": 0,
                "claims": 0, "indicators": 0, "fences": 0}

    marker = store.checkpoint_get(conn, src.name, channel)
    results = src.walk_back(channel, start_marker=marker, pages=pages)

    totals = {"channel": channel, "pages": len(results), "seen": 0, "new": 0,
              "claims": 0, "indicators": 0, "fences": 0, "dropped": 0,
              "qr_images": 0, "qr_payloads": 0, "qr_relevant": 0,
              "outcome": results[-1].outcome if results else source.FAILED}
    lowest = int(marker) if marker.isdigit() else None

    for result in results:
        if result.outcome == source.OK:
            breaker.record_success(src.name)
        elif result.outcome in (source.FAILED, source.RATE_LIMITED):
            breaker.record_failure(src.name, result.detail)
            store.record_fetch(conn, src.name, channel, result.outcome,
                               result.detail, 0, 0, result.ms)
            continue
        else:
            store.record_fetch(conn, src.name, channel, result.outcome,
                               result.detail, 0, 0, result.ms)
            continue

        # The body, not nothing: a finding has to be reproducible without
        # refetching a page that may have changed or gone.
        outcome = tg.ingest(conn, src, channel, result, out_dir,
                            raw=result.raw)
        totals["seen"] += outcome["seen"]
        totals["new"] += outcome["new"]

        for item in result.items:
            # Counted, never filtered. A source that starts trying to close
            # the data block is worth knowing about, and the delimiters are
            # chosen so that collected text cannot contain them.
            if textmod.fences(item.text):
                totals["fences"] += 1
            digest = item.content_hash()
            row = conn.execute(
                "SELECT id, status FROM prose_items WHERE content_hash = ?",
                (digest,)).fetchone()
            if row is None or row["status"] != "new":
                continue
            analysed = pipeline.process(conn, row["id"], src.name, item.text,
                                        gate, suppressor, resolver,
                                        onion_filter, invites=invites)
            if analysed["relevant"]:
                totals["claims"] += len(analysed["claims"])
                totals["indicators"] += len(analysed["indicators"])
            else:
                totals["dropped"] += 1
            # Opt-in, because reading pictures is more network and more
            # exposure than reading text, and the rules-only path has to stay
            # a supported configuration rather than a degraded one.
            if images and item.images:
                qr_out = decode_images(conn, src, row["id"], item, gate,
                                       suppressor=suppressor,
                                       resolver=resolver,
                                       onion_filter=onion_filter,
                                       invites=invites)
                totals["qr_images"] += qr_out["images"]
                totals["qr_payloads"] += qr_out["payloads"]
                totals["qr_relevant"] += qr_out["relevant"]
            post_id = item.ref.rsplit("/", 1)[-1]
            if post_id.isdigit():
                value = int(post_id)
                lowest = value if lowest is None else min(lowest, value)

    if lowest is not None:
        store.checkpoint_set(conn, src.name, channel, str(lowest))
        totals["checkpoint"] = str(lowest)
    return totals


def collect(conn, channels, gate, suppressor=None, resolver=None,
            pages: int = 1, settings: dict | None = None,
            out_dir: str = "data/replay", images: bool = False,
            onion_filter=None) -> dict:
    """Every channel, with one breaker shared across them.

    A source that trips stops being asked and the rest of the run continues,
    which is the point of the breaker living outside the loop.
    """
    src = tg.Telegram(settings or {})
    health = src.health()
    breaker = source.Breaker(conn)
    runs = []
    if not health.usable:
        store.record_fetch(conn, src.name, "health", source.FAILED,
                           health.detail)
        return {"health": health.state, "detail": health.detail, "runs": []}
    for channel in channels:
        runs.append(collect_channel(conn, src, channel, gate, suppressor,
                                    resolver, pages, breaker, out_dir,
                                    images))
    return {"health": health.state, "detail": health.detail, "runs": runs,
            "totals": {
                key: sum(run.get(key, 0) for run in runs)
                for key in ("seen", "new", "claims", "indicators", "fences",
                            "dropped", "qr_images", "qr_payloads",
                            "qr_relevant")}}


def collect_reddit(conn, targets, gate, suppressor=None, resolver=None,
                   settings: dict | None = None, out_dir: str = "data/replay",
                   onion_filter=None, archive: bool = False,
                   invites: bool = False) -> dict:
    """Reddit, through whichever archive answers the question being asked.

    Two sources with opposite strengths, measured rather than assumed. The
    near-live one cannot search across all of Reddit, and the global one runs
    about seven weeks behind, so a target is routed to the one that can answer
    it: `subreddit` or `subreddit:term` to the live archive, a bare term to
    the global one when `archive` is asked for.

    Both feed the same gate, the same suppression and the same claims path as
    every other prose source, and a hostname found in a post is a lead that
    earns its verdict from its own evidence.
    """
    from .sources import reddit as rd

    breaker = source.Breaker(conn)
    live = rd.ArcticShift(settings or {})
    history = rd.PullPush(settings or {})
    runs = []

    for target in targets:
        scoped = ":" in target or not archive
        src = live if scoped else history
        if breaker.is_open(src.name):
            runs.append({"target": target, "source": src.name,
                         "outcome": "breaker_open", "seen": 0, "new": 0,
                         "claims": 0, "indicators": 0})
            continue

        marker = store.checkpoint_get(conn, src.name, target)
        result = src.fetch(target, marker=marker)
        if result.outcome in (source.FAILED, source.RATE_LIMITED):
            breaker.record_failure(src.name, result.detail)
            store.record_fetch(conn, src.name, target, result.outcome,
                               result.detail, 0, 0, result.ms)
            runs.append({"target": target, "source": src.name,
                         "outcome": result.outcome, "detail": result.detail,
                         "seen": 0, "new": 0, "claims": 0, "indicators": 0})
            continue
        breaker.record_success(src.name)

        totals = {"target": target, "source": src.name,
                  "outcome": result.outcome, "detail": result.detail,
                  "seen": 0, "new": 0, "claims": 0, "indicators": 0,
                  "dropped": 0}
        newest = marker
        for item in result.items:
            totals["seen"] += 1
            verdict = refuse.check(item.text or "")
            if verdict["refused"]:
                # Before anything is written, as on every other prose path.
                refuse.record(conn, src.name, target, verdict["category"])
                continue
            digest = item.content_hash()
            if conn.execute("SELECT 1 FROM prose_items WHERE content_hash = ?",
                            (digest,)).fetchone():
                continue
            item_id = digest[:32]
            conn.execute(
                "INSERT INTO prose_items (id, source, source_detail,"
                " published_at, ingested_at, content_hash, ref, status,"
                " minimised) VALUES (?,?,?,?,?,?,?,'new',?)",
                (item_id, src.name, target, item.published_at, source.now(),
                 digest, item.ref, json.dumps(["text", "author"])))
            totals["new"] += 1
            analysed = pipeline.process(conn, item_id, src.name, item.text,
                                        gate, suppressor, resolver,
                                        onion_filter, invites=invites)
            if analysed["relevant"]:
                totals["claims"] += len(analysed["claims"])
                totals["indicators"] += len(analysed["indicators"])
            else:
                totals["dropped"] += 1
            if item.published_at and item.published_at > (newest or ""):
                newest = item.published_at

        if newest and newest != marker:
            store.checkpoint_set(conn, src.name, target, newest)
            totals["checkpoint"] = newest
        store.record_fetch(conn, src.name, target, result.outcome,
                           result.detail, totals["seen"], totals["new"],
                           result.ms)
        conn.commit()
        runs.append(totals)

    return {"runs": runs,
            "totals": {key: sum(run.get(key, 0) for run in runs)
                       for key in ("seen", "new", "claims", "indicators",
                                   "dropped")}}


def collect_country(conn, src, code: str, resolver, out_dir: str,
                    breaker: source.Breaker | None = None) -> dict:
    """Leak-site victims for one country, as claims and never indicators.

    A victim is a company name, so each listing goes to the resolver and
    produces a candidate for a person. The cost of being wrong here is telling
    a bank it was breached when it was not.
    """
    breaker = breaker or source.Breaker(conn)
    totals = {"target": code, "seen": 0, "new": 0, "claims": 0,
              "dropped": 0, "outcome": source.FAILED}
    if breaker.is_open(src.name):
        store.record_fetch(conn, src.name, code, source.RATE_LIMITED,
                           "breaker open")
        totals["outcome"] = "breaker_open"
        return totals

    result = src.fetch(code)
    totals["outcome"] = result.outcome
    if result.outcome != source.OK:
        if result.outcome in (source.FAILED, source.RATE_LIMITED):
            breaker.record_failure(src.name, result.detail)
        store.record_fetch(conn, src.name, code, result.outcome,
                           result.detail, 0, 0, result.ms)
        return totals
    breaker.record_success(src.name)

    # Same guard as the channel path, and for the same reason: a victim
    # listing is prose written by somebody else, and the gate would pass a
    # listing that named an institution whatever else it carried.
    refused = [verdict["category"] for verdict in
               (refuse.check(item.victim or "") for item in result.items)
               if verdict["refused"]]
    if refused:
        for category in sorted(set(refused)):
            refuse.record(conn, src.name, code, category)
        totals["outcome"] = "refused_content"
        totals["refused"] = len(refused)
        return totals

    if result.raw:
        store.replay_put(conn, src.name, code, result.raw, out_dir)

    new = 0
    for item in result.items:
        totals["seen"] += 1
        digest = item.content_hash()
        if conn.execute("SELECT 1 FROM prose_items WHERE content_hash = ?",
                        (digest,)).fetchone():
            continue
        item_id = digest[:32]
        conn.execute(
            "INSERT INTO prose_items (id, source, source_detail, published_at,"
            " source_seen_at, ingested_at, content_hash, ref, status,"
            " minimised) VALUES (?,?,?,?,?,?,?,?,'new',?)",
            (item_id, src.name, code, item.published_at, item.source_seen_at,
             source.now(), digest, item.ref,
             json.dumps(["contents", "author"])))
        new += 1
        analysed = pipeline.process_name(conn, item_id, src.name,
                                         item.victim, resolver)
        if analysed["relevant"]:
            totals["claims"] += len(analysed["claims"])
        else:
            totals["dropped"] += 1
    totals["new"] = new
    store.record_fetch(conn, src.name, code, result.outcome, result.detail,
                       totals["seen"], new, result.ms)
    return totals


def run_requirements(conn, reqs: list, gate, suppressor=None, resolver=None,
                     config: dict | None = None, pages: int = 1,
                     out_dir: str = "data/replay",
                     images: bool = False, onion_filter=None) -> dict:
    """Execute the requirements file, and nothing that is not in it.

    This is the inversion that was missing: what gets searched comes from the
    institution's file, not from an argument somebody typed. A requirement
    that cannot be answered is reported as a gap with its reason rather than
    quietly skipped.
    """
    from . import requirements as reqmod
    from .sources import leaksite as ls

    config = config or {}
    sources = {}
    available = {}
    for name, factory in (("telegram", lambda: tg.Telegram(
                              config.get("telegram", {}))),
                          ("leaksite", lambda: ls.LeakSite(
                              config.get("leaksite", {})))):
        try:
            built = factory()
            health = built.health()
        except Exception as exc:        # noqa: BLE001
            # A source that cannot even be constructed is unavailable with a
            # reason, which is more useful than a traceback that stops the
            # whole programme because one source is misconfigured.
            sources[name] = None
            available[name] = ""
            store.record_fetch(conn, name, "health", source.FAILED,
                               "%s: %s" % (type(exc).__name__, exc))
            continue
        sources[name] = built
        # `usable` is the right test for continuing a run: an UNKNOWN source
        # may work and its emptiness simply is not believed. It is the wrong
        # test for coverage. An unconfigured leak site reports UNKNOWN and
        # cannot answer anything, and calling that requirement covered is the
        # silent-zero failure wearing a different hat.
        available[name] = health.state if health.state == source.UP else ""
        store.record_fetch(conn, name, "health",
                           source.OK if health.usable else source.FAILED,
                           health.detail)

    rows = reqmod.coverage(reqs, available)
    tasks = reqmod.work(reqs, available)
    breaker = source.Breaker(conn)
    done = []
    for task in tasks:
        src = sources.get(task["source"])
        if src is None:
            continue
        if task["selector"] == "telegram_channel":
            outcome = collect_channel(
                conn, src, task["value"], gate, suppressor=suppressor,
                resolver=resolver, pages=pages, breaker=breaker,
                out_dir=out_dir, images=images, onion_filter=onion_filter)
        elif task["selector"] == "country":
            outcome = collect_country(conn, src, task["value"], resolver,
                                      out_dir, breaker)
        else:                                        # pragma: no cover
            continue
        done.append({**task, **outcome})
    return {"coverage": rows, "tasks": tasks, "runs": done,
            "available": available}
