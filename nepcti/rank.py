"""The last analysis step: the model ranks every collected name.

Collection and the rules decide what is gathered and flagged; the model then
scores every open hostname so the analyst's queue is ordered by how much each
name looks like phishing. The score orders the queue and nothing else: it
never becomes a label, a block or an export (see model.capped_action).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from . import model as model_module


def rank(conn, cfg, top: int = 15) -> dict:
    """Score every collected name with the trained model and store the scores; the model never blocks."""
    trained = model_module.load(cfg)
    if trained is None:
        return {"ran": False, "reason": "no trained model; run nepcti train first"}
    reference = model_module.Reference.from_db(conn)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    rows = conn.execute(
        """SELECT id, canonical, enrichment FROM collection_observations
            WHERE type = 'hostname' AND status IN ('new', 'open')""").fetchall()
    scored = []
    for row in rows:
        score = round(trained.score(row["canonical"], reference), 4)
        facts = json.loads(row["enrichment"] or "{}")
        facts["model"] = {"score": score, "over": score >= trained.threshold,
                          "at": now}
        conn.execute("UPDATE collection_observations SET enrichment = ? WHERE id = ?",
                     (json.dumps(facts), row["id"]))
        scored.append((score, row["canonical"]))
    conn.commit()
    scored.sort(reverse=True)
    over = [s for s in scored if s[0] >= trained.threshold]
    return {"ran": True, "scored": len(scored), "over": len(over),
            "threshold": round(trained.threshold, 4),
            "top": [{"host": h, "score": s} for s, h in scored[:top]]}
