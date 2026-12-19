"""`outputs:` is executed, so declaring one means something.

The field was parsed, validated, stored, and consumed by nothing: a
requirement's declaration was documentation rather than instruction.
"""
import json
from pathlib import Path

import pytest

from nepcti import assets as assets_module
from nepcti import config as config_module, dispatch, ingest
from nepcti import requirements as req
from nepcti import review, store
from nepcti.connect import base
from nepcti import normalise

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads(
    (TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()
PACK = TOOL_ROOT / "requirements" / "nepal-financial"

HOST = "nabilbank-kyc-dispatch.example.com"


@pytest.fixture
def env(tmp_path):
    if not (RESEARCH / "misp_out").exists():
        pytest.skip("research data not found")
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp_path / "t.db")
    payload["out_dir"] = str(tmp_path / "out")
    (tmp_path / "c.json").write_text(json.dumps(payload), encoding="utf-8")
    cfg = config_module.load(tmp_path / "c.json")
    conn = store.init_db(cfg.db_path)
    ingest.ingest_all(conn, cfg.research_dir)
    assets_module.load_sample(conn, cfg.research_dir, actor="test")
    req.load_pack(conn, str(PACK), actor="test")

    # A host collected under IR-01, which declares its outputs.
    stored = normalise.record(conn, base.Observation(
        type="hostname", value=HOST, connector="crtsh", selector="nabil"))
    conn.execute(
        "UPDATE collection_observations SET requirement_ids = '[\"IR-01\"]'"
        " WHERE id = ?", (stored["id"],))
    conn.commit()
    yield conn, cfg
    conn.close()


def test_the_three_sets_cover_the_whole_vocabulary():
    """An output nobody handles would be declared and silently ignored, which
    is the defect this module exists to fix."""
    covered = (dispatch.IMMEDIATE | dispatch.WHOLESALE | dispatch.NO_FILE
               | set(dispatch.UNIMPLEMENTED))
    assert req.OUTPUTS - covered == set(), req.OUTPUTS - covered
    assert covered - req.OUTPUTS == set(), covered - req.OUTPUTS


def test_the_outputs_come_from_the_requirement_that_collected_the_host(env):
    conn, _cfg = env
    assert dispatch.requirements_for(conn, HOST) == ["IR-01"]
    asked = dispatch.outputs_for(conn, HOST)
    assert asked, "IR-01 declares outputs and none were found"
    for name, who in asked.items():
        assert who == ["IR-01"], (name, who)


def test_a_host_no_requirement_claimed_produces_nothing_and_says_so(env):
    conn, cfg = env
    out = dispatch.dispatch(conn, "unclaimed.example.com", cfg.out_dir)
    assert out["written"] == []
    assert any("no requirement claimed" in note for note in out["skipped"])


def test_confirming_writes_what_the_requirement_declared(env):
    conn, cfg = env
    review.confirm(conn, HOST, "phishing", actor="tester")
    out = dispatch.dispatch(conn, HOST, cfg.out_dir, actor="tester")

    written = {w["file"].rsplit("/", 1)[-1] for w in out["written"]}
    assert written, (out["asked"], out["skipped"])
    for item in out["written"]:
        assert (Path(cfg.out_dir) / item["file"]).exists()
    # A whole-file output cannot be rewritten per confirmation, so it is
    # marked instead of pretended.
    if any(name in dispatch.WHOLESALE for name in out["asked"]):
        assert out["stale"], out
        assert dispatch.stale(conn), "nothing recorded as needing a rebuild"


def test_a_declared_output_nobody_implemented_is_reported_not_skipped(env):
    """`takedown` means telling a registrar, and this project has told nobody.
    A requirement asking for it must hear that it will not happen."""
    conn, cfg = env
    row = conn.execute("SELECT * FROM requirements WHERE id = 'IR-01'").fetchone()
    body = dict(req.body_of(row))
    body["outputs"] = ["takedown"]
    conn.execute("UPDATE requirements SET body = ? WHERE id = 'IR-01'",
                 (json.dumps(body),))
    conn.commit()
    review.confirm(conn, HOST, "phishing", actor="tester")
    out = dispatch.dispatch(conn, HOST, cfg.out_dir)
    assert out["written"] == []
    assert any("takedown" in note and "reported no indicator" in note
               for note in out["skipped"]), out["skipped"]


def test_an_official_name_is_refused_and_the_refusal_is_reported(env):
    """Emission fails closed. A dispatch must not be the way around it."""
    conn, cfg = env
    official = conn.execute(
        "SELECT domain FROM official_domains LIMIT 1").fetchone()["domain"]
    stored = normalise.record(conn, base.Observation(
        type="hostname", value=official, connector="crtsh", selector="x"))
    conn.execute(
        "UPDATE collection_observations SET requirement_ids = '[\"IR-01\"]'"
        " WHERE id = ?", (stored["id"],))
    conn.commit()
    out = dispatch.dispatch(conn, official, cfg.out_dir)
    assert out["written"] == []
    assert any("refused by design" in note or "not in the emittable" in note
               for note in out["skipped"]), out["skipped"]


def test_a_hostile_hostname_cannot_escape_the_output_directory():
    assert "/" not in dispatch.sigma_safe("../../etc/passwd")
    assert ".." not in dispatch.sigma_safe("../../etc/passwd")
    assert dispatch.sigma_safe("a" * 200) == "a" * 80


def test_clearing_staleness_reports_how_much_it_cleared(env):
    conn, cfg = env
    review.confirm(conn, HOST, "phishing", actor="tester")
    dispatch.dispatch(conn, HOST, cfg.out_dir)
    before = dispatch.stale(conn)
    if before:
        assert dispatch.clear_stale(conn) >= 1
        assert dispatch.stale(conn) == {}


def test_an_output_name_cannot_walk_out_of_the_output_directory(tmp_path):
    """`emit.write` skipped its check whenever the name had a directory in it,
    which is exactly when a name is most likely to be constructed.

    Traversal is **refused**, not cleaned, which is the rule this project
    holds for hostile input everywhere else: `..` has no safe characters, so
    turning it into `_` would invent a directory nobody asked for.
    """
    from nepcti import emit, safety

    with pytest.raises(safety.UnsafeValue):
        emit.write(tmp_path, "sigma/../../escaped.yml", "x")
    assert not (tmp_path.parent.parent / "escaped.yml").exists()

    with pytest.raises(ValueError):
        emit.write(tmp_path, "///", "x")

    # A name that is already safe keeps the case its author chose.
    written = emit.write(tmp_path, "sigma/README.txt", "x")
    assert written["file"] == "sigma/README.txt"
