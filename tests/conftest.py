"""Fixtures shared by the prose-arm tests.

The prose arm matches against the engine's own asset register, so these tests
need a database with the sample institutions in it rather than a separate
asset file. One module-scoped ingest serves every test in a file.
"""
import json
from pathlib import Path

import os
import tempfile

import pytest

from nepcti import config as config_module, ingest, store

# Windows will not delete a file that is still open, and several tests leave a
# SQLite connection open inside a TemporaryDirectory. On Linux that cleanup
# succeeds; on Windows it raised PermissionError after the test's own checks
# had already passed. Tolerating the cleanup error on Windows only keeps the
# checks honest on both systems.
if os.name == "nt":
    _TemporaryDirectory = tempfile.TemporaryDirectory

    class _TolerantTemporaryDirectory(_TemporaryDirectory):
        def __init__(self, *args, **kwargs):
            kwargs.setdefault("ignore_cleanup_errors", True)
            super().__init__(*args, **kwargs)

    tempfile.TemporaryDirectory = _TolerantTemporaryDirectory
from nepcti.prose import register as register_mod
from nepcti.prose import store as prose_store

TOOL_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = json.loads(
    (TOOL_ROOT / "config" / "nepcti.json").read_text(encoding="utf-8"))
RESEARCH = (TOOL_ROOT / BASE_CONFIG["research_dir"]).resolve()


@pytest.fixture(scope="module")
def prose_db(tmp_path_factory):
    """An engine database with the sample register and the prose tables."""
    if not (RESEARCH / "misp_out").exists():
        pytest.skip(f"research data not found at {RESEARCH}")
    tmp = tmp_path_factory.mktemp("prose")
    payload = dict(BASE_CONFIG)
    payload["research_dir"] = str(RESEARCH)
    payload["db_path"] = str(tmp / "nepcti.db")
    payload["out_dir"] = str(tmp / "out")
    (tmp / "nepcti.json").write_text(json.dumps(payload), encoding="utf-8")

    cfg = config_module.load(tmp / "nepcti.json")
    conn = store.init_db(cfg.db_path)
    ingest.ingest_all(conn, cfg.research_dir)
    prose_store.init_schema(conn)
    conn.commit()
    yield conn
    conn.close()


@pytest.fixture(scope="module")
def prose_register(prose_db):
    """The asset dictionary, derived from that register."""
    return register_mod.build(prose_db)
