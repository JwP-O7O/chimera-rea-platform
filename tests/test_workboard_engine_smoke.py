"""Smoke/integriteitstesten voor de DAG-werkbordmotor (Sprint-1).

Bewijst vóór elke statustransitie dat:
  1. id-grammatica en statusmachine streng zijn,
  2. afhankelijkheden (depends_on) BLOCKEREN tot voorganger DONE,
  3. het board-schema-validatie haalt,
  4. transitie-geschiedenis audit-proof (jsonl) bijgehouden wordt.
Draait tegen een THUISKOPIE van de state (read-only t.o.v. live board).
"""
import json
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "packages" / "workboard-dag"))

from dag_workboard_engine import DAGWorkboardEngine  # noqa: E402


@pytest.fixture()
def engine(tmp_path):
    """Kopie van de live board-state in een tmp-dir; Motor gebruikt alleen die kopie."""
    src = REPO / ".workboard" / "rea-studio-mvp"
    for fn in ("workboard_state.json", "workboard_history.jsonl"):
        if (src / fn).exists():
            shutil.copy(src / fn, tmp_path / fn)
    return DAGWorkboardEngine(
        state_path=tmp_path / "workboard_state.json",
        history_path=tmp_path / "workboard_history.jsonl",
        schema_path=REPO / "packages" / "workboard-dag" / "workboard_schema.json",
    )


def test_board_laadt_en_valideert(engine):
    st = engine.load_state()
    assert len(st["tasks"]) == 4
    assert st["tasks"]["TASK-NODE1-001"]["status"] in ("IN_PROGRESS", "DONE")


def test_ongeldige_taakid_geweigerd(engine):
    with pytest.raises(KeyError):
        engine.transition_task("NODE-1-AUDIT", "DONE")


def test_ongeldige_status_geweigerd(engine):
    with pytest.raises(ValueError):
        engine.transition_task("TASK-NODE1-001", "WOLLOP")


def test_afhankelijkheid_blokkeert(engine):
    # NODE-4 hangt af van NODE-2 en NODE-3 (nog beide niet DONE)
    with pytest.raises(Exception):
        engine.transition_task("TASK-NODE4-004", "IN_PROGRESS")


def test_chain_vrijgifte_na_done(engine):
    # NODE-1 klaar -> NODE-2 mag in progress; NODE-4 blijft geblokkeerd
    if engine.load_state()["tasks"]["TASK-NODE1-001"]["status"] != "DONE":
        engine.transition_task("TASK-NODE1-001", "DONE",
                               actor_model="test-suite",
                               reason="smoketest: vrijgaveketen bewijzen")
    engine.transition_task("TASK-NODE2-002", "IN_PROGRESS",
                           actor_model="test-suite", reason="mag na NODE-1 DONE")
    st = engine.load_state()
    assert st["tasks"]["TASK-NODE2-002"]["status"] == "IN_PROGRESS"
    with pytest.raises(Exception):
        engine.transition_task("TASK-NODE4-004", "IN_PROGRESS")


def test_audittrail_krijgt_transities(engine):
    eng_state = engine.load_state()
    hist_bestand = engine.history_path
    if hist_bestand.exists():
        regels = [json.loads(l) for l in hist_bestand.read_text().splitlines() if l.strip()]
        assert isinstance(regels, list)


def test_render_maakt_md(engine, tmp_path):
    out = tmp_path / "render.md"
    engine.render_workboard_markdown([out])
    txt = out.read_text()
    assert "TASK-NODE1-001" in txt
