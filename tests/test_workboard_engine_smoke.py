"""Smoke-, integriteits-, CLI- en autonome-runner-testen voor de DAG-werkbordmotor.

Bewijst vóór elke statustransitie dat:
  1. id-grammatica en statusmachine streng zijn,
  2. afhankelijkheden (depends_on) BLOKKEREN tot voorgangers DONE zijn,
  3. het board-schema-validatie haalt (zowel geïsoleerde fixture als kopie van live board),
  4. transitie-geschiedenis audit-proof (jsonl) bijgehouden wordt,
  5. de CLI (--dir, status, next, add, claim, transition, render) werkt zonder /root/orionx/ops te raken,
  6. de autonome workboard-runner deterministische IDLE/ACTION monitor-output en Maker-Checker dispatch levert.
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
WORKBOARD_PKG = REPO / "packages" / "workboard-dag"
if str(WORKBOARD_PKG) not in sys.path:
    sys.path.insert(0, str(WORKBOARD_PKG))

import autonomous_workboard_runner as runner  # noqa: E402
from dag_workboard_engine import DAGWorkboardEngine  # noqa: E402


def _seed_isolated_sprint1(wb_dir: Path) -> DAGWorkboardEngine:
    """Create a deterministic isolated 4-node Sprint-1 DAG in tmp_path."""
    now = "2026-11-28T05:00:00Z"
    state = {
        "workboard_version": "2.0.0",
        "updated_at": now,
        "last_activity_at": now,
        "revision_id": 1,
        "active_epic": "REA-STUDIO-MVP",
        "concurrency_lease": {
            "holder_node": "unlocked",
            "acquired_at": None,
            "expires_at": None,
            "lease_epoch": 0,
        },
        "nodes_telemetry": {
            "local_s26u_heartbeat": now,
            "hetzner_vps_heartbeat": now,
            "active_primary_node": "local_s26u",
            "inactivity_watchdog_status": "HEALTHY",
        },
        "cumulative_knowledge": [],
        "tasks": {},
    }
    state_path = wb_dir / "workboard_state.json"
    history_path = wb_dir / "workboard_history.jsonl"
    state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    eng = DAGWorkboardEngine(
        state_path=state_path,
        history_path=history_path,
        schema_path=WORKBOARD_PKG / "workboard_schema.json",
        lock_path=wb_dir / "WORKBOARD.lock",
        workboard_md_path=wb_dir / "workboard_render.md",
        brain_md_path=None,
        seed_if_missing=False,
    )
    eng.add_task(
        title="Audit huidige REA Studio codebase",
        dedup_key="fixture-node-1-audit",
        task_id="TASK-NODE1-001",
        task_type="RESEARCH",
        assigned_agent="architect",
        assigned_model="hermes-role",
        priority="CRITICAL",
        depends_on=[],
        status="READY",
        output_artifact="docs/REA_STUDIO_V1_AUDIT.md",
    )
    eng.add_task(
        title="Productie-deployment configureren",
        dedup_key="fixture-node-2-deploy",
        task_id="TASK-NODE2-002",
        task_type="EXECUTION",
        assigned_agent="builder",
        assigned_model="hermes-role",
        priority="HIGH",
        depends_on=["TASK-NODE1-001"],
        status="BACKLOG",
        output_artifact="deploy/docker-compose.yml",
    )
    eng.add_task(
        title="Export-pipeline en geautomatiseerde tests",
        dedup_key="fixture-node-3-exports",
        task_id="TASK-NODE3-003",
        task_type="VERIFY",
        assigned_agent="builder",
        assigned_model="hermes-role",
        priority="HIGH",
        depends_on=["TASK-NODE1-001"],
        status="BACKLOG",
        output_artifact="tests/test_rea_studio_exports.py",
    )
    eng.add_task(
        title="Stripe checkout en user-auth integreren",
        dedup_key="fixture-node-4-billing",
        task_id="TASK-NODE4-004",
        task_type="EXECUTION",
        assigned_agent="builder",
        assigned_model="hermes-role",
        priority="HIGH",
        depends_on=["TASK-NODE2-002", "TASK-NODE3-003"],
        status="BACKLOG",
        output_artifact="apps/rea-studio/billing_auth.py",
    )
    return eng


@pytest.fixture()
def engine(tmp_path: Path) -> DAGWorkboardEngine:
    return _seed_isolated_sprint1(tmp_path)


@pytest.fixture()
def live_copy_engine(tmp_path: Path) -> DAGWorkboardEngine:
    """Read-only copy of the live REA Studio MVP workboard state."""
    src = REPO / ".workboard" / "rea-studio-mvp"
    for fn in ("workboard_state.json", "workboard_history.jsonl"):
        if (src / fn).exists():
            shutil.copy(src / fn, tmp_path / fn)
    return DAGWorkboardEngine(
        state_path=tmp_path / "workboard_state.json",
        history_path=tmp_path / "workboard_history.jsonl",
        schema_path=WORKBOARD_PKG / "workboard_schema.json",
        lock_path=tmp_path / "WORKBOARD.lock",
        workboard_md_path=tmp_path / "workboard_render.md",
        brain_md_path=None,
        seed_if_missing=False,
    )


def test_board_laadt_en_valideert(live_copy_engine: DAGWorkboardEngine) -> None:
    st = live_copy_engine.load_state()
    live_copy_engine.validate_state(st)
    assert len(st["tasks"]) >= 4
    for required_id in ("TASK-NODE1-001", "TASK-NODE2-002", "TASK-NODE3-003", "TASK-NODE4-004"):
        assert required_id in st["tasks"]
    assert st["tasks"]["TASK-NODE1-001"]["status"] == "DONE"


def test_ongeldige_taakid_geweigerd(engine: DAGWorkboardEngine) -> None:
    with pytest.raises(KeyError):
        engine.transition_task("NODE-1-AUDIT", "DONE")


def test_ongeldige_status_geweigerd(engine: DAGWorkboardEngine) -> None:
    with pytest.raises(ValueError):
        engine.transition_task("TASK-NODE1-001", "WOLLOP")


def test_afhankelijkheid_blokkeert(engine: DAGWorkboardEngine) -> None:
    # NODE-4 hangt af van NODE-2 en NODE-3 (beide BACKLOG)
    with pytest.raises(Exception):
        engine.transition_task("TASK-NODE4-004", "IN_PROGRESS")


def test_chain_vrijgifte_na_done(engine: DAGWorkboardEngine) -> None:
    # NODE-1 klaar -> NODE-2 en NODE-3 auto-promoten naar READY; NODE-4 blijft geblokkeerd
    engine.transition_task("TASK-NODE1-001", "IN_PROGRESS", actor_model="test-suite", reason="claim node1")
    engine.transition_task("TASK-NODE1-001", "DONE", actor_model="test-suite", reason="smoketest: vrijgaveketen")
    engine.transition_task("TASK-NODE2-002", "IN_PROGRESS", actor_model="test-suite", reason="mag na NODE-1 DONE")
    st = engine.load_state()
    assert st["tasks"]["TASK-NODE2-002"]["status"] == "IN_PROGRESS"
    assert st["tasks"]["TASK-NODE3-003"]["status"] == "READY"
    with pytest.raises(Exception):
        engine.transition_task("TASK-NODE4-004", "IN_PROGRESS")


def test_audittrail_krijgt_transities(engine: DAGWorkboardEngine) -> None:
    engine.transition_task("TASK-NODE1-001", "IN_PROGRESS", actor_model="test-suite", reason="audit check")
    regels = [json.loads(line) for line in engine.history_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(r.get("event_type") == "TASK_TRANSITION" and r.get("task_id") == "TASK-NODE1-001" for r in regels)


def test_render_maakt_md(engine: DAGWorkboardEngine, tmp_path: Path) -> None:
    out = tmp_path / "render.md"
    engine.render_workboard_markdown([out])
    txt = out.read_text(encoding="utf-8")
    assert "TASK-NODE1-001" in txt


def test_cli_status_next_claim_and_render(tmp_path: Path) -> None:
    _seed_isolated_sprint1(tmp_path)
    docs_out = tmp_path / "BOARD.md"
    cli = str(WORKBOARD_PKG / "dag_workboard_engine.py")

    p_status = subprocess.run(
        [sys.executable, cli, "--dir", str(tmp_path), "status"],
        capture_output=True,
        text=True,
        check=True,
    )
    snap = json.loads(p_status.stdout)
    assert snap["tasks_total"] == 4
    assert snap["ready_tasks"] == ["TASK-NODE1-001"]

    subprocess.run(
        [
            sys.executable,
            cli,
            "--dir",
            str(tmp_path),
            "--docs-md",
            str(docs_out),
            "claim",
            "TASK-NODE1-001",
            "--actor",
            "hermes-cli-test",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert docs_out.is_file()
    assert "**IN_PROGRESS**" in docs_out.read_text(encoding="utf-8")


def test_autonomous_runner_monitor_idle_ready_review_and_stale(tmp_path: Path) -> None:
    eng = _seed_isolated_sprint1(tmp_path)

    # 1. READY task -> deterministic actionable output (no timestamps)
    mon_ready = runner.render_stable_monitor_output(eng, stale_minutes=90)
    assert "ACTION=CLAIM_AND_BUILD" in mon_ready
    assert "ID=TASK-NODE1-001" in mon_ready
    assert mon_ready == runner.render_stable_monitor_output(eng, stale_minutes=90)

    # 2. REVIEW takes priority over READY for independent QA-Reviewer
    eng.transition_task("TASK-NODE1-001", "IN_PROGRESS", actor_model="builder", reason="working")
    eng.transition_task("TASK-NODE1-001", "REVIEW", actor_model="builder", reason="ready for QA")
    plan_rev = runner.select_next_dispatch(eng, stale_minutes=90)
    assert plan_rev is not None
    assert plan_rev["action"] == "REVIEW"
    assert plan_rev["role"] == "qa_reviewer"

    # 3. Active IN_PROGRESS (fresh) with no READY/REVIEW -> IDLE
    eng.transition_task("TASK-NODE1-001", "IN_PROGRESS", actor_model="qa_reviewer", reason="rework")
    now = dt.datetime.now(dt.timezone.utc)
    mon_active = runner.render_stable_monitor_output(eng, stale_minutes=90, now=now)
    assert mon_active.startswith("IDLE: active_in_progress=TASK-NODE1-001")

    # 4. Same IN_PROGRESS after 120m -> flagged as RECOVER_STALE
    mon_stale = runner.render_stable_monitor_output(
        eng, stale_minutes=90, now=now + dt.timedelta(minutes=120)
    )
    assert "ACTION=RECOVER_STALE" in mon_stale
    assert "ID=TASK-NODE1-001" in mon_stale

    # 5. Dry-run dispatch works cleanly without spawning Hermes
    dry = runner.run_dispatch(tmp_path, tmp_path / "MIRROR.md", stale_minutes=0, dry_run=True)
    assert dry["ok"] is True
    assert dry["status"] == "dry_run"
    assert dry["task_id"] == "TASK-NODE1-001"

    # 6. Contention guard returns locked_busy when AUTONOMOUS_RUNNER.lock is held
    import fcntl

    lock_path = tmp_path / "AUTONOMOUS_RUNNER.lock"
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            busy = runner.run_dispatch(tmp_path, tmp_path / "MIRROR.md", stale_minutes=0, dry_run=True)
            assert busy["ok"] is True
            assert busy["status"] == "locked_busy"
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
