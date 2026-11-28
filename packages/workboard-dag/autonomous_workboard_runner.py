#!/usr/bin/env python3
"""Autonomous DAG Workboard Runner & Hermes Cron Monitor for Chimera × REA Platform.

Design goals:
- Zero idle LLM token waste: `--monitor` emits exact deterministic bytes (`IDLE: ...`)
  with ZERO timestamps when no tasks require action, so `hermes cron --monitor-script`
  suppresses agent wakeups until a task becomes READY, enters REVIEW, or goes stale.
- Strict Maker-Checker governance: REVIEW tasks always dispatch to `qa_reviewer`
  (independent checker) before a node may reach DONE; READY tasks dispatch to their
  assigned role (`builder` / `architect` / `growth`).
- Concurrency & crash safety: exclusive `fcntl.flock` lock prevents overlapping runs;
  stale `IN_PROGRESS` tasks (e.g. after broken pipe) are automatically flagged for
  recovery after `--stale-minutes`.
- Zero-deletion / no-live-mutation guard: autonomous prompts forbid mutating live VPS
  configs (`/etc/ssh`, `/etc/sudoers`, UFW, live Nginx) without explicit operator approval.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
ENGINE_DIR = Path(__file__).resolve().parent
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from dag_workboard_engine import DAGWorkboardEngine, PRIORITY_ORDER  # noqa: E402

DEFAULT_WB_DIR = REPO_ROOT / ".workboard" / "rea-studio-mvp"
DEFAULT_DOCS_MD = REPO_ROOT / "docs" / "WORKBOARD_REA_STUDIO_MVP.md"
DEFAULT_SCHEMA = ENGINE_DIR / "workboard_schema.json"

ROLE_SOUL_MAP = {
    "architect": "config/roles/architect.soul.md",
    "builder": "config/roles/builder.soul.md",
    "qa_reviewer": "config/roles/qa_reviewer.soul.md",
    "growth": "config/roles/growth.soul.md",
}


def _parse_iso_utc(raw: Optional[str]) -> Optional[dt.datetime]:
    if not raw or not isinstance(raw, str):
        return None
    try:
        cleaned = raw.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def load_engine(wb_dir: Path, docs_md: Optional[Path] = None) -> DAGWorkboardEngine:
    return DAGWorkboardEngine(
        state_path=wb_dir / "workboard_state.json",
        history_path=wb_dir / "workboard_history.jsonl",
        schema_path=DEFAULT_SCHEMA,
        lock_path=wb_dir / "WORKBOARD.lock",
        workboard_md_path=wb_dir / "workboard_render.md",
        brain_md_path=docs_md,
        seed_if_missing=False,
    )


def detect_actionable_tasks(
    engine: DAGWorkboardEngine,
    *,
    stale_minutes: int = 90,
    now: Optional[dt.datetime] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """Classify actionable tasks into review, stale_in_progress, and ready queues."""
    state = engine.load_state()
    tasks = state.get("tasks", {})
    current = now or dt.datetime.now(dt.timezone.utc)
    stale_cutoff = current - dt.timedelta(minutes=max(0, int(stale_minutes)))

    review: List[Dict[str, Any]] = []
    stale_in_progress: List[Dict[str, Any]] = []
    active_in_progress: List[Dict[str, Any]] = []
    ready: List[Dict[str, Any]] = []

    for task in tasks.values():
        st = task.get("status")
        if st == "REVIEW":
            review.append(task)
        elif st == "IN_PROGRESS":
            trail = task.get("audit_trail") or []
            last_ts = _parse_iso_utc(trail[-1].get("timestamp")) if trail else None
            started = _parse_iso_utc(task.get("started_at"))
            ref_ts = last_ts or started
            if ref_ts is None or ref_ts <= stale_cutoff:
                stale_in_progress.append(task)
            else:
                active_in_progress.append(task)
        elif st == "READY":
            deps = task.get("depends_on") or []
            if all(tasks.get(d, {}).get("status") == "DONE" for d in deps):
                ready.append(task)

    def _sort_key(t: Dict[str, Any]) -> tuple[int, str]:
        return (PRIORITY_ORDER.get(t.get("priority", "MEDIUM"), 2), str(t.get("id", "")))

    review.sort(key=_sort_key)
    stale_in_progress.sort(key=_sort_key)
    active_in_progress.sort(key=_sort_key)
    ready.sort(key=_sort_key)

    return {
        "review": review,
        "stale_in_progress": stale_in_progress,
        "active_in_progress": active_in_progress,
        "ready": ready,
    }


def render_stable_monitor_output(
    engine: DAGWorkboardEngine,
    *,
    stale_minutes: int = 90,
    now: Optional[dt.datetime] = None,
) -> str:
    """Produce timestamp-free deterministic monitor output for `hermes cron --monitor-script`."""
    queues = detect_actionable_tasks(engine, stale_minutes=stale_minutes, now=now)
    lines: List[str] = []

    for task in queues["review"]:
        lines.append(
            f"ACTION=REVIEW | ID={task['id']} | PRIORITY={task['priority']} | "
            f"ROLE=qa_reviewer | ARTIFACT={task.get('output_artifact') or '-'}"
        )
    for task in queues["stale_in_progress"]:
        lines.append(
            f"ACTION=RECOVER_STALE | ID={task['id']} | PRIORITY={task['priority']} | "
            f"ROLE={task.get('assigned_agent') or 'builder'} | ARTIFACT={task.get('output_artifact') or '-'}"
        )
    for task in queues["ready"]:
        lines.append(
            f"ACTION=CLAIM_AND_BUILD | ID={task['id']} | PRIORITY={task['priority']} | "
            f"ROLE={task.get('assigned_agent') or 'builder'} | ARTIFACT={task.get('output_artifact') or '-'}"
        )

    if not lines:
        if queues["active_in_progress"]:
            ids = ",".join(t["id"] for t in queues["active_in_progress"])
            return f"IDLE: active_in_progress={ids}\n"
        return "IDLE: no actionable workboard tasks\n"
    return "\n".join(lines) + "\n"


def select_next_dispatch(
    engine: DAGWorkboardEngine,
    *,
    stale_minutes: int = 90,
    now: Optional[dt.datetime] = None,
) -> Optional[Dict[str, Any]]:
    """Pick the single highest-priority task to dispatch next (REVIEW > RECOVER_STALE > READY)."""
    queues = detect_actionable_tasks(engine, stale_minutes=stale_minutes, now=now)

    if queues["review"]:
        task = queues["review"][0]
        return {
            "action": "REVIEW",
            "role": "qa_reviewer",
            "soul_path": ROLE_SOUL_MAP["qa_reviewer"],
            "task": task,
        }
    if queues["stale_in_progress"]:
        task = queues["stale_in_progress"][0]
        role = task.get("assigned_agent") if task.get("assigned_agent") in ROLE_SOUL_MAP else "builder"
        return {
            "action": "RECOVER_STALE",
            "role": role,
            "soul_path": ROLE_SOUL_MAP[role],
            "task": task,
        }
    if queues["ready"]:
        task = queues["ready"][0]
        role = task.get("assigned_agent") if task.get("assigned_agent") in ROLE_SOUL_MAP else "builder"
        return {
            "action": "CLAIM_AND_BUILD",
            "role": role,
            "soul_path": ROLE_SOUL_MAP[role],
            "task": task,
        }
    return None


def build_hermes_dispatch_prompt(plan: Dict[str, Any], wb_dir: Path, docs_md: Optional[Path]) -> str:
    """Build a strict, context-isolated Maker-Checker prompt for Hermes autonomous execution."""
    task = plan["task"]
    action = plan["action"]
    role = plan["role"]
    soul_path = plan["soul_path"]
    tid = task["id"]
    artifact = task.get("output_artifact") or "(unspecified)"
    docs_flag = f" --docs-md {docs_md}" if docs_md else ""

    return (
        f"Autonomous DAG Workboard Dispatch — Action: {action} | Task: {tid} | Role: {role}\n\n"
        f"Context Isolation: Read ONLY `agents.md`, `{soul_path}`, and files directly tied to `{tid}` "
        f"(artifact: `{artifact}`).\n"
        f"Task Title: {task['title']}\n"
        f"Current Status: {task['status']} | Priority: {task['priority']} | Depends On: {task.get('depends_on')}\n\n"
        f"Mandatory Workflow (`PLAN -> EXECUTE -> DEBUG -> TEST -> VERIFY`):\n"
        f"1. If action is `CLAIM_AND_BUILD`, claim the task first:\n"
        f"   `python3 packages/workboard-dag/dag_workboard_engine.py --dir {wb_dir}{docs_flag} claim {tid} --actor hermes-autonomous`\n"
        f"2. Implement or verify ONLY the scope of `{tid}` (Anti-Build-Trap).\n"
        f"3. Run full relevant verification (`pytest -q tests/ tests_e2e/`) and secret scan (0 hits).\n"
        f"4. Maker-Checker Gate:\n"
        f"   - Builder transitions `{tid}` to `REVIEW` with green test proof in `--reason`.\n"
        f"   - Independent QA-Reviewer (`qa_reviewer`) transitions `REVIEW -> DONE` only after verifying diff + tests, "
        f"or `REVIEW -> IN_PROGRESS` / `BLOCKED` with exact failure log.\n"
        f"5. Safety Rules: NEVER commit secrets or `.db`/`.env` files; NEVER mutate `/etc/ssh/sshd_config`, "
        f"`/etc/sudoers`, UFW, or live Nginx/Docker without explicit operator approval.\n"
    )


def sync_markdown_mirrors(engine: DAGWorkboardEngine, wb_dir: Path, docs_md: Optional[Path]) -> List[str]:
    targets: List[Path] = [wb_dir / "workboard_render.md"]
    if docs_md is not None:
        targets.append(docs_md)
    engine.render_workboard_markdown(targets)
    return [str(p) for p in targets]


def run_dispatch(
    wb_dir: Path,
    docs_md: Optional[Path],
    *,
    stale_minutes: int = 90,
    dry_run: bool = False,
    max_turns: int = 20,
    run_budget: int = 300,
    provider: Optional[str] = None,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    lock_file = wb_dir / "AUTONOMOUS_RUNNER.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_file, "a+", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"ok": True, "status": "locked_busy", "message": "Another autonomous runner is active"}
        try:
            engine = load_engine(wb_dir, docs_md)
            synced = sync_markdown_mirrors(engine, wb_dir, docs_md)
            plan = select_next_dispatch(engine, stale_minutes=stale_minutes)
            if plan is None:
                return {"ok": True, "status": "idle", "synced": synced}

            prompt = build_hermes_dispatch_prompt(plan, wb_dir, docs_md)
            hermes_bin = shutil.which("hermes") or "/root/.local/bin/hermes"
            resolved_provider = (provider or os.environ.get("HERMES_AUTONOMOUS_PROVIDER") or "").strip()
            resolved_model = (model or os.environ.get("HERMES_AUTONOMOUS_MODEL") or "").strip()
            cmd = [
                hermes_bin,
                "chat",
                "--oneshot",
                "--yolo",
                "--accept-hooks",
                "--in",
                str(REPO_ROOT),
                "-s",
                "dag-workboard-dev",
                "--max-turns",
                str(max_turns),
                "--run-budget",
                str(run_budget),
            ]
            if resolved_provider:
                cmd.extend(["--provider", resolved_provider])
            if resolved_model:
                cmd.extend(["-m", resolved_model])
            cmd.extend(["-Q", "-q", prompt])
            if dry_run:
                return {
                    "ok": True,
                    "status": "dry_run",
                    "action": plan["action"],
                    "task_id": plan["task"]["id"],
                    "role": plan["role"],
                    "synced": synced,
                    "command": cmd[:-1] + ["<prompt>"],
                    "prompt": prompt,
                }

            proc = subprocess.run(
                cmd,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=max(60, run_budget + 30),
            )
            sync_markdown_mirrors(engine, wb_dir, docs_md)
            return {
                "ok": proc.returncode == 0,
                "status": "dispatched" if proc.returncode == 0 else "dispatch_failed",
                "returncode": proc.returncode,
                "action": plan["action"],
                "task_id": plan["task"]["id"],
                "role": plan["role"],
                "stdout_tail": proc.stdout[-1500:],
                "stderr_tail": proc.stderr[-800:],
            }
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Autonomous DAG Workboard Runner & Hermes Monitor")
    parser.add_argument("--dir", dest="wb_dir", default=str(DEFAULT_WB_DIR))
    parser.add_argument("--docs-md", dest="docs_md", default=str(DEFAULT_DOCS_MD))
    parser.add_argument("--no-docs-sync", action="store_true")
    parser.add_argument("--stale-minutes", type=int, default=90)

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--monitor", action="store_true", help="Emit deterministic hashable state for hermes cron")
    mode.add_argument("--sync-docs", action="store_true", help="Sync workboard_render.md and docs mirror")
    mode.add_argument("--plan-next", action="store_true", help="Show next actionable task dispatch plan as JSON")
    mode.add_argument("--run-hermes", action="store_true", help="Dispatch next actionable task to Hermes")

    parser.add_argument("--dry-run", action="store_true", help="With --run-hermes, print plan without running LLM")
    parser.add_argument("--max-turns", type=int, default=20)
    parser.add_argument("--run-budget", type=int, default=300)
    parser.add_argument("--provider", default=None, help="Optional Hermes inference provider override")
    parser.add_argument("--model", default=None, help="Optional Hermes model override")

    args = parser.parse_args(argv)
    wb_dir = Path(args.wb_dir).resolve()
    docs_md = None if args.no_docs_sync else Path(args.docs_md).resolve()
    engine = load_engine(wb_dir, docs_md)

    if args.monitor:
        sys.stdout.write(render_stable_monitor_output(engine, stale_minutes=args.stale_minutes))
        return 0

    if args.sync_docs:
        synced = sync_markdown_mirrors(engine, wb_dir, docs_md)
        print(json.dumps({"ok": True, "synced": synced}, indent=2))
        return 0

    if args.plan_next:
        plan = select_next_dispatch(engine, stale_minutes=args.stale_minutes)
        if plan is None:
            print(json.dumps({"ok": True, "status": "idle", "next": None}, indent=2))
            return 0
        print(
            json.dumps(
                {
                    "ok": True,
                    "status": "actionable",
                    "action": plan["action"],
                    "role": plan["role"],
                    "soul_path": plan["soul_path"],
                    "task_id": plan["task"]["id"],
                    "title": plan["task"]["title"],
                    "output_artifact": plan["task"].get("output_artifact"),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    result = run_dispatch(
        wb_dir,
        docs_md,
        stale_minutes=args.stale_minutes,
        dry_run=args.dry_run,
        max_turns=args.max_turns,
        run_budget=args.run_budget,
        provider=args.provider,
        model=args.model,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
