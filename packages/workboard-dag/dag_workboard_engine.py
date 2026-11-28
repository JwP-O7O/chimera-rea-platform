#!/usr/bin/env python3
"""
OrionX CyberAgency Dynamic DAG Workboard Engine
================================================
Persistent, zero-amnesia Directed Acyclic Graph (DAG) workboard state machine,
episodic memory log, distributed lease locking, and Gemini Interactions API
post-task auto-deduction engine.

Governing Standards:
- Official Google Gemini Interactions API (`google.genai.Client(..., http_options={'api_version': 'v1beta'}).interactions.create`)
- Draft-07 JSON Schema validation against `/root/orionx/ops/workboard_schema.json`
- Atomic file writes (`tempfile` + `os.fsync` + `os.replace`) and `fcntl.flock` lease locking
- Zero-deletion archival (`TOMBSTONE` state, never delete tasks)
"""

from __future__ import annotations

import datetime as dt
import fcntl
import json
import os
import re
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    import jsonschema
except ImportError:  # pragma: no cover - optional fallback if jsonschema unavailable
    jsonschema = None


OPS_DIR = Path("/root/orionx/ops")
DEFAULT_STATE_PATH = OPS_DIR / "workboard_state.json"
DEFAULT_HISTORY_PATH = OPS_DIR / "workboard_history.jsonl"
DEFAULT_SCHEMA_PATH = OPS_DIR / "workboard_schema.json"
DEFAULT_LOCK_PATH = OPS_DIR / "WORKBOARD.lock"
DEFAULT_WORKBOARD_MD_PATH = OPS_DIR / "CYBERAGENCY_DRIVE_WORKBOARD.md"
DEFAULT_BRAIN_MD_PATH = Path(
    "/root/.gemini/antigravity-cli/brain/bea4229d-0029-444d-a8b7-ee84474707d3/CYBERAGENCY_SWARM_WORKBOARD.md"
)
SECRETS_ENV_PATH = Path("/root/.config/orionx/secrets.env")

TASK_ID_PATTERN = re.compile(r"^TASK-[A-Z0-9]+-[0-9]{3,}$")

VALID_STATUSES = {
    "BACKLOG",
    "READY",
    "IN_PROGRESS",
    "REVIEW",
    "DONE",
    "BLOCKED",
    "TOMBSTONE",
}

ALLOWED_TRANSITIONS: Dict[str, set[str]] = {
    "BACKLOG": {"READY", "BLOCKED", "TOMBSTONE"},
    "READY": {"IN_PROGRESS", "BLOCKED", "TOMBSTONE"},
    "IN_PROGRESS": {"REVIEW", "DONE", "BLOCKED", "TOMBSTONE"},
    "REVIEW": {"DONE", "BLOCKED", "IN_PROGRESS", "TOMBSTONE"},
    "BLOCKED": {"READY", "BACKLOG", "TOMBSTONE"},
    "DONE": {"TOMBSTONE"},
    "TOMBSTONE": set(),
}

PRIORITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

VALID_AGENTS = {
    # MVP-rollen (REA-STUDIO-MVP)
    "architect", "builder", "qa_reviewer", "growth",
    # Legacy cyberscale-fleet
    "gemini-chairman-apex",
    "gemini-4-hydrogene-ciso",
    "gemini-4-argon-red",
    "gemini-4-argon-blue",
    "gemini-4-carbon-re",
    "gemini-4-carbon-reports",
    "osint_specialist",
    "exploit_researcher",
    "threat_hunter",
    "deliverables_writer",
    "packet_analyst",
    "re_investigator",
    "termux_executor",
}

VALID_MODELS = {
    "hermes-role",                    # MVP-rollen (rol-gebonden agentprofiel)
    "gemini-4-hydrogen",
    "gemini-4-argon",
    "gemini-4-carbon",
    "gemini-2.5-pro",
    "gemini-2.5-flash",
}

VALID_TIERS = {
    "Tier 1: Board",
    "Tier 2: Directie",
    "Tier 3: Specialist",
}


class WorkboardError(Exception):
    """Base exception for DAG workboard operations."""


class DuplicateTaskError(WorkboardError, ValueError):
    """Raised when attempting to create a task whose dedup_key or task_id already exists."""


class InvalidTransitionError(WorkboardError, ValueError):
    """Raised when an invalid FSM state transition is attempted."""


class LeaseError(WorkboardError, RuntimeError):
    """Raised when distributed lease acquisition fails."""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO 8601 Z format."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_text(path: Path, content: str) -> None:
    """Write text atomically to path using same-directory temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _load_gemini_api_key() -> Optional[str]:
    """Load GEMINI_API_KEY from environment or ~/.config/orionx/secrets.env without polluting env."""
    key = os.environ.get("GEMINI_API_KEY")
    if key:
        return key.strip()
    if SECRETS_ENV_PATH.exists():
        try:
            for line in SECRETS_ENV_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                if k.strip() == "GEMINI_API_KEY":
                    return v.strip().strip('"').strip("'")
        except OSError:
            return None
    return None


def _extract_interaction_text(interaction: Any) -> str:
    """Extract text output from a google.genai Interaction response object."""
    if interaction is None:
        return ""
    if hasattr(interaction, "output_text") and interaction.output_text:
        return str(interaction.output_text)
    outputs = getattr(interaction, "outputs", None)
    if isinstance(outputs, list) and outputs:
        parts: List[str] = []
        for item in outputs:
            txt = getattr(item, "text", None)
            if txt:
                parts.append(str(txt))
        if parts:
            return "\n".join(parts)
    if hasattr(interaction, "text") and interaction.text:
        return str(interaction.text)
    return ""


def _build_seed_state(now_iso: Optional[str] = None) -> Dict[str, Any]:
    """Build canonical initial DAG state seeded with M1-M8 DONE and initial READY/BACKLOG tasks."""
    now = now_iso or utc_now_iso()

    def _done_task(
        task_id: str,
        title: str,
        dedup_key: str,
        tier: str,
        agent: str,
        model: str,
        artifact: str,
        created: str,
        completed: str,
        depends_on: Optional[List[str]] = None,
        reason: str = "Seeded baseline milestone",
        knowledge: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        return {
            "id": task_id,
            "title": title,
            "dedup_key": dedup_key,
            "task_type": "MILESTONE",
            "tier": tier,
            "assigned_agent": agent,
            "assigned_model": model,
            "status": "DONE",
            "priority": "HIGH",
            "depends_on": depends_on or [],
            "subtasks": [],
            "parent_task_id": None,
            "created_at": created,
            "started_at": created,
            "completed_at": completed,
            "output_artifact": artifact,
            "findings_count": 0,
            "findings_summary": reason,
            "cumulative_knowledge": knowledge or [],
            "retry_count": 0,
            "deduction_rule": None,
            "audit_trail": [
                {
                    "timestamp": completed,
                    "actor_model": model,
                    "previous_status": "REVIEW",
                    "new_status": "DONE",
                    "reason": reason,
                }
            ],
        }

    tasks: Dict[str, Dict[str, Any]] = {
        "TASK-M1-001": _done_task(
            "TASK-M1-001",
            "M1: REA Deconstructie Marktleiders (CrowdStrike, Mandiant, Pentera/XBOW)",
            "m1-rea-industry-leaders-blueprint",
            "Tier 2: Directie",
            "gemini-4-carbon-re",
            "gemini-4-carbon",
            "ops/cyberagency_benchmarks/INDUSTRY_LEADERS_REA_BLUEPRINT.md",
            "2026-11-14T05:52:41Z",
            "2026-11-14T05:57:49Z",
            reason="Gate PASS (conv: efec096c-9473-4878-9c5f-e477bf8256dd); 67KB REA blueprint synced to Gdrive",
            knowledge=["M1 benchmark blueprint completed (67KB, 868 lines)"],
        ),
        "TASK-M2-002": _done_task(
            "TASK-M2-002",
            "M2: 100% Menselijke Rol Bedrijfspyramide Agent Souls (Tiers 1-3)",
            "m2-corporate-pyramid-souls-v1",
            "Tier 1: Board",
            "gemini-chairman-apex",
            "gemini-4-hydrogen",
            "ops/cyberagency_souls/BOARD_CHAIRMAN_SOUL.md",
            "2026-11-14T05:57:49Z",
            "2026-11-14T05:58:30Z",
            depends_on=["TASK-M1-001"],
            reason="Gate PASS (conv: e8971530-be10-40df-9b52-737c1f18a747); all 10 souls verified",
            knowledge=["All 10 CyberAgency corporate pyramid souls verified in ops/cyberagency_souls/"],
        ),
        "TASK-M3-003": _done_task(
            "TASK-M3-003",
            "M3: CyberAgency Swarm Engine & Gemini Interactions API Upgrade",
            "m3-swarm-engine-interactions-api",
            "Tier 2: Directie",
            "gemini-4-argon-red",
            "gemini-4-argon",
            "ops/cyberagency_engine.py",
            "2026-11-14T06:07:14Z",
            "2026-11-14T21:34:00Z",
            depends_on=["TASK-M2-002"],
            reason="AST verified: zero legacy API calls, strict google.genai Interactions API compliance",
            knowledge=["cyberagency_engine.py and subagent_orchestrator.py upgraded to Interactions API v1beta"],
        ),
        "TASK-M4-004": _done_task(
            "TASK-M4-004",
            "M4: Live Werkboard Mirroring & Zero-Deletion Google Drive Sync",
            "m4-live-workboard-gdrive-mirror",
            "Tier 2: Directie",
            "gemini-4-carbon-reports",
            "gemini-4-carbon",
            "ops/CYBERAGENCY_DRIVE_WORKBOARD.md",
            "2026-11-14T06:08:40Z",
            "2026-11-14T21:40:00Z",
            depends_on=["TASK-M3-003"],
            reason="rclone copy --update -v confirmed zero-deletion sync to Gdrive:cyberagency/WORKBOARD.md/",
            knowledge=["Zero-deletion GDrive sync policy enforced via rclone copy --update -v"],
        ),
        "TASK-M5-005": _done_task(
            "TASK-M5-005",
            "M5: 4-Tier E2E Testsuite & Forensische Audit Verificatie (85/85 PASS)",
            "m5-e2e-4tier-85-of-85-baseline",
            "Tier 2: Directie",
            "gemini-4-argon-blue",
            "gemini-4-argon",
            "ops/tests/run_e2e_tests.py",
            "2026-11-14T06:04:42Z",
            "2026-11-14T21:33:43Z",
            depends_on=["TASK-M3-003"],
            reason="85/85 E2E tests passed (100% success rate), secrets.env mode 600 verified",
            knowledge=["4-Tier E2E test suite baseline: 85/85 passed (100% PASS)"],
        ),
        "TASK-M6-006": _done_task(
            "TASK-M6-006",
            "M6: Continu Autonome Executie Loop & Dual-Node Scheduler Blueprint",
            "m6-continuous-autonomous-loop-blueprint",
            "Tier 1: Board",
            "gemini-4-hydrogene-ciso",
            "gemini-4-hydrogen",
            "docs/CONTINUOUS_AUTONOMOUS_EXECUTION_AND_DYNAMIC_WORKBOARD_PLAN.md",
            "2026-11-15T12:40:51Z",
            "2026-11-15T13:03:59Z",
            depends_on=["TASK-M5-005"],
            reason="Master blueprint ORIONX-DOC-AUTO-2026-001 ratified",
            knowledge=["Dual-node (S26U + Hetzner VPS) continuous execution architecture ratified"],
        ),
        "TASK-M7-007": _done_task(
            "TASK-M7-007",
            "M7: Dynamisch Meegroeiend DAG Werkboard Schema & Auto-Deductie",
            "m7-dynamic-dag-workboard-schema",
            "Tier 2: Directie",
            "gemini-4-carbon-reports",
            "gemini-4-carbon",
            "ops/workboard_schema.json",
            "2026-11-15T12:56:00Z",
            "2026-11-15T13:01:25Z",
            depends_on=["TASK-M6-006"],
            reason="Draft-07 JSON Schema validated at ops/workboard_schema.json",
            knowledge=["workboard_schema.json Draft-07 schema validated"],
        ),
        "TASK-M8-008": _done_task(
            "TASK-M8-008",
            "M8: Frontier Triad Multi-Model Protocol & TAC-P Consensus (5.0/5.0)",
            "m8-frontier-triad-tacp-ratified",
            "Tier 1: Board",
            "gemini-chairman-apex",
            "gemini-4-hydrogen",
            "ops/RUBRIC_EVALUATION.md",
            "2026-11-15T13:00:00Z",
            "2026-11-15T13:02:18Z",
            depends_on=["TASK-M7-007"],
            reason="Agent-as-a-Judge rubric ratified 5.0/5.0; live trade.orionx.nl audit PTAAS-1794699710-12cf19d9_REPORT.md completed",
            knowledge=[
                "Live PTaaS audit trade.orionx.nl completed: ops/cyberagency_reports/PTAAS-1794699710-12cf19d9_REPORT.md",
                "Frontier Triad TAC-P rubric ratified at 5.0/5.0",
            ],
        ),
        "TASK-PTAAS-001": {
            "id": "TASK-PTAAS-001",
            "title": "Live non-destructive PTaaS header & TLS verification on scan.orionx.nl",
            "dedup_key": "ptaas-verify-scan-orionx-nl-cycle-1",
            "task_type": "PTAAS",
            "target": "scan.orionx.nl",
            "tier": "Tier 2: Directie",
            "assigned_agent": "gemini-4-argon-red",
            "assigned_model": "gemini-4-argon",
            "status": "READY",
            "priority": "HIGH",
            "depends_on": ["TASK-M8-008"],
            "subtasks": [],
            "parent_task_id": None,
            "created_at": now,
            "started_at": None,
            "completed_at": None,
            "output_artifact": None,
            "findings_count": 0,
            "findings_summary": "",
            "cumulative_knowledge": [],
            "retry_count": 0,
            "deduction_rule": {
                "rule_id": "rule-ptaas-findings-to-remed",
                "condition": "on_findings_gt_zero",
                "spawn_template": {
                    "title_template": "Synthesize Nginx virtual patch for scan.orionx.nl findings",
                    "tier": "Tier 2: Directie",
                    "assigned_agent": "gemini-4-argon-blue",
                    "assigned_model": "gemini-4-argon",
                },
            },
            "audit_trail": [
                {
                    "timestamp": now,
                    "actor_model": "gemini-4-hydrogen",
                    "previous_status": "BACKLOG",
                    "new_status": "READY",
                    "reason": "Seeded initial READY follow-up task after M1-M8 completion",
                }
            ],
        },
        "TASK-GRC-001": {
            "id": "TASK-GRC-001",
            "title": "Export DORA / NIS2 MKB compliance matrix for Delft & Den Haag pilot portal",
            "dedup_key": "grc-dora-nis2-compliance-matrix-v1",
            "task_type": "GRC",
            "target": "orionx.nl",
            "tier": "Tier 2: Directie",
            "assigned_agent": "gemini-4-carbon-reports",
            "assigned_model": "gemini-4-carbon",
            "status": "READY",
            "priority": "MEDIUM",
            "depends_on": ["TASK-M8-008"],
            "subtasks": [],
            "parent_task_id": None,
            "created_at": now,
            "started_at": None,
            "completed_at": None,
            "output_artifact": None,
            "findings_count": 0,
            "findings_summary": "",
            "cumulative_knowledge": [],
            "retry_count": 0,
            "deduction_rule": {
                "rule_id": "rule-grc-to-deliverable",
                "condition": "always",
                "spawn_template": {
                    "title_template": "Package client-ready DORA/NIS2 executive brief",
                    "tier": "Tier 3: Specialist",
                    "assigned_agent": "deliverables_writer",
                    "assigned_model": "gemini-2.5-flash",
                },
            },
            "audit_trail": [
                {
                    "timestamp": now,
                    "actor_model": "gemini-4-carbon",
                    "previous_status": "BACKLOG",
                    "new_status": "READY",
                    "reason": "Seeded initial READY GRC compliance export task",
                }
            ],
        },
        "TASK-OSINT-001": {
            "id": "TASK-OSINT-001",
            "title": "KvK Delft & Den Haag MKB lead enrichment & public email compliance audit",
            "dedup_key": "osint-kvk-delft-denhaag-enrichment-v1",
            "task_type": "OSINT",
            "target": "Delft/Den Haag MKB",
            "tier": "Tier 3: Specialist",
            "assigned_agent": "osint_specialist",
            "assigned_model": "gemini-2.5-flash",
            "status": "BACKLOG",
            "priority": "MEDIUM",
            "depends_on": ["TASK-GRC-001"],
            "subtasks": [],
            "parent_task_id": None,
            "created_at": now,
            "started_at": None,
            "completed_at": None,
            "output_artifact": None,
            "findings_count": 0,
            "findings_summary": "",
            "cumulative_knowledge": [],
            "retry_count": 0,
            "deduction_rule": {
                "rule_id": "rule-osint-to-outreach",
                "condition": "on_lead_engaged",
                "spawn_template": {
                    "title_template": "Verify Dutch spam-law compliant pilot outreach drafts",
                    "tier": "Tier 2: Directie",
                    "assigned_agent": "gemini-4-carbon-reports",
                    "assigned_model": "gemini-4-carbon",
                },
            },
            "audit_trail": [
                {
                    "timestamp": now,
                    "actor_model": "gemini-4-hydrogen",
                    "previous_status": "BACKLOG",
                    "new_status": "BACKLOG",
                    "reason": "Seeded BACKLOG task gated on TASK-GRC-001",
                }
            ],
        },
    }

    return {
        "workboard_version": "2.0.0",
        "updated_at": now,
        "last_activity_at": now,
        "revision_id": 1,
        "active_epic": "OrionX Continuous Autonomous CyberAgency & Dynamic DAG Execution",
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
        "cumulative_knowledge": [
            "M1-M8 baseline milestones verified DONE.",
            "85/85 E2E tests passing (100% PASS) across 4 tiers.",
            "Live PTaaS audit trade.orionx.nl completed: ops/cyberagency_reports/PTAAS-1794699710-12cf19d9_REPORT.md.",
            "Strict Google Gemini Interactions API (v1beta) & zero-deletion rclone copy policy active.",
        ],
        "tasks": tasks,
    }


class DAGWorkboardEngine:
    """Zero-amnesia persistent DAG workboard state machine & auto-deduction engine."""

    def __init__(
        self,
        state_path: Path | str = DEFAULT_STATE_PATH,
        history_path: Path | str = DEFAULT_HISTORY_PATH,
        schema_path: Path | str = DEFAULT_SCHEMA_PATH,
        lock_path: Path | str = DEFAULT_LOCK_PATH,
        workboard_md_path: Path | str = DEFAULT_WORKBOARD_MD_PATH,
        brain_md_path: Optional[Path | str] = DEFAULT_BRAIN_MD_PATH,
        node_id: str = "local_s26u",
        seed_if_missing: bool = True,
    ) -> None:
        self.state_path = Path(state_path)
        self.history_path = Path(history_path)
        self.schema_path = Path(schema_path)
        self.lock_path = Path(lock_path)
        self.workboard_md_path = Path(workboard_md_path)
        self.brain_md_path = Path(brain_md_path) if brain_md_path else None
        self.node_id = node_id if node_id in {"local_s26u", "hetzner_vps"} else "local_s26u"
        self._schema: Optional[Dict[str, Any]] = None

        if self.schema_path.exists():
            self._schema = json.loads(self.schema_path.read_text(encoding="utf-8"))

        if seed_if_missing and not self.state_path.exists():
            self.initialize_seeded_state()

    def validate_state(self, state: Dict[str, Any]) -> None:
        """Validate state dict against workboard_schema.json if jsonschema is installed."""
        if self._schema is not None and jsonschema is not None:
            jsonschema.validate(instance=state, schema=self._schema)

    def initialize_seeded_state(self) -> Dict[str, Any]:
        """Seed workboard_state.json and workboard_history.jsonl if missing."""
        if self.state_path.exists():
            return self.load_state()
        state = _build_seed_state()
        self.validate_state(state)
        _atomic_write_text(self.state_path, json.dumps(state, indent=2, ensure_ascii=False) + "\n")
        self.append_history(
            event_type="SEED_INITIALIZED",
            task_id=None,
            details={
                "seeded_tasks": list(state["tasks"].keys()),
                "dedup_keys": [t.get("dedup_key") for t in state["tasks"].values() if t.get("dedup_key")],
                "revision_id": state["revision_id"],
            },
            actor="dag_workboard_engine",
        )
        return state

    def load_state(self) -> Dict[str, Any]:
        """Load canonical DAG state from workboard_state.json."""
        if not self.state_path.exists():
            return self.initialize_seeded_state()
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def save_state(self, state: Dict[str, Any], validate: bool = True) -> Dict[str, Any]:
        """Increment revision_id monotonically, validate schema, and write atomically."""
        now = utc_now_iso()
        current_rev = int(state.get("revision_id", 0))
        state["revision_id"] = max(1, current_rev + 1)
        state["updated_at"] = now
        state["last_activity_at"] = now
        if validate:
            self.validate_state(state)
        _atomic_write_text(self.state_path, json.dumps(state, indent=2, ensure_ascii=False) + "\n")
        return state

    def append_history(
        self,
        event_type: str,
        task_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        actor: str = "dag_workboard_engine",
    ) -> Dict[str, Any]:
        """Append an immutable episodic memory event to workboard_history.jsonl."""
        self.history_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": utc_now_iso(),
            "event_type": event_type,
            "task_id": task_id,
            "actor": actor,
            "node_id": self.node_id,
            "details": details or {},
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with open(self.history_path, "a", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        return entry

    def read_history(self, limit: int = 50, event_type: Optional[str] = None) -> List[Dict[str, Any]]:
        """Read recent episodic memory entries from workboard_history.jsonl."""
        if not self.history_path.exists():
            return []
        entries: List[Dict[str, Any]] = []
        with open(self.history_path, "r", encoding="utf-8") as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    item = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if event_type and item.get("event_type") != event_type:
                    continue
                entries.append(item)
        if limit > 0:
            return entries[-limit:]
        return entries

    @contextmanager
    def lease_lock(self, holder_node: Optional[str] = None, ttl_seconds: int = 300):
        """Acquire exclusive file lock + update concurrency_lease in state."""
        holder = holder_node or self.node_id
        if holder not in {"local_s26u", "hetzner_vps"}:
            holder = "local_s26u"
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_fh = open(self.lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            state = self.load_state()
            now_dt = dt.datetime.now(dt.timezone.utc)
            lease = state.setdefault("concurrency_lease", {})
            lease["holder_node"] = holder
            lease["acquired_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            lease["expires_at"] = (now_dt + dt.timedelta(seconds=ttl_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
            lease["lease_epoch"] = int(lease.get("lease_epoch", 0)) + 1
            self.save_state(state)
            yield state
        finally:
            try:
                if self.state_path.exists():
                    state = self.load_state()
                    lease = state.setdefault("concurrency_lease", {})
                    if lease.get("holder_node") == holder:
                        lease["holder_node"] = "unlocked"
                        lease["expires_at"] = None
                        self.save_state(state)
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                lock_fh.close()

    def _collect_all_dedup_keys(self, state: Dict[str, Any]) -> set[str]:
        """Collect all known dedup_keys from state tasks (all statuses incl. DONE/TOMBSTONE) AND history."""
        keys: set[str] = set()
        for task in state.get("tasks", {}).values():
            dk = task.get("dedup_key")
            if dk:
                keys.add(str(dk).strip().lower())
        for entry in self.read_history(limit=0):
            details = entry.get("details") or {}
            dk = details.get("dedup_key")
            if dk:
                keys.add(str(dk).strip().lower())
            for item in details.get("dedup_keys", []) or []:
                if item:
                    keys.add(str(item).strip().lower())
        return keys

    def has_dedup_key(self, dedup_key: str) -> bool:
        """Return True if dedup_key has ever been registered in state or history."""
        state = self.load_state()
        return dedup_key.strip().lower() in self._collect_all_dedup_keys(state)

    def _generate_task_id(self, task_type: str, existing_ids: Iterable[str]) -> str:
        """Generate a unique canonical TASK-<TYPE>-<NNN> identifier."""
        prefix = re.sub(r"[^A-Z0-9]", "", task_type.upper()) or "TASK"
        prefix = prefix[:10]
        existing_set = set(existing_ids)
        max_num = 0
        pattern = re.compile(rf"^TASK-{re.escape(prefix)}-(\d+)$")
        for tid in existing_set:
            m = pattern.match(tid)
            if m:
                max_num = max(max_num, int(m.group(1)))
        candidate = f"TASK-{prefix}-{max_num + 1:03d}"
        while candidate in existing_set:
            max_num += 1
            candidate = f"TASK-{prefix}-{max_num + 1:03d}"
        return candidate

    def add_task(
        self,
        title: str,
        dedup_key: str,
        *,
        task_id: Optional[str] = None,
        task_type: str = "RESEARCH",
        tier: str = "Tier 2: Directie",
        assigned_agent: str = "gemini-4-carbon-reports",
        assigned_model: str = "gemini-4-carbon",
        priority: str = "MEDIUM",
        depends_on: Optional[List[str]] = None,
        parent_task_id: Optional[str] = None,
        status: Optional[str] = None,
        output_artifact: Optional[str] = None,
        deduction_rule: Optional[Dict[str, Any]] = None,
        cumulative_knowledge: Optional[List[str]] = None,
        target: Optional[str] = None,
        actor: str = "dag_workboard_engine",
        reason: str = "Task created",
    ) -> Dict[str, Any]:
        """Add a new task to the DAG, strictly rejecting duplicate dedup_keys across state & history."""
        clean_title = (title or "").strip()
        if len(clean_title) < 5 or len(clean_title) > 200:
            raise ValueError("Task title must be between 5 and 200 characters.")
        clean_dedup = (dedup_key or "").strip()
        if not clean_dedup:
            raise ValueError("dedup_key is required and cannot be empty.")

        if tier not in VALID_TIERS:
            tier = "Tier 2: Directie"
        if assigned_agent not in VALID_AGENTS:
            assigned_agent = "gemini-4-carbon-reports"
        if assigned_model not in VALID_MODELS:
            assigned_model = "gemini-4-carbon"
        if priority not in PRIORITY_ORDER:
            priority = "MEDIUM"

        state = self.load_state()
        known_keys = self._collect_all_dedup_keys(state)
        if clean_dedup.lower() in known_keys:
            raise DuplicateTaskError(f"Duplicate dedup_key rejected: {clean_dedup!r}")

        tasks = state.setdefault("tasks", {})
        deps = list(depends_on or [])
        for dep_id in deps:
            if dep_id not in tasks:
                raise ValueError(f"Unknown dependency task_id: {dep_id!r}")

        tid = task_id or self._generate_task_id(task_type, tasks.keys())
        if not TASK_ID_PATTERN.match(tid):
            raise ValueError(f"Invalid task_id format: {tid!r}")
        if tid in tasks:
            raise DuplicateTaskError(f"Duplicate task_id rejected: {tid!r}")

        all_deps_done = all(tasks[d]["status"] == "DONE" for d in deps)
        initial_status = status or ("READY" if all_deps_done else "BACKLOG")
        if initial_status not in VALID_STATUSES:
            raise ValueError(f"Invalid status: {initial_status!r}")
        if initial_status == "READY" and not all_deps_done:
            raise InvalidTransitionError("Cannot initialize task as READY when dependencies are not DONE.")

        now = utc_now_iso()
        task_obj: Dict[str, Any] = {
            "id": tid,
            "title": clean_title,
            "dedup_key": clean_dedup,
            "task_type": task_type.upper(),
            "target": target,
            "tier": tier,
            "assigned_agent": assigned_agent,
            "assigned_model": assigned_model,
            "status": initial_status,
            "priority": priority,
            "depends_on": deps,
            "subtasks": [],
            "parent_task_id": parent_task_id,
            "created_at": now,
            "started_at": now if initial_status == "IN_PROGRESS" else None,
            "completed_at": now if initial_status == "DONE" else None,
            "output_artifact": output_artifact,
            "findings_count": 0,
            "findings_summary": "",
            "cumulative_knowledge": list(cumulative_knowledge or []),
            "retry_count": 0,
            "deduction_rule": deduction_rule,
            "audit_trail": [
                {
                    "timestamp": now,
                    "actor_model": assigned_model,
                    "previous_status": "BACKLOG",
                    "new_status": initial_status,
                    "reason": reason,
                }
            ],
        }
        tasks[tid] = task_obj

        if parent_task_id and parent_task_id in tasks:
            parent_subs = tasks[parent_task_id].setdefault("subtasks", [])
            if tid not in parent_subs:
                parent_subs.append(tid)

        self.save_state(state)
        self.append_history(
            event_type="TASK_CREATED",
            task_id=tid,
            details={
                "title": clean_title,
                "dedup_key": clean_dedup,
                "status": initial_status,
                "depends_on": deps,
                "parent_task_id": parent_task_id,
            },
            actor=actor,
        )
        return task_obj

    def transition_task(
        self,
        task_id: str,
        new_status: str,
        *,
        actor_model: str = "gemini-4-hydrogen",
        reason: str = "",
        output_artifact: Optional[str] = None,
        findings_count: Optional[int] = None,
        findings_summary: Optional[str] = None,
        knowledge_notes: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Transition a task through the 7-stage FSM with invariant checks and history logging."""
        if new_status not in VALID_STATUSES:
            raise InvalidTransitionError(f"Unknown FSM status: {new_status!r}")

        state = self.load_state()
        tasks = state.get("tasks", {})
        if task_id not in tasks:
            raise KeyError(f"Task not found: {task_id!r}")

        task = tasks[task_id]
        prev_status = task["status"]
        if prev_status == new_status:
            return task

        if new_status not in ALLOWED_TRANSITIONS.get(prev_status, set()):
            raise InvalidTransitionError(
                f"Invalid FSM transition for {task_id}: {prev_status} -> {new_status}"
            )

        if new_status == "READY":
            unmet = [d for d in task.get("depends_on", []) if tasks.get(d, {}).get("status") != "DONE"]
            if unmet:
                raise InvalidTransitionError(
                    f"Cannot transition {task_id} to READY; unmet dependencies: {unmet}"
                )

        now = utc_now_iso()
        task["status"] = new_status
        if new_status == "IN_PROGRESS" and not task.get("started_at"):
            task["started_at"] = now
        if new_status == "DONE":
            task["completed_at"] = now
        if new_status == "BLOCKED":
            task["retry_count"] = int(task.get("retry_count", 0)) + 1

        if output_artifact is not None:
            task["output_artifact"] = output_artifact
        if findings_count is not None:
            task["findings_count"] = int(findings_count)
        if findings_summary is not None:
            task["findings_summary"] = findings_summary

        if knowledge_notes:
            t_know = task.setdefault("cumulative_knowledge", [])
            g_know = state.setdefault("cumulative_knowledge", [])
            for note in knowledge_notes:
                clean_note = str(note).strip()
                if clean_note and clean_note not in t_know:
                    t_know.append(clean_note)
                if clean_note and clean_note not in g_know:
                    g_know.append(clean_note)

        task.setdefault("audit_trail", []).append(
            {
                "timestamp": now,
                "actor_model": actor_model,
                "previous_status": prev_status,
                "new_status": new_status,
                "reason": reason or f"Transitioned {prev_status} -> {new_status}",
            }
        )

        # Promote any BACKLOG tasks whose dependencies are now all DONE
        promoted: List[str] = []
        if new_status == "DONE":
            for other_id, other_task in tasks.items():
                if other_task.get("status") == "BACKLOG":
                    deps = other_task.get("depends_on", [])
                    if all(tasks.get(d, {}).get("status") == "DONE" for d in deps):
                        other_task["status"] = "READY"
                        other_task.setdefault("audit_trail", []).append(
                            {
                                "timestamp": now,
                                "actor_model": actor_model,
                                "previous_status": "BACKLOG",
                                "new_status": "READY",
                                "reason": f"Auto-promoted after {task_id} reached DONE",
                            }
                        )
                        promoted.append(other_id)

        self.save_state(state)
        self.append_history(
            event_type="TASK_TRANSITION",
            task_id=task_id,
            details={
                "dedup_key": task.get("dedup_key"),
                "previous_status": prev_status,
                "new_status": new_status,
                "output_artifact": task.get("output_artifact"),
                "findings_count": task.get("findings_count", 0),
                "findings_summary": task.get("findings_summary", ""),
                "promoted_tasks": promoted,
                "reason": reason,
            },
            actor=actor_model,
        )
        return task

    def get_next_ready_tasks(self) -> List[Dict[str, Any]]:
        """Return READY tasks with all dependencies DONE, sorted by priority then created_at."""
        state = self.load_state()
        tasks = state.get("tasks", {})
        ready: List[Dict[str, Any]] = []
        for task in tasks.values():
            if task.get("status") != "READY":
                continue
            deps = task.get("depends_on", [])
            if all(tasks.get(d, {}).get("status") == "DONE" for d in deps):
                ready.append(task)
        ready.sort(key=lambda t: (PRIORITY_ORDER.get(t.get("priority", "MEDIUM"), 2), t.get("created_at", "")))
        return ready

    def update_heartbeat(self, node_id: Optional[str] = None, watchdog_status: str = "HEALTHY") -> Dict[str, Any]:
        """Update node heartbeat telemetry without resetting tasks."""
        node = node_id or self.node_id
        state = self.load_state()
        telemetry = state.setdefault("nodes_telemetry", {})
        now = utc_now_iso()
        if node == "hetzner_vps":
            telemetry["hetzner_vps_heartbeat"] = now
        else:
            telemetry["local_s26u_heartbeat"] = now
        telemetry["inactivity_watchdog_status"] = watchdog_status
        self.save_state(state)
        return telemetry

    def get_snapshot(self, history_limit: int = 50) -> Dict[str, Any]:
        """Return full live DAG state + recent episodic history + summary counts."""
        state = self.load_state()
        history = self.read_history(limit=history_limit)
        counts: Dict[str, int] = {s: 0 for s in VALID_STATUSES}
        for task in state.get("tasks", {}).values():
            st = task.get("status", "BACKLOG")
            counts[st] = counts.get(st, 0) + 1
        return {
            "workboard_version": state.get("workboard_version"),
            "revision_id": state.get("revision_id"),
            "updated_at": state.get("updated_at"),
            "last_activity_at": state.get("last_activity_at", state.get("updated_at")),
            "active_epic": state.get("active_epic"),
            "concurrency_lease": state.get("concurrency_lease"),
            "nodes_telemetry": state.get("nodes_telemetry"),
            "cumulative_knowledge": state.get("cumulative_knowledge", []),
            "status_counts": counts,
            "tasks": state.get("tasks", {}),
            "recent_history": history,
        }

    def _deterministic_deduction_candidates(self, completed_task: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Deterministic fallback follow-up task synthesis when offline or API unavailable."""
        tid = completed_task["id"]
        ttype = str(completed_task.get("task_type", "RESEARCH")).upper()
        findings = int(completed_task.get("findings_count", 0))
        target = completed_task.get("target") or "orionx.nl"
        candidates: List[Dict[str, Any]] = []

        rule = completed_task.get("deduction_rule")
        if isinstance(rule, dict) and rule.get("spawn_template"):
            cond = rule.get("condition", "always")
            should_spawn = (
                cond == "always"
                or (cond == "on_findings_gt_zero" and findings > 0)
                or (cond == "on_scan_clean" and findings == 0)
                or (cond in {"on_lead_engaged", "on_audit_approved"})
            )
            if should_spawn:
                tpl = rule["spawn_template"]
                candidates.append(
                    {
                        "title": tpl["title_template"],
                        "dedup_key": f"deduced-{tid.lower()}-{rule.get('rule_id', 'rule')}",
                        "task_type": "REMEDIATION" if findings > 0 else "DELIVERABLE",
                        "tier": tpl.get("tier", "Tier 2: Directie"),
                        "assigned_agent": tpl.get("assigned_agent", "gemini-4-argon-blue"),
                        "assigned_model": tpl.get("assigned_model", "gemini-4-argon"),
                        "priority": "HIGH" if findings > 0 else "MEDIUM",
                        "target": target,
                    }
                )

        if not candidates:
            if ttype == "PTAAS":
                candidates.append(
                    {
                        "title": f"GRC compliance mapping for {target} PTaaS output ({tid})",
                        "dedup_key": f"deduced-{tid.lower()}-grc-mapping",
                        "task_type": "GRC",
                        "tier": "Tier 2: Directie",
                        "assigned_agent": "gemini-4-carbon-reports",
                        "assigned_model": "gemini-4-carbon",
                        "priority": "MEDIUM",
                        "target": target,
                    }
                )
            elif ttype == "GRC":
                candidates.append(
                    {
                        "title": f"Publish executive compliance brief for {target} ({tid})",
                        "dedup_key": f"deduced-{tid.lower()}-exec-brief",
                        "task_type": "DELIVERABLE",
                        "tier": "Tier 3: Specialist",
                        "assigned_agent": "deliverables_writer",
                        "assigned_model": "gemini-2.5-flash",
                        "priority": "MEDIUM",
                        "target": target,
                    }
                )
            elif ttype == "OSINT":
                candidates.append(
                    {
                        "title": f"Audit public outreach compliance for {target} leads ({tid})",
                        "dedup_key": f"deduced-{tid.lower()}-outreach-audit",
                        "task_type": "COMPLIANCE",
                        "tier": "Tier 2: Directie",
                        "assigned_agent": "gemini-4-carbon-reports",
                        "assigned_model": "gemini-4-carbon",
                        "priority": "MEDIUM",
                        "target": target,
                    }
                )
        return candidates

    def _deduce_via_interactions_api(
        self,
        completed_task: Dict[str, Any],
        state: Dict[str, Any],
        recent_history: List[Dict[str, Any]],
        max_new_tasks: int,
    ) -> Optional[List[Dict[str, Any]]]:
        """Call Google Gemini Interactions API (v1beta) to deduce non-duplicate follow-up tasks."""
        api_key = _load_gemini_api_key()
        if not api_key:
            return None
        try:
            from google import genai
        except ImportError:
            return None

        existing_dedup_keys = sorted(self._collect_all_dedup_keys(state))
        prompt = json.dumps(
            {
                "instruction": (
                    f"Propose up to {max_new_tasks} concrete, non-duplicate follow-up tasks "
                    "for OrionX CyberAgency based on the completed task, cumulative knowledge, "
                    "and recent history. NEVER reuse any existing dedup_key."
                ),
                "completed_task": {
                    "id": completed_task.get("id"),
                    "title": completed_task.get("title"),
                    "task_type": completed_task.get("task_type"),
                    "target": completed_task.get("target"),
                    "findings_count": completed_task.get("findings_count", 0),
                    "findings_summary": completed_task.get("findings_summary", ""),
                    "output_artifact": completed_task.get("output_artifact"),
                },
                "cumulative_knowledge": state.get("cumulative_knowledge", [])[-15:],
                "recent_history": recent_history[-10:],
                "existing_dedup_keys": existing_dedup_keys[-50:],
                "required_json_schema": [
                    {
                        "title": "string (5-180 chars)",
                        "dedup_key": "unique-lowercase-slug",
                        "task_type": "PTAAS|REMEDIATION|GRC|OSINT|DELIVERABLE|RESEARCH",
                        "tier": "Tier 1: Board|Tier 2: Directie|Tier 3: Specialist",
                        "assigned_agent": "valid CyberAgency agent",
                        "assigned_model": "gemini-4-hydrogen|gemini-4-argon|gemini-4-carbon|gemini-2.5-flash",
                        "priority": "CRITICAL|HIGH|MEDIUM|LOW",
                        "target": "domain or region",
                    }
                ],
            },
            ensure_ascii=False,
        )

        try:
            import threading

            client = genai.Client(api_key=api_key, http_options={"api_version": "v1beta"})
            result = {}
            error = {}

            def _call():
                try:
                    result["value"] = client.interactions.create(
                        model="gemini-4-carbon",
                        input=prompt,
                        system_instruction=(
                            "You are the OrionX CyberAgency Auto-Deduction Architect. "
                            "Respond ONLY with a valid JSON array of follow-up task objects."
                        ),
                    )
                except Exception as exc:
                    error["exc"] = exc

            t = threading.Thread(target=_call, daemon=True)
            t.start()
            t.join(timeout=20.0)
            if t.is_alive() or "exc" in error or "value" not in result:
                return None
            interaction = result["value"]
            raw_text = _extract_interaction_text(interaction).strip()
            if not raw_text:
                return None
            # Strip markdown code fences if present
            if raw_text.startswith("```"):
                raw_text = re.sub(r"^```(?:json)?\s*", "", raw_text)
                raw_text = re.sub(r"\s*```$", "", raw_text)
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict) and "tasks" in parsed:
                parsed = parsed["tasks"]
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, dict)][:max_new_tasks]
        except Exception:
            return None
        return None

    def auto_deduce_next_tasks(
        self,
        completed_task: Dict[str, Any],
        *,
        use_llm: bool = True,
        max_new_tasks: int = 2,
    ) -> List[Dict[str, Any]]:
        """Deduce and register non-duplicate follow-up tasks after a task reaches DONE."""
        state = self.load_state()
        recent_history = self.read_history(limit=15)

        candidates: Optional[List[Dict[str, Any]]] = None
        source = "deterministic_fallback"
        if use_llm:
            candidates = self._deduce_via_interactions_api(completed_task, state, recent_history, max_new_tasks)
            if candidates:
                source = "gemini_interactions_api"

        if not candidates:
            candidates = self._deterministic_deduction_candidates(completed_task)[:max_new_tasks]

        created: List[Dict[str, Any]] = []
        for cand in candidates:
            dedup_key = str(cand.get("dedup_key", "")).strip()
            title = str(cand.get("title", "")).strip()
            if not dedup_key or len(title) < 5:
                continue
            try:
                new_task = self.add_task(
                    title=title[:200],
                    dedup_key=dedup_key,
                    task_type=str(cand.get("task_type", "RESEARCH")),
                    tier=str(cand.get("tier", "Tier 2: Directie")),
                    assigned_agent=str(cand.get("assigned_agent", "gemini-4-carbon-reports")),
                    assigned_model=str(cand.get("assigned_model", "gemini-4-carbon")),
                    priority=str(cand.get("priority", "MEDIUM")),
                    depends_on=[completed_task["id"]],
                    parent_task_id=completed_task["id"],
                    target=cand.get("target") or completed_task.get("target"),
                    actor=f"auto_deduce:{source}",
                    reason=f"Auto-deduced from {completed_task['id']} via {source}",
                )
                created.append(new_task)
            except DuplicateTaskError:
                continue

        if created:
            self.append_history(
                event_type="AUTO_DEDUCTION",
                task_id=completed_task["id"],
                details={
                    "source": source,
                    "spawned_task_ids": [t["id"] for t in created],
                    "dedup_keys": [t["dedup_key"] for t in created],
                },
                actor=f"auto_deduce:{source}",
            )
        return created

    def render_workboard_markdown(self, target_paths: Optional[List[Path | str]] = None) -> str:
        """Render canonical DAG state to Markdown Kanban & write atomically without losing M1-M8."""
        state = self.load_state()
        tasks = state.get("tasks", {})
        telemetry = state.get("nodes_telemetry", {})
        recent_history = self.read_history(limit=15)

        counts: Dict[str, int] = {s: 0 for s in VALID_STATUSES}
        for t in tasks.values():
            st = t.get("status", "BACKLOG")
            counts[st] = counts.get(st, 0) + 1

        milestones = [t for tid, t in tasks.items() if tid.startswith("TASK-M")]
        milestones.sort(key=lambda t: t["id"])

        active_tasks = [t for tid, t in tasks.items() if not tid.startswith("TASK-M")]
        active_tasks.sort(
            key=lambda t: (
                0 if t["status"] in {"IN_PROGRESS", "READY", "REVIEW", "BLOCKED"} else 1,
                PRIORITY_ORDER.get(t.get("priority", "MEDIUM"), 2),
                t.get("created_at", ""),
            )
        )

        lines: List[str] = [
            "# 🛡️ CyberAgency Autonomous Swarm — Live Werkboard (DAG)",
            "",
            f"> **Status:** ⚙️ **ACTIVE / CONTINUOUS AUTONOMOUS MODE** — Revision `{state.get('revision_id')}` | Watchdog: `{telemetry.get('inactivity_watchdog_status', 'HEALTHY')}`  ",
            "> **API Standaard:** `gemini-interaction-api` (Google GenAI Interactions API `v1beta`, Zero Legacy Endpoints)  ",
            "> **Veiligheidsgarantie:** Strict Zero-Deletion Policy (`rclone copy --update -v`) & Tombstone Archival  ",
            f"> **Primary Node:** `{telemetry.get('active_primary_node', 'local_s26u')}` | **Laatste Synchronisatie:** `{state.get('updated_at')}`  ",
            "",
            "---",
            "",
            "## 📊 Swarm Kanban Board (Workboard)",
            "",
            "| 📋 Backlog | ⚙️ In Progress | 🔍 Review | ✅ Done |",
            "| :--- | :--- | :--- | :--- |",
            f"| {counts.get('BACKLOG', 0)} tasks (Ready: {counts.get('READY', 0)}, Blocked: {counts.get('BLOCKED', 0)}) | {counts.get('IN_PROGRESS', 0)} tasks | {counts.get('REVIEW', 0)} tasks | {counts.get('DONE', 0)} tasks (Tombstone: {counts.get('TOMBSTONE', 0)}) |",
            "",
            "> **Cloud Sync Targets:** `Gdrive:cyberagency/WORKBOARD.md/`, `Gdrive:cyberagency/01_DISCOVERY_EN_BENCHMARKS/`, `Gdrive:cyberagency/02_AGENCY_PYRAMID_AGENTS/`",
            "",
            "## 🚀 Mijlpalen Baseline (M1–M8 Preserved)",
            "",
            "| Task ID | Mijlpaal | Status | Artifact | Validatie |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]

        for m in milestones:
            art = m.get("output_artifact") or "-"
            reason = m.get("findings_summary") or "-"
            lines.append(f"| `{m['id']}` | {m['title']} | ✅ **{m['status']}** | `{art}` | {reason} |")

        lines.extend(
            [
                "",
                "## 🧩 Dynamische DAG Taken",
                "",
                "| Task ID | Titel | Status | Prioriteit | Agent | Depends On | Dedup Key | Artifact |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )

        for t in active_tasks:
            deps = ", ".join(t.get("depends_on") or []) or "-"
            art = t.get("output_artifact") or "-"
            lines.append(
                f"| `{t['id']}` | {t['title']} | **{t['status']}** | {t['priority']} | `{t['assigned_agent']}` | `{deps}` | `{t.get('dedup_key', '-')}` | `{art}` |"
            )

        lines.extend(["", "## 🧠 Cumulative Knowledge & Episodic Memory", ""])
        for item in state.get("cumulative_knowledge", [])[-15:]:
            lines.append(f"- {item}")

        if recent_history:
            lines.extend(["", "## 📈 Recente Werkboard Historie (`workboard_history.jsonl`)", ""])
            for h in recent_history[-10:]:
                lines.append(
                    f"- `[{h.get('timestamp')}]` **{h.get('event_type')}** (`{h.get('task_id') or 'SYSTEM'}`) by `{h.get('actor')}`"
                )

        md_text = "\n".join(lines) + "\n"

        if target_paths is not None:
            destinations = [Path(p) for p in target_paths]
        else:
            destinations = [self.workboard_md_path]
            if self.brain_md_path and self.brain_md_path.parent.exists():
                destinations.append(self.brain_md_path)

        for dest in destinations:
            _atomic_write_text(dest, md_text)
        return md_text


def _build_cli_parser() -> "argparse.ArgumentParser":
    import argparse

    parser = argparse.ArgumentParser(
        prog="dag_workboard_engine.py",
        description="Chimera & REA Studio DAG Workboard Engine CLI",
    )
    parser.add_argument(
        "--dir",
        dest="workboard_dir",
        default=None,
        help="Workboard directory containing workboard_state.json (e.g. .workboard/rea-studio-mvp)",
    )
    parser.add_argument(
        "--schema",
        dest="schema_path",
        default=None,
        help="Path to workboard_schema.json (defaults to schema next to engine)",
    )
    parser.add_argument(
        "--docs-md",
        dest="docs_md_path",
        default=None,
        help="Optional additional Markdown mirror path (e.g. docs/WORKBOARD_REA_STUDIO_MVP.md)",
    )
    parser.add_argument(
        "--node-id",
        dest="node_id",
        default="local_s26u",
        choices=["local_s26u", "hetzner_vps"],
        help="Active node identifier",
    )

    sub = parser.add_subparsers(dest="command")

    p_status = sub.add_parser("status", help="Show workboard JSON status snapshot")
    p_status.add_argument("--history-limit", type=int, default=5)

    sub.add_parser("next", help="List READY tasks with all dependencies satisfied")

    p_add = sub.add_parser("add", help="Add a new DAG task")
    p_add.add_argument("--title", required=True)
    p_add.add_argument("--dedup-key", required=True)
    p_add.add_argument("--task-id", default=None)
    p_add.add_argument("--type", dest="task_type", default="EXECUTION")
    p_add.add_argument("--priority", default="HIGH", choices=list(PRIORITY_ORDER.keys()))
    p_add.add_argument("--agent", default="builder")
    p_add.add_argument("--model", default="hermes-role")
    p_add.add_argument("--depends-on", nargs="*", default=[])
    p_add.add_argument("--artifact", default=None)
    p_add.add_argument("--target", default=None)
    p_add.add_argument("--actor", default="hermes-orchestrator")
    p_add.add_argument("--reason", default="CLI task creation")

    p_claim = sub.add_parser("claim", help="Claim a READY task (READY -> IN_PROGRESS)")
    p_claim.add_argument("task_id")
    p_claim.add_argument("--actor", default="hermes-orchestrator")
    p_claim.add_argument("--reason", default="Claimed via CLI")

    p_trans = sub.add_parser("transition", help="Transition a task to a new FSM status")
    p_trans.add_argument("task_id")
    p_trans.add_argument("new_status", choices=sorted(VALID_STATUSES))
    p_trans.add_argument("--actor", default="hermes-orchestrator")
    p_trans.add_argument("--reason", default="")
    p_trans.add_argument("--artifact", default=None)
    p_trans.add_argument("--findings-count", type=int, default=None)
    p_trans.add_argument("--findings-summary", default=None)
    p_trans.add_argument("--knowledge", action="append", default=[])

    p_render = sub.add_parser("render", help="Render workboard Markdown mirror(s)")
    p_render.add_argument("--out", action="append", default=[])

    p_hb = sub.add_parser("heartbeat", help="Update node heartbeat telemetry")
    p_hb.add_argument("--watchdog-status", default="HEALTHY")

    return parser


def _engine_from_cli_args(args: Any) -> Tuple[DAGWorkboardEngine, List[Path]]:
    schema_p = Path(args.schema_path) if args.schema_path else Path(__file__).with_name("workboard_schema.json")
    if args.workboard_dir:
        wb_dir = Path(args.workboard_dir).resolve()
        render_targets = [wb_dir / "workboard_render.md"]
        if args.docs_md_path:
            render_targets.append(Path(args.docs_md_path).resolve())
        engine = DAGWorkboardEngine(
            state_path=wb_dir / "workboard_state.json",
            history_path=wb_dir / "workboard_history.jsonl",
            schema_path=schema_p,
            lock_path=wb_dir / "WORKBOARD.lock",
            workboard_md_path=render_targets[0],
            brain_md_path=None,
            node_id=args.node_id,
            seed_if_missing=False,
        )
        return engine, render_targets

    # Default when --dir is omitted: prefer repo-local .workboard/rea-studio-mvp if present.
    repo_wb = Path(__file__).resolve().parents[2] / ".workboard" / "rea-studio-mvp"
    if (repo_wb / "workboard_state.json").is_file():
        render_targets = [repo_wb / "workboard_render.md"]
        if args.docs_md_path:
            render_targets.append(Path(args.docs_md_path).resolve())
        engine = DAGWorkboardEngine(
            state_path=repo_wb / "workboard_state.json",
            history_path=repo_wb / "workboard_history.jsonl",
            schema_path=schema_p,
            lock_path=repo_wb / "WORKBOARD.lock",
            workboard_md_path=render_targets[0],
            brain_md_path=None,
            node_id=args.node_id,
            seed_if_missing=False,
        )
        return engine, render_targets

    engine = DAGWorkboardEngine(schema_path=schema_p, node_id=args.node_id)
    render_targets = [engine.workboard_md_path]
    if args.docs_md_path:
        render_targets.append(Path(args.docs_md_path).resolve())
    return engine, render_targets


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    engine, render_targets = _engine_from_cli_args(args)
    cmd = args.command or "status"

    if cmd == "status":
        snap = engine.get_snapshot(history_limit=getattr(args, "history_limit", 5))
        tasks = snap["tasks"]
        out = {
            "active_epic": snap["active_epic"],
            "revision_id": snap["revision_id"],
            "updated_at": snap["updated_at"],
            "status_counts": snap["status_counts"],
            "tasks_total": len(tasks),
            "ready_tasks": [t["id"] for t in engine.get_next_ready_tasks()],
            "in_progress_tasks": [tid for tid, t in tasks.items() if t.get("status") == "IN_PROGRESS"],
            "review_tasks": [tid for tid, t in tasks.items() if t.get("status") == "REVIEW"],
            "blocked_tasks": [tid for tid, t in tasks.items() if t.get("status") == "BLOCKED"],
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if cmd == "next":
        ready = engine.get_next_ready_tasks()
        print(
            json.dumps(
                [
                    {
                        "id": t["id"],
                        "title": t["title"],
                        "priority": t["priority"],
                        "assigned_agent": t["assigned_agent"],
                        "output_artifact": t.get("output_artifact"),
                        "depends_on": t.get("depends_on", []),
                    }
                    for t in ready
                ],
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    if cmd == "add":
        with engine.lease_lock():
            task = engine.add_task(
                title=args.title,
                dedup_key=args.dedup_key,
                task_id=args.task_id,
                task_type=args.task_type,
                assigned_agent=args.agent,
                assigned_model=args.model,
                priority=args.priority,
                depends_on=args.depends_on,
                output_artifact=args.artifact,
                target=args.target,
                actor=args.actor,
                reason=args.reason,
            )
            engine.render_workboard_markdown(render_targets)
        print(json.dumps(task, indent=2, ensure_ascii=False))
        return 0

    if cmd == "claim":
        with engine.lease_lock():
            task = engine.transition_task(
                args.task_id,
                "IN_PROGRESS",
                actor_model=args.actor,
                reason=args.reason,
            )
            engine.render_workboard_markdown(render_targets)
        print(json.dumps(task, indent=2, ensure_ascii=False))
        return 0

    if cmd == "transition":
        with engine.lease_lock():
            task = engine.transition_task(
                args.task_id,
                args.new_status,
                actor_model=args.actor,
                reason=args.reason,
                output_artifact=args.artifact,
                findings_count=args.findings_count,
                findings_summary=args.findings_summary,
                knowledge_notes=args.knowledge or None,
            )
            engine.render_workboard_markdown(render_targets)
        print(json.dumps(task, indent=2, ensure_ascii=False))
        return 0

    if cmd == "render":
        extra = [Path(p).resolve() for p in (args.out or [])]
        targets = list(dict.fromkeys(render_targets + extra))
        engine.render_workboard_markdown(targets)
        print(json.dumps({"rendered": [str(p) for p in targets]}, indent=2, ensure_ascii=False))
        return 0

    if cmd == "heartbeat":
        tel = engine.update_heartbeat(node_id=args.node_id, watchdog_status=args.watchdog_status)
        print(json.dumps(tel, indent=2, ensure_ascii=False))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
