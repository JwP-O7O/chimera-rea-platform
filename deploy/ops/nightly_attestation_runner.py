#!/usr/bin/env python3
"""Spoor B Nightly Security Attestation Runner for REA Studio (NODE-9).

Orchestrates apps/rea-studio/security/scan_wrapper.sh, renders a CyberAgency-format
executive Markdown attestation report alongside YYYY-MM-DD.json, forwards non-OK
alerts through deploy/ops/watchdog_template.py, and mirrors reports via additive
zero-deletion rclone copy --update to Google Drive.
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCAN_WRAPPER = REPO_ROOT / "apps" / "rea-studio" / "security" / "scan_wrapper.sh"
DEFAULT_OUTPUT_DIR = "/root/orionx/runtime/rea-studio/reports/nightly"
DEFAULT_NGINX_CONF = "/etc/nginx/sites-enabled/studio.orionx.nl"
DEFAULT_IMAGE = "chimera/rea-studio:mvp"
DEFAULT_RCLONE_DEST = "Gdrive:cyberagency/04_CLIENT_PORTAL_EN_REPORTS/rea_studio_nightly/"


def _load_watchdog_emit() -> Callable[..., list[str]]:
    wd_path = Path(__file__).resolve().parent / "watchdog_template.py"
    spec = importlib.util.spec_from_file_location("_rea_nightly_watchdog", wd_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load watchdog_template.py from {wd_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.emit_alert


def render_attestation_markdown(report: dict[str, Any], *, json_filename: str) -> str:
    """Render CyberAgency-format daily self-attestation Markdown from scan JSON."""
    domain = report.get("domain", "studio.orionx.nl")
    generated_at = report.get("generated_at", "")
    mode = report.get("mode", "live")
    overall = str(report.get("overall_status", "unknown")).upper()
    checks = report.get("checks") or {}
    alerts = report.get("alerts") or []

    tls = checks.get("tls_cert") or {}
    nginx = checks.get("nginx_headers") or {}
    cve = checks.get("container_cve") or {}
    host = checks.get("host_posture") or {}
    env_perms = checks.get("runtime_env_perms") or {}

    tls_detail = (
        f"days_remaining={tls.get('days_remaining')}, not_after={tls.get('not_after')}"
        if tls.get("days_remaining") is not None
        else str(tls.get("reason") or tls.get("status") or "n/a")
    )
    nginx_detail = (
        f"missing_headers={len(nginx.get('missing_headers') or [])}, "
        f"missing_blocked_docs={len(nginx.get('missing_blocked_paths') or [])}"
    )
    cve_detail = str(cve.get("reason") or cve.get("scanner") or cve.get("status") or "n/a")
    host_comps = host.get("components") or {}
    host_detail = ", ".join(
        f"{k}={v.get('status')}({v.get('detail')})" for k, v in sorted(host_comps.items())
    ) or str(host.get("reason") or "n/a")
    env_detail = (
        f"checked={len(env_perms.get('checked_files') or [])}, "
        f"insecure={len(env_perms.get('insecure_files') or [])}"
        if env_perms.get("checked_files") is not None
        else str(env_perms.get("reason") or "n/a")
    )

    lines = [
        f"# REA Studio Daily Security Self-Attestation — {domain}",
        "",
        f"- **Generated (UTC):** `{generated_at}`",
        f"- **Execution Mode:** `{mode}`",
        f"- **Overall Posture:** **{overall}**",
        f"- **Alerts Count:** `{len(alerts)}`",
        f"- **Source JSON Artifact:** `{json_filename}`",
        "",
        "## Verification Summary",
        "",
        "| Control Domain | Status | Evidence Summary |",
        "|---|---|---|",
        f"| TLS Certificate (`tls_cert`) | `{tls.get('status', 'unknown')}` | {tls_detail} |",
        f"| Nginx Headers & Docs Gate (`nginx_headers`) | `{nginx.get('status', 'unknown')}` | {nginx_detail} |",
        f"| Container CVE Snapshot (`container_cve`) | `{cve.get('status', 'unknown')}` | {cve_detail} |",
        f"| Host Posture (`host_posture`) | `{host.get('status', 'unknown')}` | {host_detail} |",
        f"| Runtime `.env` 0600 Audit (`runtime_env_perms`) | `{env_perms.get('status', 'skipped')}` | {env_detail} |",
        "",
        "## Alerts",
        "",
    ]
    if not alerts:
        lines.append("- None. All active security controls passed without findings.")
    else:
        for alert in alerts:
            lines.append(
                f"- **[{str(alert.get('severity', 'warn')).upper()}]** "
                f"`{alert.get('code', 'alert')}` ({alert.get('check', 'scan')}): {alert.get('message', '')}"
            )
    lines.append("")
    return "\n".join(lines)


def run_attestation(
    *,
    output_dir: str | Path = DEFAULT_OUTPUT_DIR,
    domain: str = "studio.orionx.nl",
    nginx_conf: str = DEFAULT_NGINX_CONF,
    image: str = DEFAULT_IMAGE,
    runtime_env_dir: str = "",
    offline: bool = False,
    sync_drive: bool = False,
    rclone_dest: str = DEFAULT_RCLONE_DEST,
    scan_wrapper: str | Path = DEFAULT_SCAN_WRAPPER,
    runner: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    alert_emitter: Callable[..., list[str]] | None = None,
) -> dict[str, Any]:
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    exec_fn = runner or subprocess.run

    cmd = [
        "bash",
        str(scan_wrapper),
        "--output-dir",
        str(out_dir),
        "--domain",
        domain,
        "--nginx-conf",
        nginx_conf,
        "--image",
        image,
        "--watchdog-summary",
    ]
    if runtime_env_dir:
        cmd.extend(["--runtime-env-dir", runtime_env_dir])
    if offline:
        cmd.append("--offline")

    proc = exec_fn(cmd, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"scan_wrapper.sh failed (rc={proc.returncode}): {proc.stderr.strip()}")

    summary_lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    summary = json.loads(summary_lines[-1]) if summary_lines else {}
    today_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    json_path = Path(summary.get("report_path") or (out_dir / f"{today_str}.json"))
    report = json.loads(json_path.read_text(encoding="utf-8"))

    md_path = out_dir / f"{json_path.stem}_ATTESTATION.md"
    md_content = render_attestation_markdown(report, json_filename=json_path.name)
    md_path.write_text(md_content, encoding="utf-8")

    alert_channels: list[str] = []
    if report.get("overall_status") != "ok" or (report.get("alerts") or []):
        emitter = alert_emitter or _load_watchdog_emit()
        alert_channels = emitter(
            {
                "action": "nightly_security_attestation",
                "domain": domain,
                "overall_status": report.get("overall_status"),
                "alerts_count": len(report.get("alerts") or []),
                "url": f"https://{domain}/health",
                "error": (report.get("alerts") or [{}])[0].get("message") or "security_alert",
            },
            webhook_url=os.environ.get("REA_WATCHDOG_WEBHOOK_URL", ""),
            telegram_token=os.environ.get("TELEGRAM_BOT_TOKEN", ""),
            telegram_chat_id=os.environ.get("TELEGRAM_CHAT_ID", ""),
        )

    sync_status = "skipped"
    if sync_drive and rclone_dest:
        rclone_bin = shutil.which("rclone")
        if not rclone_bin:
            sync_status = "skipped_no_rclone"
        else:
            up_proc = exec_fn(
                [
                    rclone_bin,
                    "copy",
                    str(out_dir),
                    rclone_dest,
                    "--include",
                    json_path.name,
                    "--include",
                    md_path.name,
                    "--no-traverse",
                    "--update",
                    "--timeout",
                    "30s",
                    "--contimeout",
                    "15s",
                ],
                capture_output=True,
                text=True,
                timeout=180,
            )
            if up_proc.returncode != 0:
                raise RuntimeError(f"rclone copy failed (rc={up_proc.returncode}): {up_proc.stderr.strip()}")
            sync_status = "synced_ok"

    return {
        "ok": report.get("overall_status") == "ok",
        "overall_status": report.get("overall_status"),
        "alerts_count": len(report.get("alerts") or []),
        "json_report": str(json_path),
        "markdown_report": str(md_path),
        "alert_channels": alert_channels,
        "drive_sync": sync_status,
        "rclone_dest": rclone_dest if sync_drive else "",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REA Studio Spoor B nightly security attestation runner.")
    parser.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--domain", default="studio.orionx.nl")
    parser.add_argument("--nginx-conf", default=DEFAULT_NGINX_CONF)
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument("--runtime-env-dir", default="")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--sync-drive", action="store_true")
    parser.add_argument("--rclone-dest", default=DEFAULT_RCLONE_DEST)
    args = parser.parse_args(argv)
    res = run_attestation(
        output_dir=args.output_dir,
        domain=args.domain,
        nginx_conf=args.nginx_conf,
        image=args.image,
        runtime_env_dir=args.runtime_env_dir,
        offline=args.offline,
        sync_drive=args.sync_drive,
        rclone_dest=args.rclone_dest,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["overall_status"] in ("ok", "warn") else 1


if __name__ == "__main__":
    sys.exit(main())
