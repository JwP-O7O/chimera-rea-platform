"""Automated NODE-9 tests: Watchdog --env-file healing, Spoor B nightly attestation runner, and systemd timers."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import subprocess
import sys
import urllib.error
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
WATCHDOG_PATH = REPO_ROOT / "deploy" / "ops" / "watchdog_template.py"
RUNNER_PATH = REPO_ROOT / "deploy" / "ops" / "nightly_attestation_runner.py"
NGINX_CONF = REPO_ROOT / "deploy" / "nginx" / "studio.orionx.nl.conf"
SYSTEMD_DIR = REPO_ROOT / "deploy" / "systemd"


def _load(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_watchdog_env_file_heal_command_and_default_backward_compat() -> None:
    mod = _load(WATCHDOG_PATH, "node9_watchdog_mod")

    class _OkResp:
        status = 200
        def read(self) -> bytes:
            return b'{"status":"ok"}'
        def __enter__(self) -> "_OkResp":
            return self
        def __exit__(self, *args: Any) -> None:
            return None

    cmds: list[list[str]] = []

    def _runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    responses = iter([urllib.error.URLError("down"), _OkResp()])

    def _opener(req: Any, timeout: float = 5.0) -> Any:
        nxt = next(responses)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    res = mod.run_check_cycle(
        "https://studio.orionx.nl/health",
        dry_run=False,
        compose_file="deploy/docker-compose.yml",
        env_file="/root/orionx/runtime/rea-studio/.env",
        restart_wait=0.0,
        opener=_opener,
        runner=_runner,
        webhook_url="",
        telegram_token="",
        telegram_chat_id="",
    )
    assert res["healthy"] is True
    assert res["action"] == "restarted"
    assert cmds == [
        [
            "docker",
            "compose",
            "--env-file",
            "/root/orionx/runtime/rea-studio/.env",
            "-f",
            "deploy/docker-compose.yml",
            "up",
            "-d",
            "rea-studio",
        ]
    ]


def test_nightly_attestation_runner_offline_happy_and_alert_path(tmp_path: Path) -> None:
    mod = _load(RUNNER_PATH, "node9_nightly_runner_mod")
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    # Happy path
    emitted: list[dict[str, Any]] = []
    out_ok = tmp_path / "nightly_ok"
    res_ok = mod.run_attestation(
        output_dir=out_ok,
        domain="studio.orionx.nl",
        nginx_conf=str(NGINX_CONF),
        offline=True,
        sync_drive=False,
        alert_emitter=lambda ev, **kw: (emitted.append(ev) or ["log"]),
    )
    assert res_ok["ok"] is True
    assert res_ok["overall_status"] == "ok"
    assert res_ok["alerts_count"] == 0
    assert emitted == []
    assert Path(res_ok["json_report"]).is_file()
    md_path = Path(res_ok["markdown_report"])
    assert md_path.is_file()
    md_text = md_path.read_text(encoding="utf-8")
    assert "REA Studio Daily Security Self-Attestation" in md_text
    assert f"{today}.json" in md_text

    # Alert path: stripped HSTS triggers alert_emitter
    bad_conf = tmp_path / "no_hsts.conf"
    bad_conf.write_text(
        "\n".join(
            ln for ln in NGINX_CONF.read_text(encoding="utf-8").splitlines()
            if "Strict-Transport-Security" not in ln
        ),
        encoding="utf-8",
    )
    out_warn = tmp_path / "nightly_warn"
    res_warn = mod.run_attestation(
        output_dir=out_warn,
        domain="studio.orionx.nl",
        nginx_conf=str(bad_conf),
        offline=True,
        sync_drive=False,
        alert_emitter=lambda ev, **kw: (emitted.append(ev) or ["log"]),
    )
    assert res_warn["ok"] is False
    assert res_warn["overall_status"] in ("warn", "fail")
    assert res_warn["alerts_count"] >= 1
    assert len(emitted) == 1
    assert emitted[0]["action"] == "nightly_security_attestation"


def test_systemd_unit_and_timer_templates_valid() -> None:
    expected = [
        "rea-studio-watchdog.service",
        "rea-studio-watchdog.timer",
        "rea-studio-nightly-scan.service",
        "rea-studio-nightly-scan.timer",
    ]
    for filename in expected:
        p = SYSTEMD_DIR / filename
        assert p.is_file(), f"Missing systemd unit: {p}"
        text = p.read_text(encoding="utf-8")
        assert "[Unit]" in text
        if filename.endswith(".service"):
            assert "[Service]" in text
            assert "Type=oneshot" in text
            assert "ExecStart=" in text
        else:
            assert "[Timer]" in text
            assert "Persistent=true" in text
            assert "[Install]" in text
