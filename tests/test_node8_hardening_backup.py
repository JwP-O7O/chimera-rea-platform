"""Automated NODE-8 tests: Nginx snippet, scan_wrapper .env 0600 audit, and GPG encrypted backup."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCAN_WRAPPER = REPO_ROOT / "apps" / "rea-studio" / "security" / "scan_wrapper.sh"
NGINX_CONF = REPO_ROOT / "deploy" / "nginx" / "studio.orionx.nl.conf"
SNIPPET_CONF = REPO_ROOT / "deploy" / "nginx" / "snippets" / "rea-studio-security-headers.conf"
BACKUP_SCRIPT = REPO_ROOT / "deploy" / "ops" / "encrypted_config_backup.py"


def _load_backup_module() -> Any:
    spec = importlib.util.spec_from_file_location("node8_encrypted_config_backup", BACKUP_SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["node8_encrypted_config_backup"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_nginx_security_headers_snippet_contains_all_headers() -> None:
    assert SNIPPET_CONF.is_file()
    text = SNIPPET_CONF.read_text(encoding="utf-8")
    for header in (
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "X-XSS-Protection",
        "Referrer-Policy",
        "Permissions-Policy",
        "Content-Security-Policy",
    ):
        assert header in text
        assert "always;" in text


def test_scan_wrapper_runtime_env_perms_ok_and_insecure_alert(tmp_path: Path) -> None:
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    # Happy path: 0600 .env
    rt_ok = tmp_path / "rt_ok"
    rt_ok.mkdir()
    env_ok = rt_ok / ".env"
    env_ok.write_text("APP_ENV=production\n", encoding="utf-8")
    os.chmod(env_ok, 0o600)

    out_ok = tmp_path / "out_ok"
    p_ok = subprocess.run(
        [
            str(SCAN_WRAPPER),
            "--offline",
            "--output-dir",
            str(out_ok),
            "--nginx-conf",
            str(NGINX_CONF),
            "--runtime-env-dir",
            str(rt_ok),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert p_ok.returncode == 0, p_ok.stderr
    d_ok = json.loads((out_ok / f"{today}.json").read_text(encoding="utf-8"))
    assert d_ok["checks"]["runtime_env_perms"]["status"] == "ok"
    assert d_ok["checks"]["runtime_env_perms"]["insecure_files"] == []
    assert d_ok["overall_status"] == "ok"

    # Negative path: 0644 .env raises warn alert
    rt_bad = tmp_path / "rt_bad"
    rt_bad.mkdir()
    env_bad = rt_bad / ".env"
    env_bad.write_text("APP_ENV=production\n", encoding="utf-8")
    os.chmod(env_bad, 0o644)

    out_bad = tmp_path / "out_bad"
    p_bad = subprocess.run(
        [
            str(SCAN_WRAPPER),
            "--offline",
            "--output-dir",
            str(out_bad),
            "--nginx-conf",
            str(NGINX_CONF),
            "--runtime-env-dir",
            str(rt_bad),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert p_bad.returncode == 0, p_bad.stderr
    d_bad = json.loads((out_bad / f"{today}.json").read_text(encoding="utf-8"))
    assert d_bad["checks"]["runtime_env_perms"]["status"] == "warn"
    assert len(d_bad["checks"]["runtime_env_perms"]["insecure_files"]) == 1
    assert d_bad["overall_status"] == "warn"
    assert any(a["code"] == "runtime_env_insecure_permissions" for a in d_bad["alerts"])


def test_encrypted_config_backup_excludes_keys_and_verifies_gpg_roundtrip(tmp_path: Path) -> None:
    mod = _load_backup_module()
    src = tmp_path / "etc_sample"
    src.mkdir()
    (src / "sshd_config").write_text("PasswordAuthentication no\n", encoding="utf-8")
    (src / "ssh_host_ed25519_key").write_text("dummy_host_material\n", encoding="utf-8")
    (src / "server.pem").write_text("dummy_pem\n", encoding="utf-8")
    (src / ".env").write_text("SECRET=1\n", encoding="utf-8")

    collected = mod.collect_backup_files([src])
    names = [p.name for p in collected]
    assert names == ["sshd_config"]

    dry = mod.run_backup(
        targets=[src],
        output_dir=tmp_path / "out",
        passphrase_file=tmp_path / "pass.txt",
        rclone_dest="",
        dry_run=True,
    )
    assert dry["ok"] is True
    assert dry["mode"] == "dry_run"
    assert dry["files_count"] == 1

    if shutil.which("gpg"):
        applied = mod.run_backup(
            targets=[src],
            output_dir=tmp_path / "out_apply",
            passphrase_file=tmp_path / "pass_apply.txt",
            rclone_dest="",
            dry_run=False,
            date_tag="2026-11-29",
        )
        assert applied["ok"] is True
        assert applied["roundtrip_verified"] is True
        assert Path(applied["archive_path"]).is_file()
        assert (Path(applied["archive_path"]).stat().st_mode & 0o777) == 0o600
        assert Path(applied["manifest_path"]).is_file()
        assert applied["archive_sha256"] in Path(applied["manifest_path"]).read_text(encoding="utf-8")
