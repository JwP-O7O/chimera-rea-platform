"""NODE-5 Security Integration tests (Spoor B scanner wrapper & audit report)."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCAN_WRAPPER = REPO_ROOT / "apps" / "rea-studio" / "security" / "scan_wrapper.sh"
NGINX_CONF = REPO_ROOT / "deploy" / "nginx" / "studio.orionx.nl.conf"
AUDIT_REPORT = REPO_ROOT / "docs" / "security_audit_report.md"

REQUIRED_HEADERS = [
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Strict-Transport-Security",
    "Permissions-Policy",
    "Content-Security-Policy",
]
REQUIRED_BLOCKED_PATHS = ["/docs", "/openapi.json", "/redoc"]

# Build secret-detection patterns dynamically so the test file itself never
# contains literal secret-like markers.
FORBIDDEN_SECRET_PATTERNS = [
    re.compile("".join(["sk", "_live_", r"[0-9A-Za-z]+"])),
    re.compile("".join(["whsec", "_live_", r"[0-9A-Za-z]+"])),
    re.compile("".join(["AI", "za", r"[0-9A-Za-z_-]{20,}"])),
    re.compile("".join(["gh", "p_", r"[0-9A-Za-z]{20,}"])),
    re.compile("".join(["BEG", "IN ", r"[A-Z ]*", "PRI", "VATE KEY"])),
]


def _today_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")


def test_scan_wrapper_exists_and_is_executable() -> None:
    assert SCAN_WRAPPER.is_file(), f"Missing scanner wrapper: {SCAN_WRAPPER}"
    assert os.access(SCAN_WRAPPER, os.X_OK), f"Scanner wrapper is not executable: {SCAN_WRAPPER}"


def test_scan_wrapper_offline_happy_path(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            str(SCAN_WRAPPER),
            "--offline",
            "--output-dir",
            str(tmp_path),
            "--domain",
            "studio.orionx.nl",
            "--nginx-conf",
            str(NGINX_CONF),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}"

    report_file = tmp_path / f"{_today_utc()}.json"
    assert report_file.is_file(), f"Expected nightly report at {report_file}"

    data = json.loads(report_file.read_text(encoding="utf-8"))
    for key in (
        "schema_version",
        "generated_at",
        "domain",
        "mode",
        "overall_status",
        "checks",
        "alerts",
    ):
        assert key in data, f"Missing expected top-level key: {key}"

    assert data["domain"] == "studio.orionx.nl"
    assert data["mode"] == "offline"
    assert data["overall_status"] == "ok"
    assert data["alerts"] == []

    checks = data["checks"]
    for check_name in ("tls_cert", "nginx_headers", "container_cve", "host_posture"):
        assert check_name in checks, f"Missing check section: {check_name}"

    assert checks["tls_cert"]["status"] == "skipped"
    assert checks["container_cve"]["status"] == "skipped"
    assert checks["host_posture"]["status"] == "skipped"

    nginx_check = checks["nginx_headers"]
    assert nginx_check["status"] == "ok"
    assert nginx_check["missing_headers"] == []
    assert nginx_check["missing_blocked_paths"] == []
    for hdr in REQUIRED_HEADERS:
        assert nginx_check["headers_found"].get(hdr) is True, f"Header not detected: {hdr}"
    for path in REQUIRED_BLOCKED_PATHS:
        assert nginx_check["blocked_docs_paths"].get(path) is True, f"Docs 404 block not detected: {path}"


def test_scan_wrapper_negative_missing_hsts(tmp_path: Path) -> None:
    stripped_conf = tmp_path / "stripped_hsts.conf"
    original = NGINX_CONF.read_text(encoding="utf-8")
    stripped = "\n".join(
        line for line in original.splitlines() if "Strict-Transport-Security" not in line
    )
    stripped_conf.write_text(stripped, encoding="utf-8")

    out_dir = tmp_path / "reports"
    proc = subprocess.run(
        [
            str(SCAN_WRAPPER),
            "--offline",
            "--output-dir",
            str(out_dir),
            "--nginx-conf",
            str(stripped_conf),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}"

    data = json.loads((out_dir / f"{_today_utc()}.json").read_text(encoding="utf-8"))
    assert data["overall_status"] in {"warn", "fail"}
    assert data["checks"]["nginx_headers"]["status"] in {"warn", "fail"}
    assert "Strict-Transport-Security" in data["checks"]["nginx_headers"]["missing_headers"]
    assert len(data["alerts"]) >= 1
    assert any("Strict-Transport-Security" in a["message"] for a in data["alerts"])


def test_scan_wrapper_negative_missing_docs_404(tmp_path: Path) -> None:
    stripped_conf = tmp_path / "stripped_docs.conf"
    original = NGINX_CONF.read_text(encoding="utf-8")
    stripped = re.sub(
        r"location\s+~\s+\^/\(docs\|openapi\\\.json\|redoc\)\(/\|\$\)\s*\{[^}]*\}",
        "# docs 404 block removed for negative test",
        original,
        flags=re.DOTALL,
    )
    assert stripped != original, "Failed to strip docs 404 block from fixture"
    stripped_conf.write_text(stripped, encoding="utf-8")

    out_dir = tmp_path / "reports"
    proc = subprocess.run(
        [
            str(SCAN_WRAPPER),
            "--offline",
            "--output-dir",
            str(out_dir),
            "--nginx-conf",
            str(stripped_conf),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}"

    data = json.loads((out_dir / f"{_today_utc()}.json").read_text(encoding="utf-8"))
    assert data["overall_status"] in {"warn", "fail"}
    assert data["checks"]["nginx_headers"]["status"] in {"warn", "fail"}
    assert "/docs" in data["checks"]["nginx_headers"]["missing_blocked_paths"]
    assert len(data["alerts"]) >= 1
    assert any("/docs" in a["message"] for a in data["alerts"])


def test_scan_wrapper_watchdog_summary_is_parseable(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            str(SCAN_WRAPPER),
            "--offline",
            "--output-dir",
            str(tmp_path),
            "--nginx-conf",
            str(NGINX_CONF),
            "--watchdog-summary",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    lines = [line for line in proc.stdout.strip().splitlines() if line.strip()]
    assert len(lines) == 1, f"Expected single-line watchdog summary, got: {proc.stdout!r}"

    summary = json.loads(lines[0])
    assert summary["action"] == "security_scan"
    assert summary["domain"] == "studio.orionx.nl"
    assert summary["overall_status"] == "ok"
    assert summary["healthy"] is True
    assert summary["alerts_count"] == 0
    assert Path(summary["report_path"]).is_file()


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl binary not installed")
def test_scan_wrapper_tls_expiry_alert_under_14_days(tmp_path: Path) -> None:
    cert_file = tmp_path / "short_lived.pem"
    key_file = tmp_path / "short_lived.key"
    gen = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_file),
            "-out",
            str(cert_file),
            "-days",
            "5",
            "-subj",
            "/CN=studio.orionx.nl",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert gen.returncode == 0, f"openssl cert generation failed: {gen.stderr}"

    out_dir = tmp_path / "reports"
    proc = subprocess.run(
        [
            str(SCAN_WRAPPER),
            "--offline",
            "--output-dir",
            str(out_dir),
            "--nginx-conf",
            str(NGINX_CONF),
            "--cert-path",
            str(cert_file),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}"

    data = json.loads((out_dir / f"{_today_utc()}.json").read_text(encoding="utf-8"))
    assert data["checks"]["tls_cert"]["status"] == "warn"
    assert data["checks"]["tls_cert"]["days_remaining"] < 14
    assert data["overall_status"] == "warn"
    assert any(a["code"] == "tls_cert_expiring_soon" for a in data["alerts"])


def test_security_audit_report_preserves_hard_rules_and_has_no_secrets() -> None:
    assert AUDIT_REPORT.is_file(), f"Missing audit report: {AUDIT_REPORT}"
    content = AUDIT_REPORT.read_text(encoding="utf-8")

    # Verify all 5 binding hard rules from JwP are preserved verbatim
    verbatim_hard_rules = [
        "1. **GEEN wijzigingen** aan `/etc/ssh/sshd_config`, `/etc/sudoers` of UFW —",
        "2. **GEEN automatische chmod/chown** op world-writable files of SUID-binaries —",
        "3. **Stap GCM-keyring vervalt** — headless VPS, geen desktop-keyring van toepassing.",
        "4. **Wel uitvoeren**: `unattended-upgrades` + `fail2ban` actief met sshd-jail;",
        "5. **Dubbele processen read-only onderzoeken** zonder iets te killen.",
    ]
    for rule in verbatim_hard_rules:
        assert rule in content, f"Hard rule missing or altered in security_audit_report.md: {rule}"

    # Verify key 2026-11-28 hardening updates and sections are present
    expected_markers = [
        "/etc/fail2ban/jail.local",
        "bantime = 1h",
        "findtime = 10m",
        "maxretry = 3",
        "mode = aggressive",
        "auditd",
        "10 geladen regels",
        "zerotier-one",
        "9993",
        "hae_command_center",
        "8899",
        "unified_agency",
        "8000",
        "content-agency",
        "8008",
        "ollama",
        "11434",
        "orionx-autonomous-loop.timer",
        "certbot.timer",
        "apt-daily*",
        "apps/rea-studio/security/scan_wrapper.sh",
        "Voorgestelde vervolgstappen (wacht op akkoord)",
        "/ws/telemetry",
        "chmod 0600",
        "journald",
        "send_redirects=0",
    ]
    for marker in expected_markers:
        assert marker in content, f"Expected audit report detail missing: {marker}"

    # Verify zero leaked secrets across the audit report and scanner script
    for target_file in (AUDIT_REPORT, SCAN_WRAPPER):
        text = target_file.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert pat.search(text) is None, f"Potential secret pattern matched in {target_file}: {pat.pattern}"
