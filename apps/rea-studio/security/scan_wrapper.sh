#!/usr/bin/env bash
# Spoor B — Cyberagency-securityintegratie nightly scan wrapper for REA Studio.
# Read-only security audit: TLS certificate expiry, Nginx security headers & docs
# blocking, container CVE snapshot (trivy/docker), and host security posture.
# Never mutates live VPS configs, firewall rules, services, or containers.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

OUTPUT_DIR="reports/nightly"
DOMAIN="studio.orionx.nl"
NGINX_CONF=""
IMAGE="chimera/rea-studio:mvp"
RUNTIME_ENV_DIR=""
CERT_PATH=""
CERT_WARN_DAYS="14"
MODE="live"
OFFLINE="0"
WATCHDOG_SUMMARY="0"

usage() {
    cat <<'EOF'
Usage: scan_wrapper.sh [OPTIONS]

Options:
  --output-dir <dir>      Directory for YYYY-MM-DD.json report (default: reports/nightly)
  --domain <domain>       Target domain (default: studio.orionx.nl)
  --nginx-conf <path>     Nginx vhost config to audit (default: deploy/nginx/studio.orionx.nl.conf)
  --image <image>         Container image for CVE scan (default: rea-studio:latest)
  --cert-path <path>      Optional local PEM certificate path for TLS expiry check
  --cert-warn-days <n>    Alert threshold in days for TLS expiry (default: 14)
  --runtime-env-dir <dir> Audit .env* files under <dir> for strict 0600 permissions
  --offline               Run fully offline without network, docker, or live host probes
  --dry-run               Alias for offline dry-run mode (no live probes)
  --watchdog-summary      Print concise single-line JSON summary to stdout
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output-dir)
            [[ $# -ge 2 ]] || { echo "Error: --output-dir requires a value" >&2; exit 2; }
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --domain)
            [[ $# -ge 2 ]] || { echo "Error: --domain requires a value" >&2; exit 2; }
            DOMAIN="$2"
            shift 2
            ;;
        --nginx-conf)
            [[ $# -ge 2 ]] || { echo "Error: --nginx-conf requires a value" >&2; exit 2; }
            NGINX_CONF="$2"
            shift 2
            ;;
        --image)
            [[ $# -ge 2 ]] || { echo "Error: --image requires a value" >&2; exit 2; }
            IMAGE="$2"
            shift 2
            ;;
        --cert-path)
            [[ $# -ge 2 ]] || { echo "Error: --cert-path requires a value" >&2; exit 2; }
            CERT_PATH="$2"
            shift 2
            ;;
        --cert-warn-days)
            [[ $# -ge 2 ]] || { echo "Error: --cert-warn-days requires a value" >&2; exit 2; }
            CERT_WARN_DAYS="$2"
            shift 2
            ;;
        --runtime-env-dir)
            [[ $# -ge 2 ]] || { echo "Error: --runtime-env-dir requires a value" >&2; exit 2; }
            RUNTIME_ENV_DIR="$2"
            shift 2
            ;;
        --offline)
            MODE="offline"
            OFFLINE="1"
            shift
            ;;
        --dry-run)
            if [[ "${MODE}" != "offline" ]]; then
                MODE="dry_run"
            fi
            OFFLINE="1"
            shift
            ;;
        --watchdog-summary)
            WATCHDOG_SUMMARY="1"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -z "${NGINX_CONF}" ]]; then
    if [[ -f "deploy/nginx/studio.orionx.nl.conf" ]]; then
        NGINX_CONF="deploy/nginx/studio.orionx.nl.conf"
    else
        NGINX_CONF="${REPO_ROOT}/deploy/nginx/studio.orionx.nl.conf"
    fi
fi

mkdir -p "${OUTPUT_DIR}"

exec python3 - \
    "${OUTPUT_DIR}" \
    "${DOMAIN}" \
    "${NGINX_CONF}" \
    "${IMAGE}" \
    "${CERT_PATH}" \
    "${CERT_WARN_DAYS}" \
    "${MODE}" \
    "${OFFLINE}" \
    "${WATCHDOG_SUMMARY}" \
    "${RUNTIME_ENV_DIR}" <<'PYEOF'
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

(
    output_dir_arg,
    domain,
    nginx_conf_arg,
    image_name,
    cert_path_arg,
    cert_warn_days_arg,
    mode,
    offline_flag,
    watchdog_summary_flag,
    runtime_env_dir_arg,
) = sys.argv[1:11]

offline = offline_flag == "1"
watchdog_summary = watchdog_summary_flag == "1"
try:
    cert_warn_days = int(cert_warn_days_arg)
except ValueError:
    print(f"Error: --cert-warn-days must be an integer, got {cert_warn_days_arg!r}", file=sys.stderr)
    sys.exit(2)

now_utc = dt.datetime.now(dt.timezone.utc)
today_str = now_utc.strftime("%Y-%m-%d")
generated_at = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

REQUIRED_HEADERS = [
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Strict-Transport-Security",
    "Permissions-Policy",
    "Content-Security-Policy",
]
REQUIRED_BLOCKED_PATHS = ["/docs", "/openapi.json", "/redoc"]

alerts: list[dict[str, Any]] = []


def add_alert(check: str, severity: str, code: str, message: str) -> None:
    alerts.append(
        {
            "check": check,
            "code": code,
            "message": message,
            "severity": severity,
        }
    )


def strip_nginx_comments(text: str) -> str:
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        out: list[str] = []
        in_quote: str | None = None
        for ch in line:
            if in_quote is not None:
                out.append(ch)
                if ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                    out.append(ch)
                elif ch == "#":
                    break
                else:
                    out.append(ch)
        cleaned_lines.append("".join(out))
    return "\n".join(cleaned_lines)


def parse_openssl_enddate(raw_output: str) -> dt.datetime | None:
    for line in raw_output.splitlines():
        if line.strip().startswith("notAfter="):
            date_str = line.split("=", 1)[1].strip()
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
                try:
                    parsed = dt.datetime.strptime(date_str, fmt)
                    return parsed.replace(tzinfo=dt.timezone.utc)
                except ValueError:
                    continue
    return None


def check_tls_cert() -> dict[str, Any]:
    openssl_bin = shutil.which("openssl")
    explicit_cert = bool(cert_path_arg)
    default_cert = f"/etc/letsencrypt/live/{domain}/fullchain.pem"
    target_cert = cert_path_arg if explicit_cert else default_cert

    if offline and not explicit_cert:
        return {
            "days_remaining": None,
            "domain": domain,
            "not_after": None,
            "reason": "offline_mode",
            "source": None,
            "status": "skipped",
            "threshold_days": cert_warn_days,
        }

    if not openssl_bin:
        return {
            "days_remaining": None,
            "domain": domain,
            "not_after": None,
            "reason": "openssl_unavailable",
            "source": None,
            "status": "skipped",
            "threshold_days": cert_warn_days,
        }

    not_after: dt.datetime | None = None
    source: str | None = None

    cert_file = Path(target_cert)
    if cert_file.is_file():
        try:
            proc = subprocess.run(
                [openssl_bin, "x509", "-enddate", "-noout", "-in", str(cert_file)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                not_after = parse_openssl_enddate(proc.stdout)
                source = f"file:{cert_file}"
        except (OSError, subprocess.SubprocessError):
            not_after = None

    if not_after is None and not offline and not explicit_cert:
        try:
            s_client = subprocess.run(
                [
                    openssl_bin,
                    "s_client",
                    "-servername",
                    domain,
                    "-connect",
                    f"{domain}:443",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if s_client.stdout and "CERTIFICATE" in s_client.stdout:
                x509 = subprocess.run(
                    [openssl_bin, "x509", "-enddate", "-noout"],
                    input=s_client.stdout,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if x509.returncode == 0:
                    not_after = parse_openssl_enddate(x509.stdout)
                    source = f"tls:{domain}:443"
        except (OSError, subprocess.SubprocessError):
            not_after = None

    if not_after is None:
        return {
            "days_remaining": None,
            "domain": domain,
            "not_after": None,
            "reason": "cert_not_present_or_not_live",
            "source": None,
            "status": "not_live",
            "threshold_days": cert_warn_days,
        }

    delta_seconds = (not_after - now_utc).total_seconds()
    days_remaining = int(delta_seconds // 86400)
    not_after_iso = not_after.strftime("%Y-%m-%dT%H:%M:%SZ")

    if days_remaining <= 0:
        status = "fail"
        add_alert(
            "tls_cert",
            "fail",
            "tls_cert_expired",
            f"TLS certificate for {domain} expired ({days_remaining} days remaining).",
        )
    elif days_remaining < cert_warn_days:
        status = "warn"
        add_alert(
            "tls_cert",
            "warn",
            "tls_cert_expiring_soon",
            f"TLS certificate for {domain} expires in {days_remaining} days (< {cert_warn_days}).",
        )
    else:
        status = "ok"

    return {
        "days_remaining": days_remaining,
        "domain": domain,
        "not_after": not_after_iso,
        "reason": None,
        "source": source,
        "status": status,
        "threshold_days": cert_warn_days,
    }


def check_nginx_headers() -> dict[str, Any]:
    conf_path = Path(nginx_conf_arg)
    if not conf_path.is_file():
        add_alert(
            "nginx_headers",
            "fail",
            "nginx_conf_missing",
            f"Nginx configuration file not found: {conf_path}",
        )
        return {
            "blocked_docs_paths": {p: False for p in REQUIRED_BLOCKED_PATHS},
            "config_path": str(conf_path),
            "headers_found": {},
            "missing_blocked_paths": list(REQUIRED_BLOCKED_PATHS),
            "missing_headers": list(REQUIRED_HEADERS),
            "server_tokens_off": False,
            "status": "fail",
        }

    raw_text = conf_path.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_nginx_comments(raw_text)

    found_headers_ci: dict[str, str] = {}
    header_pattern = re.compile(
        r'\badd_header\s+([A-Za-z0-9-]+)\s+((?:"[^"]*"|\'[^\']*\'|[^;])+);',
        re.IGNORECASE,
    )
    for match in header_pattern.finditer(cleaned):
        h_name = match.group(1).strip()
        h_val = match.group(2).strip()
        found_headers_ci[h_name.lower()] = h_val

    headers_found: dict[str, bool] = {}
    missing_headers: list[str] = []
    for hdr in REQUIRED_HEADERS:
        present = hdr.lower() in found_headers_ci
        headers_found[hdr] = present
        if not present:
            missing_headers.append(hdr)

    blocked_paths: dict[str, bool] = {p: False for p in REQUIRED_BLOCKED_PATHS}
    loc_pattern = re.compile(
        r"\blocation\s+(?:(=|~\*|~|\^~)\s+)?([^\s{]+)\s*\{([^{}]*)\}",
        re.DOTALL,
    )
    for match in loc_pattern.finditer(cleaned):
        modifier = match.group(1) or ""
        pattern = match.group(2).strip()
        body = match.group(3)
        if not re.search(r"\breturn\s+404\b", body):
            continue
        for target in REQUIRED_BLOCKED_PATHS:
            if modifier == "=":
                matched = pattern == target
            elif modifier == "~":
                try:
                    matched = re.search(pattern, target) is not None
                except re.error:
                    matched = False
            elif modifier == "~*":
                try:
                    matched = re.search(pattern, target, re.IGNORECASE) is not None
                except re.error:
                    matched = False
            else:
                matched = target.startswith(pattern)
            if matched:
                blocked_paths[target] = True

    missing_blocked_paths = [p for p in REQUIRED_BLOCKED_PATHS if not blocked_paths[p]]
    server_tokens_off = re.search(r"\bserver_tokens\s+off\s*;", cleaned) is not None

    if missing_headers:
        add_alert(
            "nginx_headers",
            "fail",
            "missing_security_headers",
            f"Missing required Nginx security headers: {', '.join(missing_headers)}",
        )
    if missing_blocked_paths:
        add_alert(
            "nginx_headers",
            "fail",
            "docs_endpoints_not_blocked",
            f"Missing 404 block for production API doc paths: {', '.join(missing_blocked_paths)}",
        )

    status = "fail" if (missing_headers or missing_blocked_paths) else "ok"
    return {
        "blocked_docs_paths": blocked_paths,
        "config_path": str(conf_path),
        "headers_found": headers_found,
        "missing_blocked_paths": missing_blocked_paths,
        "missing_headers": missing_headers,
        "server_tokens_off": server_tokens_off,
        "status": status,
    }


def check_container_cve() -> dict[str, Any]:
    if offline:
        return {
            "critical_count": None,
            "high_count": None,
            "image": image_name,
            "reason": "offline_mode",
            "scanner": None,
            "status": "skipped",
        }

    trivy_bin = shutil.which("trivy")
    docker_bin = shutil.which("docker")

    if not trivy_bin and not docker_bin:
        return {
            "critical_count": None,
            "high_count": None,
            "image": image_name,
            "reason": "scanner_unavailable",
            "scanner": None,
            "status": "skipped",
        }

    image_present = False
    if docker_bin:
        try:
            inspect = subprocess.run(
                [docker_bin, "image", "inspect", image_name],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            image_present = inspect.returncode == 0
        except (OSError, subprocess.SubprocessError):
            image_present = False

    if not image_present:
        return {
            "critical_count": None,
            "high_count": None,
            "image": image_name,
            "reason": "image_not_built",
            "scanner": "trivy" if trivy_bin else "docker",
            "status": "not_live",
        }

    if trivy_bin:
        try:
            proc = subprocess.run(
                [
                    trivy_bin,
                    "image",
                    "--severity",
                    "HIGH,CRITICAL",
                    "--format",
                    "json",
                    "--quiet",
                    image_name,
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                payload = json.loads(proc.stdout)
                high_count = 0
                critical_count = 0
                for result in payload.get("Results", []) or []:
                    for vuln in result.get("Vulnerabilities", []) or []:
                        sev = str(vuln.get("Severity", "")).upper()
                        if sev == "CRITICAL":
                            critical_count += 1
                        elif sev == "HIGH":
                            high_count += 1
                if critical_count > 0:
                    status = "fail"
                    add_alert(
                        "container_cve",
                        "fail",
                        "critical_cves_found",
                        f"Container image {image_name} has {critical_count} CRITICAL and {high_count} HIGH CVEs.",
                    )
                elif high_count > 0:
                    status = "warn"
                    add_alert(
                        "container_cve",
                        "warn",
                        "high_cves_found",
                        f"Container image {image_name} has {high_count} HIGH CVEs.",
                    )
                else:
                    status = "ok"
                return {
                    "critical_count": critical_count,
                    "high_count": high_count,
                    "image": image_name,
                    "reason": None,
                    "scanner": "trivy",
                    "status": status,
                }
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            pass

    return {
        "critical_count": None,
        "high_count": None,
        "image": image_name,
        "reason": "trivy_unavailable_or_failed",
        "scanner": "docker",
        "status": "skipped",
    }


def _run_readonly_cmd(cmd: list[str], timeout: int = 5) -> tuple[int | None, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, (proc.stdout or proc.stderr or "").strip()
    except (OSError, subprocess.SubprocessError):
        return None, ""


def check_host_posture() -> dict[str, Any]:
    if offline:
        return {
            "components": {
                "auditd": {"detail": "offline_mode", "status": "skipped"},
                "fail2ban": {"detail": "offline_mode", "status": "skipped"},
                "ufw": {"detail": "offline_mode", "status": "skipped"},
            },
            "reason": "offline_mode",
            "status": "skipped",
        }

    components: dict[str, dict[str, Any]] = {}
    any_warn = False

    f2b_bin = shutil.which("fail2ban-client")
    if not f2b_bin:
        components["fail2ban"] = {"detail": "binary_not_found", "status": "skipped"}
    else:
        rc, out = _run_readonly_cmd([f2b_bin, "status", "sshd"])
        if rc == 0:
            components["fail2ban"] = {"detail": "sshd_jail_active", "status": "ok"}
        else:
            components["fail2ban"] = {"detail": "unavailable_or_inactive", "status": "warn"}
            any_warn = True
            add_alert(
                "host_posture",
                "warn",
                "fail2ban_sshd_unavailable",
                "fail2ban sshd jail could not be verified as active.",
            )

    auditctl_bin = shutil.which("auditctl")
    if not auditctl_bin:
        components["auditd"] = {"detail": "binary_not_found", "status": "skipped"}
    else:
        rc, out = _run_readonly_cmd([auditctl_bin, "-l"])
        if rc == 0:
            rules = [
                line for line in out.splitlines()
                if line.strip() and not line.strip().startswith("No rules")
            ]
            if rules:
                components["auditd"] = {
                    "detail": f"{len(rules)}_rules_loaded",
                    "rules_count": len(rules),
                    "status": "ok",
                }
            else:
                components["auditd"] = {"detail": "no_rules_loaded", "rules_count": 0, "status": "warn"}
                any_warn = True
                add_alert(
                    "host_posture",
                    "warn",
                    "auditd_no_rules",
                    "auditd is installed but has 0 loaded rules.",
                )
        else:
            components["auditd"] = {"detail": "unavailable_or_permission_denied", "status": "skipped"}

    ufw_bin = shutil.which("ufw")
    if not ufw_bin:
        components["ufw"] = {"detail": "binary_not_found", "status": "skipped"}
    else:
        rc, out = _run_readonly_cmd([ufw_bin, "status"])
        if rc == 0 and "Status: active" in out:
            components["ufw"] = {"detail": "active", "status": "ok"}
        elif rc == 0:
            components["ufw"] = {"detail": "inactive", "status": "warn"}
            any_warn = True
            add_alert(
                "host_posture",
                "warn",
                "ufw_inactive",
                "UFW firewall is not active.",
            )
        else:
            components["ufw"] = {"detail": "unavailable_or_permission_denied", "status": "skipped"}

    statuses = {c["status"] for c in components.values()}
    if any_warn:
        overall = "warn"
    elif "ok" in statuses:
        overall = "ok"
    else:
        overall = "skipped"

    return {
        "components": components,
        "reason": None,
        "status": overall,
    }


def check_runtime_env_perms() -> dict[str, Any]:
    target_dir_str = runtime_env_dir_arg.strip()
    if not target_dir_str:
        if offline:
            return {
                "checked_files": [],
                "insecure_files": [],
                "reason": "offline_mode",
                "status": "skipped",
            }
        default_dir = Path("/root/orionx/runtime")
        if not default_dir.is_dir():
            return {
                "checked_files": [],
                "insecure_files": [],
                "reason": "runtime_dir_absent",
                "status": "skipped",
            }
        target_dir = default_dir
    else:
        target_dir = Path(target_dir_str)
        if not target_dir.is_dir():
            return {
                "checked_files": [],
                "insecure_files": [],
                "reason": "runtime_dir_not_found",
                "status": "skipped",
            }

    checked: list[dict[str, Any]] = []
    insecure: list[dict[str, Any]] = []
    for path in sorted(target_dir.rglob(".env*")):
        if not path.is_file() or path.is_symlink():
            continue
        if path.name.endswith(".example"):
            continue
        mode_oct = f"{path.stat().st_mode & 0o777:04o}"
        entry = {"mode": mode_oct, "path": str(path)}
        checked.append(entry)
        if mode_oct != "0600":
            insecure.append(entry)
            add_alert(
                "runtime_env_perms",
                "warn",
                "runtime_env_insecure_permissions",
                f"Runtime env file {path} has mode {mode_oct}; expected 0600.",
            )

    if insecure:
        status = "warn"
    elif checked:
        status = "ok"
    else:
        status = "skipped"
    return {
        "checked_files": checked,
        "insecure_files": insecure,
        "reason": None if checked else "no_env_files_found",
        "status": status,
    }


checks = {
    "container_cve": check_container_cve(),
    "host_posture": check_host_posture(),
    "nginx_headers": check_nginx_headers(),
    "runtime_env_perms": check_runtime_env_perms(),
    "tls_cert": check_tls_cert(),
}

check_statuses = [c["status"] for c in checks.values()]
if "fail" in check_statuses:
    overall_status = "fail"
elif "warn" in check_statuses:
    overall_status = "warn"
else:
    overall_status = "ok"

report = {
    "alerts": alerts,
    "checks": checks,
    "domain": domain,
    "generated_at": generated_at,
    "mode": mode,
    "overall_status": overall_status,
    "schema_version": "1.0",
}

output_dir = Path(output_dir_arg)
output_dir.mkdir(parents=True, exist_ok=True)
report_path = output_dir / f"{today_str}.json"

serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
fd, tmp_name = tempfile.mkstemp(prefix=f".{today_str}.json.", suffix=".tmp", dir=str(output_dir))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(serialized)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_name, report_path)
except Exception:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise

if watchdog_summary:
    summary = {
        "action": "security_scan",
        "alerts_count": len(alerts),
        "domain": domain,
        "error": alerts[0]["message"] if alerts else None,
        "generated_at": generated_at,
        "healthy": overall_status == "ok",
        "mode": mode,
        "overall_status": overall_status,
        "report_path": str(report_path),
        "schema_version": "1.0",
    }
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")))
PYEOF
