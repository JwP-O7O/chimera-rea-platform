#!/usr/bin/env python3
"""Off-host AES-256 GPG encrypted backup of critical VPS security configs (NODE-8 / §6.5).

Safety invariants:
- Defaults to dry_run=True (pass --apply to create encrypted bundle and upload via rclone copy --update).
- Excludes SSH/TLS private key material (*_key, *.key, *.pem) and runtime secrets (.env*).
- Never prints passphrases or decrypted content to stdout/stderr.
- Verifies round-trip GPG decryption SHA-256 against the plaintext archive before deleting temp files.
- Uses strictly additive zero-deletion rclone copy --update (never sync/--delete).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Callable, Iterable

DEFAULT_CONFIG_TARGETS: tuple[str, ...] = (
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ufw",
    "/etc/fail2ban/jail.local",
    "/etc/audit/rules.d",
    "/etc/nginx/sites-available",
    "/etc/nginx/conf.d",
    "/etc/nginx/snippets",
    "/etc/sysctl.d/99-zz-orionx-hardening.conf",
    "/etc/systemd/journald.conf.d",
)
DEFAULT_OUTPUT_DIR = "/root/orionx/runtime/backups"
DEFAULT_PASSPHRASE_FILE = "/root/.config/orionx/vps_backup.pass"
DEFAULT_RCLONE_DEST = "Gdrive:90_KLUIZEN_VERSLEUTELD/vps_config_backups/"


def is_excluded_path(path: Path) -> bool:
    """Reject key material, certificates, env secrets, caches, and backups."""
    name = path.name.lower()
    if name.startswith(".env"):
        return True
    if name.endswith((".key", ".pem", ".p12", ".pfx", ".gpg", ".pass")):
        return True
    if "key" in name and ("ssh_host" in name or "priv" in name or name.endswith("_key")):
        return True
    return False


def collect_backup_files(targets: Iterable[str | Path]) -> list[Path]:
    """Collect existing regular non-excluded config files from target paths."""
    collected: list[Path] = []
    seen: set[str] = set()
    for raw in targets:
        p = Path(raw)
        if not p.exists():
            continue
        if p.is_file() and not p.is_symlink():
            if not is_excluded_path(p):
                key = str(p.resolve())
                if key not in seen:
                    seen.add(key)
                    collected.append(p)
        elif p.is_dir() and not p.is_symlink():
            for child in sorted(p.rglob("*")):
                if child.is_file() and not child.is_symlink() and not is_excluded_path(child):
                    key = str(child.resolve())
                    if key not in seen:
                        seen.add(key)
                        collected.append(child)
    return collected


def ensure_passphrase(passphrase_file: Path) -> str:
    """Read or generate a 64-char hex passphrase at mode 0600 without printing it."""
    passphrase_file.parent.mkdir(parents=True, exist_ok=True)
    if passphrase_file.is_file():
        os.chmod(passphrase_file, 0o600)
        val = passphrase_file.read_text(encoding="utf-8").strip()
        if len(val) >= 32:
            return val
    generated = secrets.token_hex(32)
    fd = os.open(str(passphrase_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(generated + "\n")
    os.chmod(passphrase_file, 0o600)
    return generated


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_backup(
    *,
    targets: Iterable[str | Path] = DEFAULT_CONFIG_TARGETS,
    output_dir: str | Path = DEFAULT_OUTPUT_DIR,
    passphrase_file: str | Path = DEFAULT_PASSPHRASE_FILE,
    rclone_dest: str = DEFAULT_RCLONE_DEST,
    dry_run: bool = True,
    date_tag: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
) -> dict[str, Any]:
    """Create, round-trip verify, and optionally upload an AES-256 GPG config archive."""
    files = collect_backup_files(targets)
    today = date_tag or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    out_dir = Path(output_dir)
    archive_name = f"vps_critical_configs_{today}.tar.gz.gpg"
    archive_path = out_dir / archive_name
    manifest_path = out_dir / f"{archive_name}.sha256"

    if dry_run:
        return {
            "ok": True,
            "mode": "dry_run",
            "files_count": len(files),
            "sample_files": [str(f) for f in files[:15]],
            "planned_archive": str(archive_path),
            "planned_manifest": str(manifest_path),
            "rclone_dest": rclone_dest,
        }

    gpg_bin = shutil.which("gpg")
    if not gpg_bin:
        raise RuntimeError("gpg binary is required for AES-256 encrypted backup")

    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    passphrase = ensure_passphrase(Path(passphrase_file))
    exec_fn = runner or subprocess.run

    with tempfile.TemporaryDirectory(prefix="orionx_cfg_bak_") as tmp:
        os.chmod(tmp, 0o700)
        tmp_path = Path(tmp)
        plain_tar = tmp_path / "configs.tar.gz"
        verify_tar = tmp_path / "verified.tar.gz"
        tmp_gpg = tmp_path / archive_name

        with tarfile.open(plain_tar, "w:gz") as tf:
            for item in files:
                arcname = str(item).lstrip("/")
                tf.add(item, arcname=arcname, recursive=False)
        plain_sha256 = sha256_file(plain_tar)

        enc_cmd = [
            gpg_bin,
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "--symmetric",
            "--cipher-algo",
            "AES256",
            "-o",
            str(tmp_gpg),
            str(plain_tar),
        ]
        enc_proc = exec_fn(
            enc_cmd,
            input=(passphrase + "\n").encode("utf-8"),
            capture_output=True,
            timeout=60,
        )
        if enc_proc.returncode != 0:
            raise RuntimeError(f"GPG encryption failed (rc={enc_proc.returncode})")

        dec_cmd = [
            gpg_bin,
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "--decrypt",
            "-o",
            str(verify_tar),
            str(tmp_gpg),
        ]
        dec_proc = exec_fn(
            dec_cmd,
            input=(passphrase + "\n").encode("utf-8"),
            capture_output=True,
            timeout=60,
        )
        if dec_proc.returncode != 0:
            raise RuntimeError(f"GPG round-trip decryption verification failed (rc={dec_proc.returncode})")

        verified_sha256 = sha256_file(verify_tar)
        if verified_sha256 != plain_sha256:
            raise RuntimeError("GPG round-trip SHA-256 mismatch")

        gpg_sha256 = sha256_file(tmp_gpg)
        shutil.copy2(tmp_gpg, archive_path)
        os.chmod(archive_path, 0o600)

        manifest_text = f"{gpg_sha256}  {archive_name}\n"
        fd = os.open(str(manifest_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(manifest_text)
        os.chmod(manifest_path, 0o600)

    upload_status = "skipped_no_dest"
    if rclone_dest:
        rclone_bin = shutil.which("rclone")
        if not rclone_bin:
            upload_status = "skipped_no_rclone"
        else:
            for artifact in (archive_path, manifest_path):
                up_cmd = [
                    rclone_bin,
                    "copy",
                    str(artifact),
                    rclone_dest,
                    "--update",
                    "--timeout",
                    "20s",
                    "--contimeout",
                    "10s",
                ]
                up_proc = exec_fn(up_cmd, capture_output=True, text=True, timeout=60)
                if up_proc.returncode != 0:
                    raise RuntimeError(f"rclone copy failed for {artifact.name} (rc={up_proc.returncode})")
            upload_status = "uploaded_ok"

    return {
        "ok": True,
        "mode": "apply",
        "files_count": len(files),
        "archive_path": str(archive_path),
        "archive_size_bytes": archive_path.stat().st_size,
        "archive_sha256": gpg_sha256,
        "roundtrip_verified": True,
        "manifest_path": str(manifest_path),
        "rclone_dest": rclone_dest,
        "upload_status": upload_status,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AES-256 GPG encrypted backup of critical VPS configs.")
    parser.add_argument("--apply", action="store_true", help="Execute backup and upload (omitted = safe dry-run)")
    parser.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--passphrase-file", default=DEFAULT_PASSPHRASE_FILE)
    parser.add_argument("--rclone-dest", default=DEFAULT_RCLONE_DEST)
    args = parser.parse_args(argv)
    result = run_backup(
        output_dir=args.output_dir,
        passphrase_file=args.passphrase_file,
        rclone_dest=args.rclone_dest,
        dry_run=not args.apply,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
