#!/usr/bin/env python3
"""Standalone HTTP health watchdog template for REA Studio MVP (NODE-2).

Adapts the HTTP probe and alert pattern from /root/empire/orionx_watchdog.py without
any /root/empire coupling or import-time side effects. Defaults safely to dry_run=True
and adds post-restart HTTP verification plus --once CLI mode.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable

logger = logging.getLogger("rea_studio.watchdog")

DEFAULT_HEALTH_URL = "http://127.0.0.1:8910/health"
DEFAULT_COMPOSE_FILE = "deploy/docker-compose.yml"


def probe_health(
    url: str = DEFAULT_HEALTH_URL,
    *,
    timeout: float = 5.0,
    opener: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Probe the REA Studio /health HTTP endpoint and require HTTP 200 JSON {'status': 'ok'}."""
    open_fn = opener or urllib.request.urlopen
    req = urllib.request.Request(url, headers={"User-Agent": "REAStudioWatchdog/1.0"})
    try:
        with open_fn(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read()
        if status != 200:
            return {"healthy": False, "url": url, "status": status, "error": f"HTTP {status}"}
        text = raw.decode("utf-8", errors="replace").strip() if raw else ""
        if not text:
            return {"healthy": False, "url": url, "status": status, "error": "Empty health response body"}
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return {"healthy": False, "url": url, "status": status, "error": f"Invalid JSON health payload: {exc}"}
        if not isinstance(data, dict):
            return {
                "healthy": False,
                "url": url,
                "status": status,
                "error": f"Expected JSON object health payload, got {type(data).__name__}",
            }
        if data.get("status") != "ok":
            return {
                "healthy": False,
                "url": url,
                "status": status,
                "error": f"Unexpected health payload: {data}",
            }
        return {"healthy": True, "url": url, "status": status, "error": None}
    except Exception as exc:
        return {"healthy": False, "url": url, "status": None, "error": f"{type(exc).__name__}: {exc}"}


def emit_alert(
    event: dict[str, Any],
    *,
    webhook_url: str = "",
    telegram_token: str = "",
    telegram_chat_id: str = "",
    opener: Callable[..., Any] | None = None,
) -> list[str]:
    """Emit structured log alert and optional Telegram/webhook notifications."""
    channels: list[str] = ["log"]
    logger.warning("watchdog_event %s", json.dumps(event, sort_keys=True))
    open_fn = opener or urllib.request.urlopen

    if webhook_url:
        try:
            req = urllib.request.Request(
                webhook_url,
                data=json.dumps(event).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with open_fn(req, timeout=10):
                pass
            channels.append("webhook")
        except Exception as exc:
            logger.error("Webhook alert failed: %s", exc)

    if telegram_token and telegram_chat_id:
        try:
            tg_url = f"https://api.telegram.org/bot{telegram_token}/sendMessage"
            payload = {
                "chat_id": telegram_chat_id,
                "text": f"[REA Studio Watchdog] {event.get('action')}: {event.get('url')} ({event.get('error') or 'ok'})",
            }
            req = urllib.request.Request(
                tg_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with open_fn(req, timeout=10):
                pass
            channels.append("telegram")
        except Exception as exc:
            logger.error("Telegram alert failed: %s", exc)

    return channels


def run_check_cycle(
    url: str = DEFAULT_HEALTH_URL,
    *,
    dry_run: bool = True,
    compose_file: str = DEFAULT_COMPOSE_FILE,
    env_file: str = "",
    heal_cmd: list[str] | None = None,
    timeout: float = 5.0,
    restart_wait: float = 2.0,
    opener: Callable[..., Any] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    webhook_url: str | None = None,
    telegram_token: str | None = None,
    telegram_chat_id: str | None = None,
) -> dict[str, Any]:
    """Run one health check cycle; restarts and re-probes HTTP only when dry_run=False."""
    initial = probe_health(url, timeout=timeout, opener=opener)
    if initial["healthy"]:
        return {"healthy": True, "action": "none", "initial": initial, "post_restart": None}

    wh = os.environ.get("REA_WATCHDOG_WEBHOOK_URL", "") if webhook_url is None else webhook_url
    tg_tok = os.environ.get("TELEGRAM_BOT_TOKEN", "") if telegram_token is None else telegram_token
    tg_cid = os.environ.get("TELEGRAM_CHAT_ID", "") if telegram_chat_id is None else telegram_chat_id

    if dry_run:
        event = {
            "healthy": False,
            "action": "dry_run_restart",
            "url": url,
            "error": initial["error"],
        }
        emit_alert(event, webhook_url=wh, telegram_token=tg_tok, telegram_chat_id=tg_cid, opener=opener)
        return {"healthy": False, "action": "dry_run_restart", "initial": initial, "post_restart": None}

    default_heal_cmd = (
        ["docker", "compose", "--env-file", env_file, "-f", compose_file, "up", "-d", "rea-studio"]
        if env_file
        else ["docker", "compose", "-f", compose_file, "restart", "rea-studio"]
    )
    cmd = heal_cmd or default_heal_cmd
    run_fn = runner or subprocess.run
    try:
        proc = run_fn(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        err_msg = f"Restart command failed ({type(exc).__name__}: {exc})"
        event = {
            "healthy": False,
            "action": "restart_failed",
            "url": url,
            "error": err_msg,
            "restart_returncode": None,
        }
        emit_alert(event, webhook_url=wh, telegram_token=tg_tok, telegram_chat_id=tg_cid, opener=opener)
        return {
            "healthy": False,
            "action": "restart_failed",
            "initial": initial,
            "post_restart": None,
            "restart_returncode": None,
            "error": err_msg,
        }
    if restart_wait > 0:
        time.sleep(restart_wait)
    post = probe_health(url, timeout=timeout, opener=opener)
    action = "restarted" if (proc.returncode == 0 and post["healthy"]) else "restart_failed"
    err_msg = None if action == "restarted" else (post["error"] or initial["error"] or f"Restart exited {proc.returncode}")
    event = {
        "healthy": bool(post["healthy"]),
        "action": action,
        "url": url,
        "error": err_msg,
        "restart_returncode": proc.returncode,
    }
    emit_alert(event, webhook_url=wh, telegram_token=tg_tok, telegram_chat_id=tg_cid, opener=opener)
    return {
        "healthy": bool(post["healthy"]),
        "action": action,
        "initial": initial,
        "post_restart": post,
        "restart_returncode": proc.returncode,
        "error": err_msg,
    }


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    parser = argparse.ArgumentParser(description="REA Studio HTTP health watchdog (dry-run by default).")
    parser.add_argument(
        "--url",
        default=os.environ.get("REA_WATCHDOG_URL", DEFAULT_HEALTH_URL),
        help="Health check URL",
    )
    parser.add_argument(
        "--compose-file",
        default=os.environ.get("REA_WATCHDOG_COMPOSE_FILE", DEFAULT_COMPOSE_FILE),
        help="Docker Compose file used when --heal is enabled",
    )
    parser.add_argument(
        "--env-file",
        default=os.environ.get("REA_WATCHDOG_ENV_FILE", ""),
        help="Optional Docker Compose env file used when --heal is enabled",
    )
    parser.add_argument(
        "--heal",
        action="store_true",
        help="Execute restart command on failure (omitted = safe dry-run)",
    )
    parser.add_argument("--once", action="store_true", help="Run a single check cycle and exit")
    parser.add_argument("--interval", type=float, default=60.0, help="Loop interval in seconds")
    args = parser.parse_args(argv)

    if args.once:
        res = run_check_cycle(
            args.url,
            dry_run=not args.heal,
            compose_file=args.compose_file,
            env_file=args.env_file,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["healthy"] else 1

    while True:
        try:
            run_check_cycle(args.url, dry_run=not args.heal, compose_file=args.compose_file)
        except Exception as exc:
            logger.error("Watchdog cycle error: %s", exc)
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
