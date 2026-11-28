#!/usr/bin/env python3
"""Standalone TransIP v6 DNS helper template for REA Studio MVP (NODE-2).

Adapts the env-var RSA-SHA512 JWT authentication pattern from /root/orionx/ops/transip_client.py
and adds idempotent DNS planning with safe dry_run=True defaults.
Zero live DNS mutations occur unless dry_run=False (CLI: --apply) is explicitly passed.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_pem_private_key

API_BASE = "https://api.transip.nl/v6"
DEFAULT_KEY_PATH = "/root/.config/orionx/transip_private_key.pem"


def build_auth_request(
    login: str,
    private_key_pem: str | bytes,
    *,
    read_only: bool = True,
    now: float | None = None,
    label_prefix: str = "OrionX-REA",
) -> tuple[bytes, str]:
    """Build compact JSON auth payload and base64 RSA PKCS1v15 SHA-512 signature."""
    ts = time.time() if now is None else float(now)
    pem_bytes = private_key_pem.encode("utf-8") if isinstance(private_key_pem, str) else private_key_pem
    priv_key = load_pem_private_key(pem_bytes, password=None)
    payload = {
        "login": login,
        "nonce": str(int(ts * 1000)),
        "read_only": bool(read_only),
        "expiration_time": "30 minutes",
        "label": f"{label_prefix}-{int(ts)}",
        "global_key": False,
    }
    body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = priv_key.sign(body_bytes, padding.PKCS1v15(), hashes.SHA512())
    sig_b64 = base64.b64encode(sig).decode("ascii")
    return body_bytes, sig_b64


def plan_dns_record(
    existing_entries: list[dict[str, Any]],
    *,
    name: str,
    record_type: str = "A",
    content: str,
    expire: int = 300,
) -> dict[str, Any]:
    """Compute an idempotent DNS change plan ('unchanged', 'update', or 'create')."""
    desired = {
        "name": name,
        "expire": int(expire),
        "type": record_type.upper(),
        "content": content,
    }
    for entry in existing_entries:
        if entry.get("name") == desired["name"] and str(entry.get("type", "")).upper() == desired["type"]:
            raw_expire = entry.get("expire")
            try:
                existing_expire = int(raw_expire) if raw_expire is not None else -1
            except (TypeError, ValueError):
                existing_expire = -1
            if str(entry.get("content", "")) == desired["content"] and existing_expire == desired["expire"]:
                return {"action": "unchanged", "dnsEntry": desired, "existing": entry}
            return {"action": "update", "dnsEntry": desired, "existing": entry}
    return {"action": "create", "dnsEntry": desired, "existing": None}


class TransIPDNSClient:
    """Minimal TransIP v6 DNS client with token caching and pluggable transport."""

    def __init__(
        self,
        *,
        login: str | None = None,
        private_key_path: str | Path | None = None,
        private_key_pem: str | bytes | None = None,
        api_base: str = API_BASE,
        transport: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
    ) -> None:
        self.login = login or os.environ.get("TRANSIP_LOGIN", "orionx")
        self.private_key_path = Path(
            private_key_path or os.environ.get("TRANSIP_PRIVATE_KEY_PATH", DEFAULT_KEY_PATH)
        )
        self.private_key_pem = private_key_pem or os.environ.get("TRANSIP_PRIVATE_KEY_PEM")
        self.api_base = api_base.rstrip("/")
        self._transport = transport or self._default_transport
        self._token_cache: dict[bool, dict[str, Any]] = {
            True: {"token": None, "expires_at": 0.0},
            False: {"token": None, "expires_at": 0.0},
        }

    @staticmethod
    def _default_transport(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return int(resp.status), resp.read()
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read()
            finally:
                exc.close()
            return int(exc.code), body

    def _load_private_key_pem(self) -> str | bytes:
        if self.private_key_pem:
            return self.private_key_pem
        return self.private_key_path.read_text(encoding="utf-8")

    def get_token(self, *, read_only: bool = True, timeout: float = 15.0) -> str:
        mode = bool(read_only)
        now = time.time()
        cache_entry = self._token_cache[mode]
        if cache_entry["token"] and cache_entry["expires_at"] > now + 60:
            return str(cache_entry["token"])

        body_bytes, sig_b64 = build_auth_request(
            self.login,
            self._load_private_key_pem(),
            read_only=mode,
            now=now,
        )
        req = urllib.request.Request(
            f"{self.api_base}/auth/token",
            data=body_bytes,
            headers={"Content-Type": "application/json", "Signature": sig_b64},
            method="POST",
        )
        status, raw = self._transport(req, timeout)
        if status >= 400:
            detail = raw.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"TransIP auth failed with HTTP {status}" + (f": {detail}" if detail else ""))
        data = json.loads(raw.decode("utf-8"))
        token = str(data["token"])
        cache_entry["token"] = token
        cache_entry["expires_at"] = now + (30 * 60)
        return token

    def api_request(
        self,
        method: str,
        endpoint: str,
        *,
        payload: dict[str, Any] | None = None,
        read_only: bool = True,
        timeout: float = 15.0,
    ) -> tuple[int, dict[str, Any]]:
        token = self.get_token(read_only=read_only, timeout=timeout)
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            f"{self.api_base}/{endpoint.lstrip('/')}",
            data=body,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            method=method.upper(),
        )
        status, raw = self._transport(req, timeout)
        text = raw.decode("utf-8", errors="replace").strip()
        if not text:
            parsed: dict[str, Any] = {}
        else:
            try:
                loaded = json.loads(text)
                parsed = loaded if isinstance(loaded, dict) else {"raw": loaded}
            except json.JSONDecodeError:
                parsed = {"raw": text}
        return status, parsed

    def get_dns_entries(self, domain: str) -> list[dict[str, Any]]:
        status, data = self.api_request("GET", f"/domains/{domain}/dns", read_only=True)
        if status >= 400:
            raise RuntimeError(f"TransIP GET DNS failed with HTTP {status}: {data}")
        entries = data.get("dnsEntries") or []
        return list(entries)


def ensure_dns_record(
    client: TransIPDNSClient,
    *,
    domain: str,
    name: str = "studio",
    record_type: str = "A",
    content: str,
    expire: int = 300,
    dry_run: bool = True,
    existing_entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Idempotently plan or apply a DNS record; defaults safely to dry_run=True."""
    entries = existing_entries if existing_entries is not None else client.get_dns_entries(domain)
    plan = plan_dns_record(
        entries,
        name=name,
        record_type=record_type,
        content=content,
        expire=expire,
    )
    action = plan["action"]
    if dry_run or action == "unchanged":
        return {
            "domain": domain,
            "dry_run": bool(dry_run),
            "applied": False,
            **plan,
        }

    method = "POST" if action == "create" else "PATCH"
    status, data = client.api_request(
        method,
        f"/domains/{domain}/dns",
        payload={"dnsEntry": plan["dnsEntry"]},
        read_only=False,
    )
    if status >= 400:
        raise RuntimeError(f"TransIP {method} DNS failed with HTTP {status}: {data}")
    return {
        "domain": domain,
        "dry_run": False,
        "applied": True,
        "http_status": status,
        **plan,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Idempotent TransIP DNS helper template (dry-run by default).")
    parser.add_argument("--domain", default="orionx.nl", help="Base domain in TransIP")
    parser.add_argument("--name", default="studio", help="DNS record subdomain/name")
    parser.add_argument("--type", dest="record_type", default="A", help="DNS record type (A, AAAA, CNAME)")
    parser.add_argument("--content", required=True, help="Target IP or record content")
    parser.add_argument("--expire", type=int, default=300, help="Record TTL in seconds")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Execute live TransIP DNS write (omitted = safe dry-run plan only)",
    )
    args = parser.parse_args(argv)

    client = TransIPDNSClient()
    result = ensure_dns_record(
        client,
        domain=args.domain,
        name=args.name,
        record_type=args.record_type,
        content=args.content,
        expire=args.expire,
        dry_run=not args.apply,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
