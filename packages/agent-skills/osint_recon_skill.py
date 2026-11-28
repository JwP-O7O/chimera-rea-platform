#!/usr/bin/env python3
"""
OSINT Intelligence Recon Skill
Performs domain discovery, Whois checks, DNS enumeration, Shodan IP lookup, and passive intelligence gathering.
"""

import os
import sys
import json
import socket
import urllib.parse
import urllib.request
import subprocess
from datetime import datetime, timezone

try:
    from .env_utils import build_safe_env, sanitize_target_domain
except ImportError:
    _PKG_DIR = os.path.dirname(os.path.abspath(__file__))
    if _PKG_DIR not in sys.path:
        sys.path.insert(0, _PKG_DIR)
    from env_utils import build_safe_env, sanitize_target_domain


def get_dns_records(target_domain):
    records = {}
    clean_domain = sanitize_target_domain(target_domain)
    if not clean_domain:
        return {"error": f"Invalid target domain rejected: {target_domain!r}"}

    dns_host = clean_domain.split(":", 1)[0]
    try:
        ip = socket.gethostbyname(dns_host)
        records["A"] = ip
    except Exception as e:
        records["A"] = f"Error: {e}"

    env = build_safe_env()
    try:
        res = subprocess.run(
            ["dig", "+short", dns_host, "ANY"],
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
            env=env,
        )
        if res.returncode == 0 and res.stdout:
            records["ANY_DIG"] = res.stdout.strip().split("\n")
        elif res.returncode != 0 and res.stderr:
            records["ANY_DIG_ERROR"] = res.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        records["ANY_DIG_ERROR"] = str(e)
    return records


def query_shodan_passive(ip_or_domain):
    shodan_key = os.environ.get("SHODAN_API_KEY", "")
    if not shodan_key:
        return {"status": "NO_SHODAN_KEY", "message": "Shodan API key omitted or passive mode used"}

    clean_target = sanitize_target_domain(ip_or_domain)
    if not clean_target:
        return {"shodan_error": f"Invalid target rejected: {ip_or_domain!r}"}
    target_host = clean_target.split(":", 1)[0]

    try:
        encoded_host = urllib.parse.quote(target_host, safe="")
        encoded_key = urllib.parse.quote(shodan_key, safe="")
        url = f"https://api.shodan.io/shodan/host/{encoded_host}?key={encoded_key}"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
            return {"shodan_ports": data.get("ports", []), "org": data.get("org", "Unknown"), "os": data.get("os")}
    except Exception as e:
        return {"shodan_error": str(e)}


def run_skill(target="orionx.nl", **kwargs):
    clean_domain = sanitize_target_domain(target)
    if not clean_domain:
        return {
            "status": "ERROR",
            "target": target,
            "error": f"Invalid target domain rejected: {target!r}",
            "dns": {"error": f"Invalid target domain rejected: {target!r}"},
            "shodan_passive": {"status": "SKIPPED", "message": "Target validation failed"},
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    dns_info = get_dns_records(clean_domain)
    ip_addr = dns_info.get("A", "")
    shodan_target = ip_addr if ip_addr and not str(ip_addr).startswith("Error") else clean_domain
    shodan_info = query_shodan_passive(shodan_target)

    return {
        "target": clean_domain,
        "dns": dns_info,
        "shodan_passive": shodan_info,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "orionx.nl"
    print(json.dumps(run_skill(target=target), indent=2))
