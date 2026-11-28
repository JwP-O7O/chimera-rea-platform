#!/usr/bin/env python3
"""
Open Source Tool Hub Skill
Provides unified adapters for Nmap, Masscan, Nuclei, Nikto, Rizin/Radare2, Frida, and Volatility.
"""

import os
import sys
import json
import shlex
import subprocess

try:
    from .env_utils import build_safe_env, sanitize_target_domain
except ImportError:
    _PKG_DIR = os.path.dirname(os.path.abspath(__file__))
    if _PKG_DIR not in sys.path:
        sys.path.insert(0, _PKG_DIR)
    from env_utils import build_safe_env, sanitize_target_domain

ALLOWED_TOOLS = {"nmap", "nuclei", "nikto", "rizin", "frida"}


def run_tool(tool_name, target, extra_args=""):
    if tool_name not in ALLOWED_TOOLS:
        return {"tool": tool_name, "target": target, "error": f"Unsupported tool '{tool_name}'"}

    try:
        parsed_extra = shlex.split(extra_args) if isinstance(extra_args, str) and extra_args.strip() else []
    except ValueError as e:
        return {"tool": tool_name, "target": target, "error": f"Invalid extra_args: {e}"}

    if tool_name in {"nmap", "nuclei", "nikto"}:
        clean_target = sanitize_target_domain(target)
        if not clean_target:
            return {"tool": tool_name, "target": target, "error": f"Invalid target rejected: {target!r}"}
        if tool_name == "nmap":
            cmd = ["nmap", "-F", "-sV", clean_target] + parsed_extra
        elif tool_name == "nuclei":
            scheme = "http://" if str(target).strip().startswith("http://") else "https://"
            cmd = ["nuclei", "-u", f"{scheme}{clean_target}", "-severity", "low,medium,high,critical"] + parsed_extra
        else:
            cmd = ["nikto", "-h", clean_target] + parsed_extra
    elif tool_name == "rizin":
        if not target or not isinstance(target, str) or "\0" in target:
            return {"tool": tool_name, "target": target, "error": f"Invalid file target: {target!r}"}
        cmd = ["rizin", "-qc", "iI", target]
    else:
        cmd = ["frida-ps", "-U"]

    env = build_safe_env()
    try:
        res = subprocess.run(
            cmd,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
            env=env,
        )
        return {
            "tool": tool_name,
            "target": target,
            "command": " ".join(shlex.quote(arg) for arg in cmd),
            "exit_code": res.returncode,
            "output": res.stdout[:2000] if res.stdout else res.stderr[:2000],
        }
    except Exception as e:
        return {"tool": tool_name, "target": target, "error": str(e)}


def run_skill(tool="nmap", target="scan.orionx.nl", extra_args="", **kwargs):
    return run_tool(tool, target, extra_args)


if __name__ == "__main__":
    tool = sys.argv[1] if len(sys.argv) > 1 else "nmap"
    target = sys.argv[2] if len(sys.argv) > 2 else "scan.orionx.nl"
    print(json.dumps(run_skill(tool=tool, target=target), indent=2))
