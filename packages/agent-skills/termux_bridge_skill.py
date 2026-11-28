#!/usr/bin/env python3
"""
Termux & Linux Dev Tools Bridge Skill
Executes shell developer scripts, PRoot environment commands, and Android Termux package manager commands.
"""

import os
import sys
import json
import subprocess

try:
    from .env_utils import build_safe_env
except ImportError:
    _PKG_DIR = os.path.dirname(os.path.abspath(__file__))
    if _PKG_DIR not in sys.path:
        sys.path.insert(0, _PKG_DIR)
    from env_utils import build_safe_env


def run_termux_cmd(cmd_str):
    env = build_safe_env()
    is_shell = isinstance(cmd_str, str)
    try:
        res = subprocess.run(
            cmd_str,
            shell=is_shell,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            env=env,
        )
        return {
            "command": cmd_str,
            "exit_code": res.returncode,
            "stdout": res.stdout.strip(),
            "stderr": res.stderr.strip(),
        }
    except subprocess.TimeoutExpired:
        return {"command": cmd_str, "exit_code": 124, "stdout": "", "stderr": "Command timed out after 30s"}
    except OSError as e:
        return {"command": cmd_str, "exit_code": e.errno if e.errno is not None else 1, "stdout": "", "stderr": str(e)}


def run_skill(command="uname -a", **kwargs):
    return run_termux_cmd(command)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "uname -a"
    print(json.dumps(run_skill(command=cmd), indent=2))
