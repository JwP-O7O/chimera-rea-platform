#!/usr/bin/env python3
"""
TShark & PCAPdroid Traffic Analyzer Skill
Inspects packet captures (.pcap, .pcapng), PCAPdroid CSV/TXT logs, and HAR web archives.
"""

import os
import sys
import json
import re
import csv
import subprocess

try:
    from .env_utils import build_safe_env
except ImportError:
    _PKG_DIR = os.path.dirname(os.path.abspath(__file__))
    if _PKG_DIR not in sys.path:
        sys.path.insert(0, _PKG_DIR)
    from env_utils import build_safe_env


def parse_pcapdroid_csv(csv_path):
    connections = []
    if not os.path.exists(csv_path):
        return {"error": f"CSV file {csv_path} not found"}

    with open(csv_path, mode="r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for row in reader:
            connections.append(row)
    return {"total_connections": len(connections), "sample_connections": connections[:10]}


def parse_pcapdroid_txt(txt_path):
    if not os.path.exists(txt_path):
        return {"error": f"TXT file {txt_path} not found"}

    endpoints = set()
    with open(txt_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            matches = re.findall(r'https?://[^\s<>"]+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', line)
            for m in matches:
                endpoints.add(m)
    return {"unique_endpoints_found": len(endpoints), "endpoints": list(endpoints)[:20]}


def run_tshark_analysis(pcap_path):
    if not os.path.exists(pcap_path):
        return {"error": f"PCAP file {pcap_path} not found"}

    cmd = [
        "tshark",
        "-r",
        pcap_path,
        "-T",
        "json",
        "-e",
        "frame.number",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "http.host",
        "-e",
        "http.request.uri",
        "-c",
        "50",
    ]
    env = build_safe_env()

    try:
        res = subprocess.run(
            cmd,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            env=env,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return {"status": "NO_TSHARK_OUTPUT", "stderr": str(e)}

    if res.returncode == 0 and res.stdout:
        try:
            packets = json.loads(res.stdout)
            return {"packet_count": len(packets), "packets": packets[:10]}
        except Exception as e:
            return {"raw_output": res.stdout[:1000], "parse_error": str(e)}
    else:
        return {"status": "NO_TSHARK_OUTPUT", "stderr": res.stderr}


def run_skill(file_path=None, **kwargs):
    if not file_path:
        return {"status": "ERROR", "message": "file_path parameter required"}

    ext = os.path.splitext(file_path)[1].lower()
    if ext == ".csv":
        return {"type": "PCAPdroid_CSV", "data": parse_pcapdroid_csv(file_path)}
    elif ext == ".txt":
        return {"type": "PCAPdroid_TXT", "data": parse_pcapdroid_txt(file_path)}
    elif ext in [".pcap", ".pcapng", ".cap"]:
        return {"type": "TShark_PCAP", "data": run_tshark_analysis(file_path)}
    elif ext == ".har":
        try:
            with open(file_path, "r") as f:
                har_data = json.load(f)
            entries = har_data.get("log", {}).get("entries", [])
            return {
                "type": "HAR_Archive",
                "total_requests": len(entries),
                "sample_urls": [e["request"]["url"] for e in entries[:10]],
            }
        except Exception as e:
            return {"type": "HAR_Archive", "error": str(e)}
    else:
        return parse_pcapdroid_txt(file_path)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        print(json.dumps(run_skill(sys.argv[1]), indent=2))
    else:
        print("Usage: tshark_pcap_skill.py <path_to_file>")
