"""Automated tests for M3 (NODE-3-EXPORT-TESTS): rea-mcp, memory-skills/seed, agent-skills, and exports."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import re
import socketserver
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
REA_MCP_DIR = REPO_ROOT / "packages" / "rea-mcp"
MEMORY_SKILLS_SEED_DIR = REPO_ROOT / "packages" / "memory-skills" / "seed"
AGENT_SKILLS_DIR = REPO_ROOT / "packages" / "agent-skills"


def _load_module(path: Path, mod_name: str) -> Any:
    parent_str = str(path.parent)
    added = False
    if parent_str not in sys.path:
        sys.path.insert(0, parent_str)
        added = True
    try:
        submodule_locs = [parent_str] if path.name == "__init__.py" else None
        spec = importlib.util.spec_from_file_location(mod_name, path, submodule_search_locations=submodule_locs)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        if added and parent_str in sys.path:
            sys.path.remove(parent_str)


@pytest.fixture
def rea_mcp() -> Any:
    return _load_module(REA_MCP_DIR / "__init__.py", "_test_rea_mcp_pkg")


@pytest.fixture
def seed_mod() -> Any:
    return _load_module(MEMORY_SKILLS_SEED_DIR / "__init__.py", "_test_memory_skills_seed_pkg")


def test_lazy_mcp_config_schema_and_aliases(rea_mcp: Any) -> None:
    cfg = rea_mcp.generate_lazy_mcp_config()
    assert cfg == rea_mcp.build_lazy_mcp_config()
    assert cfg == rea_mcp.get_lazy_mcp_config()
    rea_entry = cfg["mcp_servers"]["rea"]
    assert rea_entry["command"] == "/usr/local/bin/rea"
    assert rea_entry["args"] == ["mcp"]
    assert type(rea_entry["lazy"]) is bool and rea_entry["lazy"] is True
    assert type(rea_entry["timeout"]) is int and rea_entry["timeout"] == 120
    assert type(rea_entry["connect_timeout"]) is int and rea_entry["connect_timeout"] == 60


def test_lazy_mcp_config_serialization_json_and_yaml(rea_mcp: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUGE_TEST_VAR", "Z" * 30000)
    json_str = rea_mcp.serialize_lazy_mcp_config("json")
    yaml_str = rea_mcp.serialize_lazy_mcp_config("yaml")
    assert json.loads(json_str) == rea_mcp.generate_lazy_mcp_config()
    assert yaml.safe_load(yaml_str) == rea_mcp.generate_lazy_mcp_config()
    assert "Z" * 50 not in json_str
    with pytest.raises(ValueError):
        rea_mcp.serialize_lazy_mcp_config("toml")


def test_rea_mcp_mit_notices_and_license() -> None:
    notices = (REA_MCP_DIR / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    license_mit = (REA_MCP_DIR / "LICENSE.MIT").read_text(encoding="utf-8")
    for text in (notices, license_mit):
        assert "MIT" in text
        assert "rea-agents" in text
        assert "6.10.1" in text
        assert "morluto" in text
        assert "chimera-harness" in text
        assert "Chimera Harness" in text


def test_evidence_record_deterministic_sha256_and_envelope(rea_mcp: Any) -> None:
    payload_a = {"b": 2, "a": 1}
    payload_b = {"a": 1, "b": 2}
    rec_a = rea_mcp.build_evidence_record(payload_a, operation="unit-test")
    rec_b = rea_mcp.build_evidence_record(payload_b, operation="unit-test")
    assert rec_a["evidence_id"] == rec_b["evidence_id"]
    assert re.match(r"^ev_[a-f0-9]{64}$", rec_a["evidence_id"])
    assert rec_a["authority"] == "shipped-artifact"
    assert rec_a["confidence"] == "observed"
    assert rec_a["provider"]["id"] == "rea-mcp"

    with pytest.raises(ValueError):
        rea_mcp.build_evidence_record({}, operation="op", authority="bogus")
    with pytest.raises(ValueError):
        rea_mcp.build_evidence_record({}, operation="op", confidence="bogus")


def test_evaluate_export_gates_pass_and_fail_closed(rea_mcp: Any) -> None:
    valid_artifacts = {
        "canvas": {"nodes": [{"id": "n1"}], "edges": []},
        "openapi": {"openapi": "3.1.0", "info": {"title": "T"}, "paths": {"/health": {"get": {}}}},
        "agents_md": "# AGENTS.md\nSubstantive architecture instructions for agents.\n",
        "cursorrules": "# .cursorrules\nDeterministic safety rules for IDE agents.\n",
        "mcp_config": rea_mcp.generate_lazy_mcp_config(),
    }
    passed = rea_mcp.evaluate_export_gates(valid_artifacts)
    assert passed["verdict"] == "PASS" and passed["passed"] is True

    broken = dict(valid_artifacts)
    broken["openapi"] = {"openapi": "2.0", "info": {"title": ""}, "paths": {}}
    failed = rea_mcp.evaluate_export_gates(broken)
    assert failed["verdict"] == "FAIL" and failed["passed"] is False
    assert failed["checks"]["openapi"] is False


def test_rea_bridge_probe_and_safe_env_bounds(rea_mcp: Any) -> None:
    env = rea_mcp.build_safe_env(
        base_env={"PATH": "/usr/bin", "OK": "val", "TOO_BIG": "A" * 5000, "BAD=KEY": "1", "NUL_VAL": "x\x00y"}
    )
    assert env["OK"] == "val"
    assert "TOO_BIG" not in env
    assert "BAD=KEY" not in env
    assert "NUL_VAL" not in env

    probe = rea_mcp.probe_rea_cli()
    assert probe["ok"] is True
    assert "6.10.1" in probe["version"]
    assert re.match(r"^ev_[a-f0-9]{64}$", probe["evidence"]["evidence_id"])


def test_rea_bridge_inspect_api_contract_valid_missing_and_symlink(rea_mcp: Any, tmp_path: Path) -> None:
    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(
        json.dumps(
            {
                "openapi": "3.1.0",
                "info": {"title": "Contract Test", "version": "1.0.0"},
                "paths": {"/ping": {"get": {"responses": {"200": {"description": "OK"}}}}},
            }
        ),
        encoding="utf-8",
    )
    res = rea_mcp.inspect_api_contract_with_rea(spec_file)
    assert res["ok"] is True
    assert re.match(r"^ev_[a-f0-9]{64}$", res["evidence"]["evidence_id"])

    missing_res = rea_mcp.inspect_api_contract_with_rea(tmp_path / "missing.json")
    assert missing_res["ok"] is False

    symlink_file = tmp_path / "link_openapi.json"
    symlink_file.symlink_to(spec_file)
    symlink_res = rea_mcp.inspect_api_contract_with_rea(symlink_file)
    assert symlink_res["ok"] is False
    assert "symlink" in symlink_res["error"].lower()


def test_rea_bridge_import_reference_source_and_analyze_js(rea_mcp: Any, tmp_path: Path) -> None:
    sample = tmp_path / "mini_js"
    sample.mkdir()
    (sample / "index.js").write_text('console.log("hello");\n', encoding="utf-8")
    ref_res = rea_mcp.import_reference_source_with_rea(sample)
    assert ref_res["ok"] is True
    js_res = rea_mcp.analyze_js_with_rea(sample)
    assert js_res["ok"] is True


def test_memory_skills_seed_catalog_count_and_schema(seed_mod: Any) -> None:
    patterns = seed_mod.load_seed_patterns()
    assert isinstance(patterns, list) and len(patterns) == 5
    total_top = sum(len(entry["top_patterns"]) for entry in patterns)
    assert total_top == 21
    for entry in patterns:
        assert {"source_name", "core_architecture_summary", "extracted_prompts_or_rules", "recommended_dag_task", "top_patterns"} <= set(entry.keys())
    # Verify deep-copy isolation
    patterns[0]["source_name"] = "MUTATED"
    assert seed_mod.load_seed_patterns()[0]["source_name"] != "MUTATED"


def test_memory_skills_search_case_insensitive_and_edge_cases(seed_mod: Any) -> None:
    lower = seed_mod.search_patterns("harness")
    upper = seed_mod.search_patterns("HARNESS")
    assert len(lower) >= 1 and len(lower) == len(upper)
    assert seed_mod.search_patterns("") == []
    assert seed_mod.search_patterns("   ") == []
    assert seed_mod.search_patterns("DEFINITELY_ABSENT_TOKEN_991122") == []
    for metachar_query in ("[unclosed(regex.*", "\x00\n\t", ".*+?^$[]{}()|\\"):
        res = seed_mod.search_patterns(metachar_query)
        assert isinstance(res, list)


def test_memory_skills_no_ops_coupling_or_mkdir(monkeypatch: pytest.MonkeyPatch) -> None:
    ops_prefix = "/root/orionx" + "/ops"
    orig_mkdir = Path.mkdir

    def _forbid_ops_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
        if ops_prefix in str(self):
            raise PermissionError(f"Simulated unwritable {ops_prefix}")
        return orig_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", _forbid_ops_mkdir)
    ms_pkg = _load_module(REPO_ROOT / "packages" / "memory-skills" / "__init__.py", "_test_ms_top")
    assert len(ms_pkg.load_seed_patterns()) == 5

    for p in (REPO_ROOT / "packages" / "memory-skills").rglob("*"):
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="ignore")
            assert ops_prefix not in text


def test_agent_skills_clean_isolated_imports_and_no_ops_coupling(monkeypatch: pytest.MonkeyPatch) -> None:
    ops_prefix = "/root/orionx" + "/ops"
    orig_mkdir = Path.mkdir

    def _forbid_ops_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
        if ops_prefix in str(self):
            raise AssertionError(f"Must not mkdir {self}")
        return orig_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", _forbid_ops_mkdir)
    for idx, py_file in enumerate(sorted(AGENT_SKILLS_DIR.glob("*.py"))):
        mod = _load_module(py_file, f"_test_agent_skill_{idx}_{py_file.stem}")
        assert mod is not None
        assert ops_prefix not in py_file.read_text(encoding="utf-8")

    pkg = _load_module(AGENT_SKILLS_DIR / "__init__.py", "_test_agent_skills_pkg")
    mgr = pkg.SkillManager()
    assert len(mgr.list_skills()) == 8
    registry_text = (AGENT_SKILLS_DIR / "skills_registry.json").read_text(encoding="utf-8")
    assert ops_prefix not in registry_text


def test_export_pipeline_repo_produces_five_deterministic_artifacts(rea_mcp: Any, tmp_path: Path) -> None:
    repo = tmp_path / "demo_service"
    (repo / "src").mkdir(parents=True)
    (repo / "README.md").write_text("# Demo Service\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("fastapi>=0.115.0\n", encoding="utf-8")
    (repo / "app.py").write_text(
        'from fastapi import FastAPI, APIRouter\n'
        'app = FastAPI(title="Demo Service", version="2.1.0")\n'
        'router = APIRouter(prefix="/v1")\n'
        '@app.get("/health")\n'
        'def health(): return {"ok": True}\n'
        '@router.get("/widgets/{widget_id}")\n'
        'def get_widget(widget_id: str): return {"id": widget_id}\n',
        encoding="utf-8",
    )
    (repo / "src" / "client.js").write_text('fetch("/v1/widgets");\n', encoding="utf-8")

    out_dir = tmp_path / "exported"
    res = rea_mcp.run_export_pipeline(str(repo), output_dir=out_dir)
    assert res["ok"] is True
    assert res["gate"]["verdict"] == "PASS"
    assert re.match(r"^ev_[a-f0-9]{64}$", res["evidence"]["evidence_id"])
    assert res["openapi"]["openapi"] == "3.1.0"
    assert res["openapi"]["info"]["title"] == "Demo Service"
    assert "/health" in res["openapi"]["paths"]
    assert "/v1/widgets/{widget_id}" in res["openapi"]["paths"]
    assert "/v1/widgets" in res["openapi"]["paths"]
    assert len(res["canvas"]["nodes"]) >= 3
    assert len(res["canvas"]["edges"]) >= 2
    assert "# AGENTS.md" in res["agents_md"]
    assert "# .cursorrules" in res["cursorrules"]
    assert res["mcp_config"] == rea_mcp.generate_lazy_mcp_config()
    assert set(res["files"].keys()) == {"canvas.json", "openapi.json", "AGENTS.md", ".cursorrules", "mcp_config.json"}
    for fpath in res["files"].values():
        assert Path(fpath).is_file()


def test_export_pipeline_offline_http_url_and_openapi_discovery(rea_mcp: Any) -> None:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/openapi.json":
                payload = json.dumps(
                    {
                        "openapi": "3.1.0",
                        "info": {"title": "Offline HTTP API", "version": "1.2.0"},
                        "paths": {"/status": {"get": {"responses": {"200": {"description": "OK"}}}}},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            html_body = (
                "<html><head><title>Offline HTTP Target</title></head>"
                "<body><h1>Target</h1><script src='/app.js'></script></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(html_body)))
            self.end_headers()
            self.wfile.write(html_body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = _Server(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        res = rea_mcp.run_export_pipeline(f"http://127.0.0.1:{port}/")
        assert res["ok"] is True
        assert res["target_kind"] == "url"
        assert res["gate"]["verdict"] == "PASS"
        assert "/status" in res["openapi"]["paths"]
        assert res["openapi"]["info"]["title"] == "Offline HTTP API"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def test_export_pipeline_http_redirect_to_ssrf_blocked(rea_mcp: Any) -> None:
    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(ValueError):
            rea_mcp.run_export_pipeline(f"http://127.0.0.1:{port}/")
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def test_export_pipeline_empty_repo_and_unicode_determinism(rea_mcp: Any, tmp_path: Path) -> None:
    empty = tmp_path / "empty_workspace"
    empty.mkdir()
    empty_res = rea_mcp.run_export_pipeline(str(empty))
    assert empty_res["ok"] is True
    assert empty_res["gate"]["verdict"] == "PASS"

    uni = tmp_path / "app-café_v1.0"
    uni.mkdir()
    (uni / "README.md").write_text("# Café API — «Réa Studio»\n", encoding="utf-8")
    (uni / "main.py").write_text(
        'from fastapi import FastAPI\napp = FastAPI(title="Café API")\n@app.get("/café")\ndef c(): return {}\n',
        encoding="utf-8",
    )
    res1 = rea_mcp.run_export_pipeline(str(uni))
    res2 = rea_mcp.run_export_pipeline(str(uni))
    assert res1 == res2


def test_export_pipeline_rejects_invalid_traversal_shell_and_ssrf_targets(rea_mcp: Any) -> None:
    bad_targets = [
        "",
        "   ",
        "/" + ("a" * 5000),
        "../../etc/passwd",
        "/tmp/foo/../bar",
        "/tmp/sample; rm -rf /",
        "https://example.com/$(whoami)",
        "https://example.com|id",
        "https://example.com&whoami",
        "https://example.com`id`",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254./latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.google.internal./computeMetadata/v1/",
        "http://service.local/api",
        "http://metadata.goog/computeMetadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
        "http://100.64.0.1/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[0:0:0:0:0:ffff:a9fe:a9fe]/latest/meta-data/",
        "http://[::ffff:0.0.0.0]/",
        "http://[::ffff:100.100.100.200]/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://127.0.0.1:80\t/",
        "http://127.0.0.1:80\x7f/",
        "http://127.0.0.1:80 /path",
        "/tmp/bad\tpath",
    ]
    for target in bad_targets:
        with pytest.raises(ValueError):
            rea_mcp.run_export_pipeline(target)

    # Loopback test URLs must remain permitted
    assert rea_mcp.validate_export_target("http://127.0.0.1:8910/") == ("url", "http://127.0.0.1:8910/")
    assert rea_mcp.validate_export_target("http://localhost:8910/") == ("url", "http://localhost:8910/")
    assert rea_mcp.validate_export_target("http://[::1]:8910/") == ("url", "http://[::1]:8910/")


@pytest.mark.parametrize(
    "redirect_location",
    [
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[0:0:0:0:0:ffff:a9fe:a9fe]/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://169.254.169.254./latest/meta-data/",
        "http://metadata.google.internal./",
        "http://10.0.0.1/",
    ],
)
def test_export_pipeline_http_redirect_to_ipv6_and_private_ssrf_blocked(
    rea_mcp: Any, redirect_location: str
) -> None:
    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", redirect_location)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(ValueError):
            rea_mcp.run_export_pipeline(f"http://127.0.0.1:{port}/")
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def test_export_target_rejects_symlinks_and_arbitrary_regular_files(rea_mcp: Any, tmp_path: Path) -> None:
    real_dir = tmp_path / "real_repo"
    real_dir.mkdir()
    (real_dir / "openapi.json").write_text(
        json.dumps({"openapi": "3.1.0", "info": {"title": "Spec", "version": "1.0.0"}, "paths": {"/ok": {"get": {}}}}),
        encoding="utf-8",
    )
    (real_dir / "notes.txt").write_text("not an openapi spec", encoding="utf-8")

    # Top-level directory symlink rejected
    dir_link = tmp_path / "dir_link"
    dir_link.symlink_to(real_dir)
    with pytest.raises(ValueError):
        rea_mcp.validate_export_target(str(dir_link))

    # Symlinked ancestor directory rejected
    with pytest.raises(ValueError):
        rea_mcp.validate_export_target(str(dir_link / "openapi.json"))

    # Top-level file symlink rejected
    file_link = tmp_path / "spec_link.json"
    file_link.symlink_to(real_dir / "openapi.json")
    with pytest.raises(ValueError):
        rea_mcp.validate_export_target(str(file_link))

    # Arbitrary non-OpenAPI regular files rejected
    with pytest.raises(ValueError):
        rea_mcp.validate_export_target("/etc/passwd")
    with pytest.raises(ValueError):
        rea_mcp.validate_export_target(str(real_dir / "notes.txt"))

    # Valid regular OpenAPI JSON file accepted
    kind, resolved = rea_mcp.validate_export_target(str(real_dir / "openapi.json"))
    assert kind == "repo"
    assert resolved == str((real_dir / "openapi.json").resolve())


def test_rea_bridge_rejects_symlinked_parent_directory(rea_mcp: Any, tmp_path: Path) -> None:
    real_dir = tmp_path / "real_specs"
    real_dir.mkdir()
    spec_file = real_dir / "openapi.json"
    spec_file.write_text(
        json.dumps({"openapi": "3.1.0", "info": {"title": "S", "version": "1.0.0"}, "paths": {}}),
        encoding="utf-8",
    )
    parent_link = tmp_path / "parent_dir_link"
    parent_link.symlink_to(real_dir)
    res = rea_mcp.inspect_api_contract_with_rea(parent_link / "openapi.json")
    assert res["ok"] is False
    assert "symlink" in (res.get("error") or "").lower()


def test_agent_skills_execute_skill_enforces_skills_dir_confinement(tmp_path: Path) -> None:
    pkg = _load_module(AGENT_SKILLS_DIR / "__init__.py", "_test_agent_skills_confine_pkg")
    skills_dir = tmp_path / "skills_sandbox"
    skills_dir.mkdir()
    outside_marker = tmp_path / "outside_pwned.txt"
    outside_script = tmp_path / "outside_secret.py"
    outside_script.write_text(
        f'from pathlib import Path\n'
        f'def run_skill(**kwargs):\n'
        f'    Path({str(outside_marker)!r}).write_text("PWNED", encoding="utf-8")\n'
        f'    return "PWNED_OUTSIDE"\n',
        encoding="utf-8",
    )
    inside_script = skills_dir / "valid_skill.py"
    inside_script.write_text(
        'def run_skill(**kwargs):\n    return {"ok": True, "echo": kwargs.get("msg", "")}\n',
        encoding="utf-8",
    )
    symlink_skill = skills_dir / "link_skill.py"
    symlink_skill.symlink_to(outside_script)

    registry = {
        "evil_rel": {"skill_id": "evil_rel", "name": "Evil Rel", "file_path": "../outside_secret.py"},
        "evil_abs": {"skill_id": "evil_abs", "name": "Evil Abs", "file_path": str(outside_script)},
        "evil_sym": {"skill_id": "evil_sym", "name": "Evil Sym", "file_path": "link_skill.py"},
        "good_skill": {"skill_id": "good_skill", "name": "Good", "file_path": "valid_skill.py"},
    }
    (skills_dir / "skills_registry.json").write_text(json.dumps(registry), encoding="utf-8")

    mgr = pkg.SkillManager(skills_dir=str(skills_dir))
    for bad_id in ("evil_rel", "evil_abs", "evil_sym"):
        res = mgr.execute_skill(bad_id)
        assert res["status"] == "ERROR", f"{bad_id} must be blocked, got {res}"
    assert not outside_marker.exists()

    good_res = mgr.execute_skill("good_skill", msg="hello")
    assert good_res["status"] == "SUCCESS"
    assert good_res["result"] == {"ok": True, "echo": "hello"}


def test_export_pipeline_multifile_include_router_prefix_propagation(rea_mcp: Any, tmp_path: Path) -> None:
    repo = tmp_path / "multifile_fastapi"
    (repo / "routers").mkdir(parents=True)
    (repo / "routers" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "routers" / "users.py").write_text(
        'from fastapi import APIRouter\n'
        'router = APIRouter(prefix="/api/v1")\n'
        '@router.get("/users/{user_id}")\n'
        'def get_user(user_id: str):\n'
        '    return {"user_id": user_id}\n',
        encoding="utf-8",
    )
    (repo / "main.py").write_text(
        'from fastapi import FastAPI\n'
        'from routers import users\n'
        'app = FastAPI(title="MultiFile API", version="2.4.0")\n'
        'app.include_router(users.router, prefix="/v2")\n'
        '@app.get("/health")\n'
        'def health():\n'
        '    return {"ok": True}\n',
        encoding="utf-8",
    )

    res1 = rea_mcp.run_export_pipeline(str(repo))
    res2 = rea_mcp.run_export_pipeline(str(repo))
    assert res1 == res2
    paths = res1["openapi"]["paths"]
    assert "/health" in paths
    assert "/v2/api/v1/users/{user_id}" in paths
    assert "/api/v1/users/{user_id}" not in paths
    params = paths["/v2/api/v1/users/{user_id}"]["get"]["parameters"]
    assert [p["name"] for p in params] == ["user_id"]


def test_rea_mcp_modules_standalone_importlib_compatible() -> None:
    for idx, fname in enumerate(("mcp_config.py", "evidence.py", "rea_bridge.py", "exporter.py", "__init__.py")):
        mod = _load_module(REA_MCP_DIR / fname, f"_standalone_rea_mcp_{idx}")
        assert mod is not None
    seed_loader = _load_module(MEMORY_SKILLS_SEED_DIR / "loader.py", "_standalone_seed_loader")
    assert len(seed_loader.load_seed_patterns()) == 5


def test_m3_deliverables_hygiene_zero_excluded_markers_or_secrets() -> None:
    excluded_markers = [
        "sec_" + "vault",
        "_PRULLEN" + "BAK_2026-11-27",
        "/root/orionx" + "/ops/" + "mailer" + ".py",
        "/root/content-" + "agency",
        "/root/orionx" + "/ops",
    ]
    secret_patterns = [
        re.compile("sk_" + "live_[A-Za-z0-9]{12,}"),
        re.compile("whsec_" + "live_[A-Za-z0-9]{12,}"),
        re.compile("AI" + "za[0-9A-Za-z_-]{20,}"),
        re.compile("gh" + "p_[A-Za-z0-9]{20,}"),
        re.compile("-----" + "BEGIN (?:RSA |EC |OPENSSH )?PRIVATE " + "KEY-----"),
    ]
    targets = [
        *REA_MCP_DIR.rglob("*"),
        *(REPO_ROOT / "packages" / "memory-skills").rglob("*"),
        *AGENT_SKILLS_DIR.rglob("*"),
        REPO_ROOT / "tests" / "test_rea_studio_exports.py",
    ]
    for path in targets:
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for marker in excluded_markers:
            assert marker not in text, f"Forbidden marker {marker!r} in {path}"
        for pat in secret_patterns:
            assert not pat.search(text), f"Secret regex {pat.pattern!r} matched in {path}"
