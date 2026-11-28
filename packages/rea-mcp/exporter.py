"""Security-validated, deterministic v1 export pipeline for REA Studio."""

from __future__ import annotations

import ast
import html.parser
import importlib.util
import ipaddress
import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    from .evidence import build_evidence_record, evaluate_export_gates
    from .mcp_config import generate_lazy_mcp_config
    from .rea_bridge import inspect_api_contract_with_rea
except ImportError:
    import sys

    _PKG_DIR = str(Path(__file__).resolve().parent)
    if _PKG_DIR not in sys.path:
        sys.path.insert(0, _PKG_DIR)
    from evidence import build_evidence_record, evaluate_export_gates
    from mcp_config import generate_lazy_mcp_config
    from rea_bridge import inspect_api_contract_with_rea

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MAX_TARGET_LEN = 4096
MAX_WALK_FILES = 500
MAX_FILE_BYTES = 262144
MAX_HTTP_BYTES = 2 * 1024 * 1024
HTTP_TIMEOUT_SECONDS = 10.0

IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".pytest_cache",
        "dist",
        "build",
    }
)

SHELL_META_RE = re.compile(r"[;|&`><\n\r\x00]|\$\(")
BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "100.100.100.200",
    }
)
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head")

_JS_CALL_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|(?:app|router)\.(?:get|post|put|patch|delete))\(\s*['"`](/[^'"`\s)]+)['"`]""",
    re.IGNORECASE,
)


_LINK_LOCAL_V4 = ipaddress.IPv4Network("169.254.0.0/16")
_CGNAT_V4 = ipaddress.IPv4Network("100.64.0.0/10")
_ULA_V6 = ipaddress.IPv6Network("fc00::/7")


def _has_control_or_nul(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj.is_loopback:
        return False
    if (
        ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj in _LINK_LOCAL_V4 or ip_obj in _CGNAT_V4
    return ip_obj in _ULA_V6


def _validate_http_url(url: str) -> str:
    if not isinstance(url, str) or not url:
        raise ValueError("URL target must be a non-empty string")
    if _has_control_or_nul(url) or any(ch.isspace() for ch in url):
        raise ValueError("URL target contains forbidden control characters or whitespace")
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme {scheme!r}; only http/https allowed")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"URL missing hostname: {url!r}")
    if host in BLOCKED_METADATA_HOSTS or host.endswith(".internal") or host.endswith(".local"):
        raise ValueError(f"Blocked SSRF metadata host: {host!r}")

    host_for_ip = host.split("%", 1)[0]
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host_for_ip)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_blocked_ip(ip_obj):
            raise ValueError(f"Blocked SSRF IP target: {host!r}")
    elif host != "localhost":
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80))
            for info in infos:
                addr_str = str(info[4][0]).split("%", 1)[0]
                try:
                    resolved_ip = ipaddress.ip_address(addr_str)
                except ValueError:
                    continue
                if _is_blocked_ip(resolved_ip):
                    raise ValueError(f"Blocked SSRF resolved IP {addr_str!r} for {host!r}")
        except OSError:
            pass
    return url


def validate_export_target(target: str) -> tuple[str, str]:
    """Validate and classify export target as ('repo'|'url', normalized_target)."""
    if not isinstance(target, str):
        raise ValueError("Export target must be a string")
    if _has_control_or_nul(target):
        raise ValueError("Export target contains forbidden control characters")
    raw = target.strip()
    if not raw:
        raise ValueError("Export target cannot be empty or whitespace")
    if len(raw) > MAX_TARGET_LEN:
        raise ValueError(f"Export target exceeds max length ({MAX_TARGET_LEN})")
    if SHELL_META_RE.search(raw):
        raise ValueError("Export target contains forbidden shell metacharacters or control characters")

    lower = raw.lower()
    if "://" in raw or lower.startswith(("http:", "https:", "file:", "ftp:", "gopher:", "javascript:", "data:")):
        if "://" not in raw:
            raise ValueError(f"Invalid or unsupported URI scheme in target: {raw!r}")
        normalized_url = _validate_http_url(raw)
        return "url", normalized_url

    parts = Path(raw).parts
    if ".." in parts or "/../" in raw or raw == ".." or raw.startswith("../") or raw.endswith("/.."):
        raise ValueError(f"Path traversal rejected in target: {raw!r}")

    abs_path = Path(os.path.abspath(raw))
    if any(ancestor.is_symlink() for ancestor in (abs_path, *abs_path.parents)):
        raise ValueError(f"Symlink path or symlinked ancestor rejected: {raw!r}")

    real_path = os.path.realpath(abs_path)
    if not os.path.exists(real_path):
        raise ValueError(f"Target path does not exist: {raw!r}")
    if os.path.isdir(real_path):
        return "repo", real_path
    if os.path.isfile(real_path):
        if Path(real_path).suffix.lower() not in {".json", ".yaml", ".yml"}:
            raise ValueError(
                f"Unsupported regular-file target (expected directory or .json/.yaml/.yml spec): {raw!r}"
            )
        return "repo", real_path
    raise ValueError(f"Target path must be a directory or OpenAPI spec file: {raw!r}")


class _SSRFRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        _validate_http_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_url_bytes(url: str) -> tuple[int, str, bytes]:
    _validate_http_url(url)
    opener = urllib.request.build_opener(_SSRFRedirectHandler)
    req = urllib.request.Request(url, headers={"User-Agent": "REA-Studio-Exporter/1.0"})
    with opener.open(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
        final_url = resp.geturl()
        _validate_http_url(final_url)
        status = getattr(resp, "status", 200)
        ctype = str(resp.headers.get("Content-Type", ""))
        data = resp.read(MAX_HTTP_BYTES)
        return int(status), ctype, data


class _HTMLSummaryParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._tag_stack: list[str] = []
        self.title_parts: list[str] = []
        self.headings: list[str] = []
        self.links: list[str] = []
        self.scripts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        low = tag.lower()
        self._tag_stack.append(low)
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if low == "a" and attr_map.get("href"):
            self.links.append(attr_map["href"].strip())
        elif low == "script" and attr_map.get("src"):
            self.scripts.append(attr_map["src"].strip())

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if self._tag_stack and self._tag_stack[-1] == low:
            self._tag_stack.pop()

    def handle_data(self, data: str) -> None:
        text = data.strip()
        if not text:
            return
        if "title" in self._tag_stack:
            self.title_parts.append(text)
        elif "h1" in self._tag_stack:
            self.headings.append(text)


def _load_seeded_patterns() -> list[dict[str, Any]]:
    seed_init = REPO_ROOT / "packages" / "memory-skills" / "seed" / "__init__.py"
    if not seed_init.is_file():
        return []
    spec = importlib.util.spec_from_file_location("_rea_mcp_seed_loader", seed_init)
    if spec is None or spec.loader is None:
        return []
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    loader = getattr(mod, "load_seed_patterns", None)
    if callable(loader):
        patterns = loader()
        if isinstance(patterns, list):
            return patterns
    return []


def _join_url_prefix(prefix: str, route_path: str) -> str:
    if not prefix:
        return route_path if route_path.startswith("/") else f"/{route_path}"
    if not route_path:
        return prefix if prefix.startswith("/") else f"/{prefix}"
    joined = f"{prefix.rstrip('/')}/{route_path.lstrip('/')}"
    return joined if joined.startswith("/") else f"/{joined}"


def _attr_chain(expr: ast.AST) -> list[str]:
    parts: list[str] = []
    cur: ast.AST = expr
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return parts
    return []


def _rel_path_to_module(rel_path: str) -> tuple[str, list[str]]:
    p = Path(rel_path)
    mod_parts = list(p.with_suffix("").parts)
    if mod_parts and mod_parts[-1] == "__init__":
        pkg_parts = mod_parts[:-1]
        return ".".join(pkg_parts), pkg_parts
    return ".".join(mod_parts), mod_parts[:-1]


def _analyze_python_file(py_source: str, rel_path: str) -> dict[str, Any]:
    title: str | None = None
    version: str | None = None
    routes: list[dict[str, Any]] = []
    router_prefixes: dict[str, str] = {}
    imports: dict[str, tuple[str, str | None]] = {}
    include_calls: list[dict[str, Any]] = []
    mod_name, pkg_parts = _rel_path_to_module(rel_path)

    try:
        tree = ast.parse(py_source, filename=rel_path)
    except SyntaxError:
        return {
            "module": mod_name,
            "title": title,
            "version": version,
            "routes": routes,
            "router_vars": set(),
            "imports": imports,
            "include_calls": include_calls,
        }

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    imports[alias.asname] = (alias.name, None)
                else:
                    top = alias.name.split(".", 1)[0]
                    imports[top] = (top, None)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                trim = node.level - 1
                base_parts = pkg_parts[: len(pkg_parts) - trim] if trim <= len(pkg_parts) else []
                full_mod = ".".join([*base_parts, *([node.module] if node.module else [])])
            else:
                full_mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                if full_mod:
                    imports[local_name] = (full_mod, alias.name)
                else:
                    imports[local_name] = (alias.name, None)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            func = node.value.func
            func_name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")
            if func_name == "FastAPI":
                for kw in node.value.keywords:
                    if kw.arg == "title" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        title = kw.value.value
                    elif kw.arg == "version" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        version = kw.value.value
            elif func_name == "APIRouter":
                prefix = ""
                for kw in node.value.keywords:
                    if kw.arg == "prefix" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        prefix = kw.value.value
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        router_prefixes[tgt.id] = prefix
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "include_router"
            and node.args
        ):
            target_parts = _attr_chain(node.args[0])
            if target_parts:
                parent_name = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                inc_prefix = ""
                for kw in node.keywords:
                    if kw.arg == "prefix" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        inc_prefix = kw.value.value
                        break
                include_calls.append(
                    {
                        "parent": parent_name,
                        "target_parts": target_parts,
                        "prefix": inc_prefix,
                    }
                )

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            method_attr = dec.func.attr.lower()
            owner_name = dec.func.value.id if isinstance(dec.func.value, ast.Name) else ""
            if method_attr in HTTP_METHODS:
                methods = [method_attr]
            elif method_attr == "route":
                methods = ["get"]
                for kw in dec.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        parsed_m = [
                            str(elt.value).lower()
                            for elt in kw.value.elts
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                        ]
                        if parsed_m:
                            methods = parsed_m
            else:
                continue

            raw_route = None
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                raw_route = dec.args[0].value
            else:
                for kw in dec.keywords:
                    if kw.arg == "path" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        raw_route = kw.value.value
                        break
            if raw_route is not None:
                prefix = router_prefixes.get(owner_name, "")
                full_path = _join_url_prefix(prefix, raw_route) if prefix else raw_route
                if not full_path.startswith("/"):
                    full_path = "/" + full_path
                params = re.findall(r"\{([A-Za-z0-9_]+)\}", full_path)
                for m in methods:
                    routes.append(
                        {
                            "path": full_path,
                            "method": m,
                            "operation_id": f"{m}_{node.name}",
                            "summary": f"{m.upper()} {full_path} ({node.name})",
                            "parameters": params,
                            "source": rel_path,
                            "owner": owner_name,
                            "module": mod_name,
                        }
                    )
    return {
        "module": mod_name,
        "title": title,
        "version": version,
        "routes": routes,
        "router_vars": set(router_prefixes.keys()),
        "imports": imports,
        "include_calls": include_calls,
    }


def _extract_python_routes(py_source: str, rel_path: str) -> tuple[str | None, str | None, list[dict[str, Any]]]:
    info = _analyze_python_file(py_source, rel_path)
    routes = [{k: v for k, v in r.items() if k not in ("owner", "module")} for r in info["routes"]]
    return info["title"], info["version"], routes


def _walk_repo_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            collected.append(fpath)
            if len(collected) >= MAX_WALK_FILES:
                return collected
    return collected


def _resolve_module_name(candidate: str, known_modules: set[str]) -> str:
    if candidate in known_modules:
        return candidate
    suffix = f".{candidate}"
    matches = [m for m in sorted(known_modules) if m.endswith(suffix)]
    if len(matches) == 1:
        return matches[0]
    return candidate


def _resolve_include_target(
    source_mod: str,
    target_parts: list[str],
    imports: dict[str, tuple[str, str | None]],
    known_modules: set[str],
) -> tuple[str, str]:
    if len(target_parts) == 1:
        name = target_parts[0]
        if name in imports:
            mod_cand, sym_cand = imports[name]
            resolved = _resolve_module_name(mod_cand, known_modules)
            return resolved, sym_cand or "router"
        return source_mod, name

    head = target_parts[0]
    tail = target_parts[1:]
    if head in imports:
        mod_cand, sym_cand = imports[head]
        if sym_cand:
            combined_mod = f"{mod_cand}.{sym_cand}" if mod_cand else sym_cand
            resolved_combined = _resolve_module_name(combined_mod, known_modules)
            if resolved_combined in known_modules:
                return resolved_combined, ".".join(tail)
        resolved = _resolve_module_name(mod_cand, known_modules)
        if resolved in known_modules:
            return resolved, ".".join(tail)

    dotted_prefix = ".".join(target_parts[:-1])
    resolved_prefix = _resolve_module_name(dotted_prefix, known_modules)
    return resolved_prefix, target_parts[-1]


def _inspect_repo(real_path: str) -> dict[str, Any]:
    root = Path(real_path)
    files = _walk_repo_files(root)
    base_dir = root.parent if root.is_file() else root

    title: str | None = None
    version = "1.0.0"
    deps: list[str] = []
    modules: list[str] = []
    routes: list[dict[str, Any]] = []
    py_analyses: list[dict[str, Any]] = []
    existing_openapi_paths: dict[str, Any] = {}
    rea_contract_result: dict[str, Any] | None = None

    for fpath in files:
        rel = str(fpath.relative_to(base_dir))
        modules.append(rel)
        try:
            size = fpath.stat().st_size
        except OSError:
            continue
        if size > MAX_FILE_BYTES:
            continue
        text = fpath.read_text(encoding="utf-8", errors="replace")

        if fpath.name.lower() == "readme.md" and not title:
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("#"):
                    title = stripped.lstrip("#").strip()
                    break
        elif fpath.name == "requirements.txt":
            for line in text.splitlines():
                clean = line.strip()
                if clean and not clean.startswith("#"):
                    deps.append(clean)
        elif fpath.name == "package.json":
            try:
                pkg = json.loads(text)
                if isinstance(pkg, dict):
                    if not title and isinstance(pkg.get("name"), str):
                        title = pkg["name"]
                    if isinstance(pkg.get("version"), str):
                        version = pkg["version"]
                    for dep_key in ("dependencies", "devDependencies"):
                        dep_map = pkg.get(dep_key)
                        if isinstance(dep_map, dict):
                            deps.extend(sorted(dep_map.keys()))
            except json.JSONDecodeError:
                pass
        elif fpath.name == "openapi.json":
            try:
                spec_data = json.loads(text)
                if isinstance(spec_data, dict):
                    info = spec_data.get("info")
                    if isinstance(info, dict):
                        title = str(info.get("title") or title or "") or title
                        version = str(info.get("version") or version)
                    if isinstance(spec_data.get("paths"), dict):
                        existing_openapi_paths.update(spec_data["paths"])
                    rea_contract_result = inspect_api_contract_with_rea(fpath)
            except json.JSONDecodeError:
                pass
        elif fpath.suffix.lower() == ".py":
            py_info = _analyze_python_file(text, rel)
            if py_info["title"]:
                title = py_info["title"]
            if py_info["version"]:
                version = py_info["version"]
            py_analyses.append(py_info)
        elif fpath.suffix.lower() in (".js", ".ts", ".jsx", ".tsx"):
            for match in _JS_CALL_RE.findall(text):
                routes.append(
                    {
                        "path": match,
                        "method": "get",
                        "operation_id": f"js_ref_{re.sub(r'[^a-zA-Z0-9_]+', '_', match).strip('_') or 'root'}",
                        "summary": f"Client/JS endpoint reference {match}",
                        "parameters": re.findall(r"\{([A-Za-z0-9_]+)\}", match),
                        "source": rel,
                    }
                )

    known_modules = {info["module"] for info in py_analyses if info["module"]}
    known_routers = {
        (info["module"], rvar)
        for info in py_analyses
        for rvar in info["router_vars"]
    }
    router_mounts: dict[tuple[str, str], list[tuple[tuple[str, str] | None, str]]] = {}
    for info in py_analyses:
        src_mod = info["module"]
        for inc in info["include_calls"]:
            tgt_mod, tgt_sym = _resolve_include_target(
                src_mod, inc["target_parts"], info["imports"], known_modules
            )
            parent_key = (
                (src_mod, inc["parent"])
                if (src_mod, inc["parent"]) in known_routers
                else None
            )
            router_mounts.setdefault((tgt_mod, tgt_sym), []).append((parent_key, inc["prefix"]))

    def _expand_prefixes(key: tuple[str, str], seen: frozenset[tuple[str, str]]) -> list[str]:
        if key not in router_mounts or key in seen or len(seen) >= 10:
            return [""]
        out: list[str] = []
        for parent_key, inc_prefix in router_mounts[key]:
            if parent_key is None or parent_key in seen:
                out.append(inc_prefix)
            else:
                for parent_prefix in _expand_prefixes(parent_key, seen | {key}):
                    if parent_prefix and inc_prefix:
                        out.append(_join_url_prefix(parent_prefix, inc_prefix))
                    else:
                        out.append(parent_prefix or inc_prefix)
        return sorted(set(out)) or [""]

    for info in py_analyses:
        for r in info["routes"]:
            key = (r["module"], r["owner"])
            mount_prefixes = _expand_prefixes(key, frozenset())
            for mp in mount_prefixes:
                full_path = _join_url_prefix(mp, r["path"]) if mp else r["path"]
                if not full_path.startswith("/"):
                    full_path = "/" + full_path
                params = re.findall(r"\{([A-Za-z0-9_]+)\}", full_path)
                routes.append(
                    {
                        "path": full_path,
                        "method": r["method"],
                        "operation_id": r["operation_id"],
                        "summary": f"{r['method'].upper()} {full_path} ({r['operation_id'].split('_', 1)[-1]})",
                        "parameters": params,
                        "source": r["source"],
                    }
                )

    project_title = title or root.name or "REA Studio Export"
    return {
        "title": project_title,
        "version": version,
        "modules": sorted(modules),
        "dependencies": sorted(set(deps)),
        "routes": sorted(routes, key=lambda r: (r["path"], r["method"], r["source"])),
        "existing_openapi_paths": existing_openapi_paths,
        "rea_contract_checked": bool(rea_contract_result and rea_contract_result.get("ok")),
    }


def _inspect_url(url: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    base_root = f"{parsed.scheme}://{parsed.netloc}"

    status, ctype, raw_bytes = _fetch_url_bytes(url)
    text = raw_bytes.decode("utf-8", errors="replace")
    title = parsed.hostname or "HTTP Target"
    version = "1.0.0"
    modules: list[str] = [url]
    routes: list[dict[str, Any]] = []
    existing_openapi_paths: dict[str, Any] = {}

    if "json" in ctype.lower() or text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
            if isinstance(doc, dict) and "paths" in doc:
                info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
                title = str(info.get("title") or title)
                version = str(info.get("version") or version)
                if isinstance(doc.get("paths"), dict):
                    existing_openapi_paths.update(doc["paths"])
        except json.JSONDecodeError:
            pass
    else:
        parser = _HTMLSummaryParser()
        parser.feed(text)
        if parser.title_parts:
            title = " ".join(parser.title_parts).strip()
        elif parser.headings:
            title = parser.headings[0].strip()

        req_path = parsed.path or "/"
        routes.append(
            {
                "path": req_path,
                "method": "get",
                "operation_id": "get_target_root",
                "summary": f"GET {req_path} (HTTP {status})",
                "parameters": [],
                "source": url,
            }
        )
        for src in sorted(set(parser.scripts)):
            modules.append(urllib.parse.urljoin(url, src))

        probe_candidates = [f"{base_root}/openapi.json"]
        for link in parser.links:
            if "openapi.json" in link.lower():
                probe_candidates.append(urllib.parse.urljoin(url, link))

        for probe_url in dict.fromkeys(probe_candidates):
            try:
                p_status, _p_ctype, p_bytes = _fetch_url_bytes(probe_url)
                if p_status == 200:
                    spec_doc = json.loads(p_bytes.decode("utf-8", errors="replace"))
                    if isinstance(spec_doc, dict) and isinstance(spec_doc.get("paths"), dict):
                        info = spec_doc.get("info") if isinstance(spec_doc.get("info"), dict) else {}
                        title = str(info.get("title") or title)
                        version = str(info.get("version") or version)
                        existing_openapi_paths.update(spec_doc["paths"])
                        modules.append(probe_url)
                        break
            except (urllib.error.URLError, ValueError, json.JSONDecodeError, OSError):
                continue

    return {
        "title": title,
        "version": version,
        "modules": sorted(set(modules)),
        "dependencies": [],
        "routes": sorted(routes, key=lambda r: (r["path"], r["method"], r["source"])),
        "existing_openapi_paths": existing_openapi_paths,
        "rea_contract_checked": False,
    }


def _build_openapi(analysis: dict[str, Any]) -> dict[str, Any]:
    paths: dict[str, dict[str, Any]] = {}
    for route_path, path_item in sorted(analysis["existing_openapi_paths"].items()):
        if isinstance(path_item, dict):
            paths[route_path] = dict(path_item)

    for route in analysis["routes"]:
        rpath = route["path"]
        method = route["method"]
        path_entry = paths.setdefault(rpath, {})
        if method in path_entry:
            continue
        op_obj: dict[str, Any] = {
            "operationId": route["operation_id"],
            "summary": route["summary"],
            "responses": {"200": {"description": "Successful response"}},
        }
        if route["parameters"]:
            op_obj["parameters"] = [
                {
                    "name": pname,
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                }
                for pname in route["parameters"]
            ]
        path_entry[method] = op_obj

    if not paths:
        paths["/health"] = {
            "get": {
                "operationId": "get_health",
                "summary": f"Baseline health endpoint for {analysis['title']}",
                "responses": {"200": {"description": "OK"}},
            }
        }

    ordered_paths = {k: paths[k] for k in sorted(paths.keys())}
    return {
        "openapi": "3.1.0",
        "info": {
            "title": analysis["title"],
            "version": analysis["version"],
        },
        "paths": ordered_paths,
        "components": {"schemas": {}},
    }


def _build_canvas(target: str, kind: str, analysis: dict[str, Any], openapi: dict[str, Any]) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = [
        {
            "id": "service:root",
            "type": "service",
            "label": analysis["title"],
            "metadata": {"target": target, "kind": kind, "version": analysis["version"]},
        }
    ]
    edges: list[dict[str, Any]] = []

    for mod in analysis["modules"]:
        nid = f"module:{mod}"
        nodes.append({"id": nid, "type": "module", "label": mod})
        edges.append({"source": "service:root", "target": nid, "relation": "contains"})

    for route_path, methods in sorted(openapi["paths"].items()):
        for method in sorted(methods.keys()):
            eid = f"endpoint:{method.upper()}:{route_path}"
            nodes.append({"id": eid, "type": "endpoint", "label": f"{method.upper()} {route_path}"})
            edges.append({"source": "service:root", "target": eid, "relation": "exposes"})

    for dep in analysis["dependencies"]:
        did = f"dep:{dep}"
        nodes.append({"id": did, "type": "dependency", "label": dep})
        edges.append({"source": "service:root", "target": did, "relation": "depends_on"})

    nodes.sort(key=lambda n: n["id"])
    edges.sort(key=lambda e: (e["source"], e["target"], e["relation"]))
    return {
        "schema_version": "1.0",
        "target": target,
        "target_kind": kind,
        "nodes": nodes,
        "edges": edges,
    }


def _build_agents_md(
    target: str,
    kind: str,
    analysis: dict[str, Any],
    openapi: dict[str, Any],
    patterns: list[dict[str, Any]],
) -> str:
    lines = [
        f"# AGENTS.md — {analysis['title']}",
        "",
        "## Target Overview",
        f"- **Target**: `{target}` (`{kind}`)",
        f"- **Version**: `{analysis['version']}`",
        "- **MCP Integration**: Lazy-MCP `/usr/local/bin/rea` (`rea-agents` v6.10.1, `lazy: true`)",
        "",
        "## Discovered API Endpoints",
    ]
    for rpath, methods in sorted(openapi["paths"].items()):
        method_list = ", ".join(m.upper() for m in sorted(methods.keys()))
        lines.append(f"- `{method_list}` `{rpath}`")

    lines.extend(["", "## Discovered Modules & Artifacts"])
    if analysis["modules"]:
        for mod in analysis["modules"][:30]:
            lines.append(f"- `{mod}`")
    else:
        lines.append("- `(empty workspace)`")

    if analysis["dependencies"]:
        lines.extend(["", "## Dependencies"])
        for dep in analysis["dependencies"][:25]:
            lines.append(f"- `{dep}`")

    lines.extend(["", "## Verification & Harness Patterns (Seeded)"])
    if patterns:
        for entry in patterns[:3]:
            sname = entry.get("source_name", "seed")
            top_pats = entry.get("top_patterns", [])
            pat_names = ", ".join(str(p.get("pattern_name", "")) for p in top_pats[:2] if isinstance(p, dict))
            lines.append(f"- **{sname}**: {pat_names}")
    else:
        lines.append("- Enforce deterministic SHA-256 evidence records and fail-closed verification gates.")

    return "\n".join(lines) + "\n"


def _build_cursorrules(
    analysis: dict[str, Any],
    openapi: dict[str, Any],
    patterns: list[dict[str, Any]],
) -> str:
    endpoint_preview = ", ".join(sorted(openapi["paths"].keys())[:10])
    lines = [
        f"# .cursorrules — {analysis['title']}",
        "",
        "## Architecture & Determinism Rules",
        f"- Project: {analysis['title']} (v{analysis['version']})",
        f"- Maintain OpenAPI 3.1.0 contract alignment for routes: {endpoint_preview}",
        "- Keep export outputs byte-deterministic (no wall-clock timestamps in generated artifacts).",
        "- Always resolve local paths via os.path.realpath() and reject symlinks or traversal segments.",
        "- Reject SSRF metadata endpoints (169.254.0.0/16, metadata.google.internal) and non-HTTP(S) schemes.",
        "- Never invoke shell=True subprocesses or hardcode credentials in generated configs.",
        "",
        "## Seeded Engineering Patterns",
    ]
    if patterns:
        for entry in patterns[:3]:
            dag = entry.get("recommended_dag_task") or {}
            if isinstance(dag, dict) and dag.get("title"):
                lines.append(f"- {dag['title']}")
    else:
        lines.append("- Apply zero-trust validation and fail-closed quality gates before handoff.")
    return "\n".join(lines) + "\n"


def run_export_pipeline(target: str, output_dir: str | Path | None = None) -> dict[str, Any]:
    """Validate target and run deterministic v1 5-artifact export pipeline."""
    kind, normalized_target = validate_export_target(target)

    if kind == "repo":
        analysis = _inspect_repo(normalized_target)
        authority = "shipped-artifact"
    else:
        analysis = _inspect_url(normalized_target)
        authority = "external-service"

    patterns = _load_seeded_patterns()
    openapi = _build_openapi(analysis)
    canvas = _build_canvas(normalized_target, kind, analysis, openapi)
    agents_md = _build_agents_md(normalized_target, kind, analysis, openapi, patterns)
    cursorrules = _build_cursorrules(analysis, openapi, patterns)
    mcp_config = generate_lazy_mcp_config()

    artifacts = {
        "canvas": canvas,
        "openapi": openapi,
        "agents_md": agents_md,
        "cursorrules": cursorrules,
        "mcp_config": mcp_config,
    }
    gate = evaluate_export_gates(artifacts)
    evidence = build_evidence_record(
        {
            "target": normalized_target,
            "target_kind": kind,
            "title": analysis["title"],
            "endpoint_count": len(openapi["paths"]),
            "node_count": len(canvas["nodes"]),
            "gate_verdict": gate["verdict"],
        },
        operation="rea-mcp:export-pipeline",
        authority=authority,
        confidence="observed",
        subject_path=normalized_target if kind == "repo" else None,
        predicate_type="rea.studio.export-bundle",
    )

    result: dict[str, Any] = {
        "ok": True,
        "target": normalized_target,
        "target_kind": kind,
        "canvas": canvas,
        "openapi": openapi,
        "agents_md": agents_md,
        "cursorrules": cursorrules,
        "mcp_config": mcp_config,
        "evidence": evidence,
        "gate": gate,
    }

    if output_dir is not None:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        file_contents = {
            "canvas.json": json.dumps(canvas, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            "openapi.json": json.dumps(openapi, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            "AGENTS.md": agents_md,
            ".cursorrules": cursorrules,
            "mcp_config.json": json.dumps(mcp_config, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        }
        written: dict[str, str] = {}
        for fname, content in file_contents.items():
            dest = out_path / fname
            dest.write_text(content, encoding="utf-8")
            written[fname] = str(dest)
        result["files"] = written

    return result


def export_project(target: str, output_dir: str | Path | None = None) -> dict[str, Any]:
    """Alias for run_export_pipeline."""
    return run_export_pipeline(target=target, output_dir=output_dir)


def generate_exports(target: str, output_dir: str | Path | None = None) -> dict[str, Any]:
    """Alias for run_export_pipeline."""
    return run_export_pipeline(target=target, output_dir=output_dir)


def export_target(target: str, output_dir: str | Path | None = None) -> dict[str, Any]:
    """Alias for run_export_pipeline."""
    return run_export_pipeline(target=target, output_dir=output_dir)


__all__ = [
    "validate_export_target",
    "run_export_pipeline",
    "export_project",
    "generate_exports",
    "export_target",
]
