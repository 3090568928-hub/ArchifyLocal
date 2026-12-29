#!/usr/bin/env python3
"""archify-local: Offline single-file interactive repository architecture map generator.

Pure Python 3.12 standard library (0 external dependencies).
Read-only static analysis inspired by tt-a1i/archify (Apache-2.0).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import ast
import html
import json
import os
import re
import stat
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
__version__ = VERSION

FILE_ATTRIBUTE_REPARSE_POINT = 0x400

DEFAULT_SKIP_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "venv",
    ".env",
    "node_modules",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".edge-profile",
    ".idea",
    ".vscode",
    ".cache",
})

DEFAULT_SKIP_DIR_PREFIXES = (".backup", ".edge-profile")

LAYER_DEFS: list[dict[str, str]] = [
    {"id": "ui_cli", "label": "UI / CLI 入口层", "color": "#38bdf8", "desc": "命令行入口、前端交互脚本与启动器"},
    {"id": "http_sec", "label": "HTTP 服务与安全层", "color": "#34d399", "desc": "本地 HTTP 服务、路由分发、脱敏与守卫"},
    {"id": "core", "label": "核心算法 / 业务层", "color": "#818cf8", "desc": "领域流水线、核心引擎与通用模块"},
    {"id": "data_cfg", "label": "数据与配置层", "color": "#fbbf24", "desc": "预设参数、配置定义、存储与契约文档"},
    {"id": "test_ci", "label": "测试与 CI 层", "color": "#a78bfa", "desc": "单元测试、基准脚本、替身与 CI 校验"},
]
LAYER_INDEX = {layer["id"]: i for i, layer in enumerate(LAYER_DEFS)}
LAYER_MAP = {layer["id"]: layer for layer in LAYER_DEFS}

HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
HTTP_METHOD_FUNCS = {f"do_{m}": m for m in HTTP_METHODS}
ROUTE_DECORATOR_METHODS = frozenset({"route", "get", "post", "put", "delete", "patch", "head", "options"})

TEXT_EXT_WHITELIST = frozenset({
    ".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
    ".ps1", ".psm1", ".json", ".md", ".yaml", ".yml", ".toml",
    ".css", ".html", ".htm", ".txt", ".cfg", ".ini", ".bat", ".cmd", ".vbs", ".sh",
})

# Redaction regexes (avoid matching Python decorators like @app.route or CSS @media)
_RE_WIN_USER_PATH = re.compile(r"([A-Za-z]:[\\/]+Users[\\/]+)([^\\/\s\"'<>|:;,\)\]\}]+)", re.IGNORECASE)
_RE_POSIX_USER_PATH = re.compile(r"(/(?:Users|home)/)([^/\s\"'<>|:;,\)\]\}]+)")
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")

# Lightweight JS/PS1 scanners
_RE_JS_FETCH = re.compile(
    r"""\b(?:fetch|apiFetch|request|axios\.(?:get|post|put|delete|patch)|\.open)\s*\(\s*(?:["'](?:GET|POST|PUT|DELETE|PATCH)["']\s*,\s*)?([`"'])([^`"']+)\1""",
    re.IGNORECASE,
)
_RE_JS_API_LITERAL = re.compile(r"""[`"'](/(?:api|healthz|health)(?:/[A-Za-z0-9_.\-{}$/:]*)?)(?:\?[^`"']*)?[`"']""")
_RE_JS_EXPORT_FN = re.compile(r"""\b(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(""")
_RE_PS1_FN = re.compile(r"""^\s*function\s+([A-Za-z_][A-Za-z0-9_\-]*)\b""", re.MULTILINE | re.IGNORECASE)
_RE_PS1_API = re.compile(r"""(?:127\.0\.0\.1|localhost)(?::(\d{2,5}))?(/[A-Za-z0-9_.\-/]*)?""", re.IGNORECASE)
_RE_PS1_PARAM = re.compile(r"""^\s*param\s*\(""", re.MULTILINE | re.IGNORECASE)
_RE_MD_H1 = re.compile(r"""^\s*#\s+(.+?)\s*$""", re.MULTILINE)


def redact_text(value: str) -> str:
    """Redact absolute user home paths and email addresses from text."""
    if not value:
        return value
    s = _RE_WIN_USER_PATH.sub("<USER_HOME>", value)
    s = _RE_POSIX_USER_PATH.sub("<USER_HOME>", s)
    s = _RE_EMAIL.sub("[REDACTED_EMAIL]", s)
    return s


def redact_obj(obj: Any) -> Any:
    """Recursively redact strings in JSON-serializable structures."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {redact_text(str(k)): redact_obj(v) for k, v in obj.items()}
    return obj


def is_reparse_or_symlink(path: Path | str) -> bool:
    """Return True if path is a symlink or Windows NTFS reparse point."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return False


def should_skip_dir(name: str, extra_excludes: frozenset[str]) -> bool:
    low = name.lower()
    if name in DEFAULT_SKIP_DIRS or low in DEFAULT_SKIP_DIRS:
        return True
    if name in extra_excludes or low in extra_excludes:
        return True
    for pref in DEFAULT_SKIP_DIR_PREFIXES:
        if low.startswith(pref):
            return True
    return False


def read_text_safe(path: Path) -> str:
    """Read file text safely without crashing on encoding quirks."""
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="replace")


def normalize_api_path(raw: str) -> str:
    """Normalize endpoint path by stripping query strings and templating interpolations."""
    s = raw.strip()
    if "?" in s:
        s = s.split("?", 1)[0]
    s = re.sub(r"\$\{[^}]*\}", "{param}", s)
    s = re.sub(r"\{[^}]+\}", "{param}", s)
    s = re.sub(r"\^", "", s)
    s = re.sub(r"\$", "", s)
    if not s.startswith("/"):
        return ""
    # Trim trailing regex/wildcards
    s = s.rstrip("*")
    if len(s) > 1 and s.endswith("/"):
        s = s.rstrip("/")
    return s


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_port(node: ast.AST | None) -> int | None:
    if isinstance(node, ast.Constant) and type(node.value) is int:
        if 1 <= node.value <= 65535:
            return int(node.value)
    return None


def _extract_path_candidates_from_node(node: ast.AST) -> list[str]:
    """Extract likely URL paths from AST comparisons/calls inside do_* handlers."""
    found: list[str] = []

    def _add_if_route(val: str | None) -> None:
        if not val:
            return
        if val.startswith("/") and len(val) <= 120 and not val.startswith("//"):
            if "\n" in val or " " in val or val.startswith("/\\"):
                return
            cleaned = normalize_api_path(val)
            if cleaned and cleaned != "/":
                found.append(cleaned)

    for sub in ast.walk(node):
        if isinstance(sub, ast.Compare):
            left = sub.left
            # Only look at path/route-like comparisons to avoid matching arbitrary strings
            left_name = ""
            if isinstance(left, ast.Name):
                left_name = left.id.lower()
            elif isinstance(left, ast.Attribute):
                left_name = left.attr.lower()
            if any(k in left_name for k in ("path", "route", "url", "endpoint", "uri")):
                for op, comp in zip(sub.ops, sub.comparators):
                    if isinstance(op, (ast.Eq, ast.NotEq)):
                        _add_if_route(_const_str(comp))
                    elif isinstance(op, ast.In):
                        if isinstance(comp, (ast.Tuple, ast.List, ast.Set)):
                            for elt in comp.elts:
                                _add_if_route(_const_str(elt))
        elif isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Attribute) and sub.func.attr == "startswith":
                obj = sub.func.value
                obj_name = ""
                if isinstance(obj, ast.Name):
                    obj_name = obj.id.lower()
                elif isinstance(obj, ast.Attribute):
                    obj_name = obj.attr.lower()
                if any(k in obj_name for k in ("path", "route", "url", "endpoint", "uri")) and sub.args:
                    val = _const_str(sub.args[0])
                    if val and val.startswith("/") and val != "/api/":
                        _add_if_route(val)
            elif isinstance(sub.func, ast.Attribute) and sub.func.attr in ("match", "fullmatch"):
                if len(sub.args) >= 1:
                    pat = _const_str(sub.args[0])
                    if pat and pat.startswith("^/"):
                        norm = re.sub(r"\([^)]*\)", "{param}", pat[1:])
                        norm = re.sub(r"\\/", "/", norm)
                        norm = norm.split("$", 1)[0]
                        _add_if_route(norm)
            elif isinstance(sub.func, ast.Attribute) and sub.func.attr == "get":
                # Common dispatch table pattern: handlers.get(path)
                pass
    # Also scan dict literals with route keys inside the handler body
    for sub in ast.walk(node):
        if isinstance(sub, ast.Dict):
            for k in sub.keys:
                s = _const_str(k)
                if s and (s.startswith("/api/") or s in ("/health", "/healthz", "/status")):
                    _add_if_route(s)
    return found


def _calc_complexity(tree: ast.AST) -> int:
    """Simple branch-count complexity metric (pure AST)."""
    c = 1
    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.With, ast.AsyncWith)):
            c += 1
        elif isinstance(node, ast.BoolOp):
            c += max(0, len(node.values) - 1)
    return c


def parse_python_module(path: Path, rel_posix: str) -> dict[str, Any]:
    """Parse a Python source file using AST only (zero execution)."""
    text = read_text_safe(path)
    lines = text.splitlines()
    total_lines = len(lines)
    code_lines = sum(1 for ln in lines if ln.strip() and not ln.strip().startswith("#"))

    mod_dotted = rel_posix[:-3].replace("/", ".") if rel_posix.endswith(".py") else rel_posix.replace("/", ".")
    if mod_dotted.endswith(".__init__"):
        mod_dotted = mod_dotted[:-9]

    info: dict[str, Any] = {
        "id": rel_posix,
        "name": Path(rel_posix).name,
        "dotted": mod_dotted,
        "ext": ".py",
        "kind": "python",
        "lines": total_lines,
        "code_lines": code_lines,
        "bytes": len(text.encode("utf-8")),
        "docstring": "",
        "classes": [],
        "functions": [],
        "test_functions_count": 0,
        "complexity": 0,
        "raw_imports": [],
        "cli_commands": [],
        "http_routes": [],
        "ports": [],
        "api_calls": [],
        "has_main_guard": False,
        "parse_error": "",
    }

    try:
        tree = ast.parse(text, filename=rel_posix)
    except SyntaxError as exc:
        info["parse_error"] = f"SyntaxError line {exc.lineno}: {exc.msg}"
        return info

    doc = ast.get_docstring(tree, clean=True) or ""
    if doc:
        info["docstring"] = redact_text(doc.splitlines()[0][:140])

    info["complexity"] = _calc_complexity(tree)

    # Top-level classes and functions
    test_fn_count = 0
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            methods: list[str] = []
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods.append(item.name)
                    if item.name.startswith("test_"):
                        test_fn_count += 1
            bases = []
            for b in node.bases:
                if isinstance(b, ast.Name):
                    bases.append(b.id)
                elif isinstance(b, ast.Attribute):
                    bases.append(b.attr)
            info["classes"].append({
                "name": node.name,
                "lineno": node.lineno,
                "methods": methods,
                "bases": bases,
            })
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_test = node.name.startswith("test_")
            if is_test:
                test_fn_count += 1
            info["functions"].append({
                "name": node.name,
                "lineno": node.lineno,
                "is_async": isinstance(node, ast.AsyncFunctionDef),
                "args_count": len(node.args.args) + len(node.args.kwonlyargs),
                "is_test": is_test,
            })
        elif isinstance(node, ast.If):
            # Detect if __name__ == "__main__"
            if (
                isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name)
                and node.test.left.id == "__name__"
                and node.test.comparators
                and _const_str(node.test.comparators[0]) == "__main__"
            ):
                info["has_main_guard"] = True

    info["test_functions_count"] = test_fn_count

    # Full AST walk for imports, CLI commands, HTTP routes, ports, API calls
    routes_seen: set[tuple[str, str]] = set()
    ports_seen: set[int] = set()
    cli_seen: set[str] = set()

    def _add_route(method: str, route_path: str, lineno: int) -> None:
        p = normalize_api_path(route_path)
        if not p:
            return
        key = (method.upper(), p)
        if key not in routes_seen:
            routes_seen.add(key)
            info["http_routes"].append({
                "method": method.upper(),
                "path": p,
                "lineno": lineno,
            })

    for node in ast.walk(tree):
        # Imports
        if isinstance(node, ast.Import):
            for alias in node.names:
                info["raw_imports"].append({
                    "kind": "import",
                    "module": alias.name,
                    "names": [],
                    "level": 0,
                    "lineno": node.lineno,
                })
        elif isinstance(node, ast.ImportFrom):
            info["raw_imports"].append({
                "kind": "from",
                "module": node.module or "",
                "names": [alias.name for alias in node.names],
                "level": node.level or 0,
                "lineno": node.lineno,
            })
        # CLI add_parser
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "add_parser" and node.args:
                cmd = _const_str(node.args[0])
                if cmd and cmd not in cli_seen:
                    cli_seen.add(cmd)
                    help_txt = ""
                    for kw in node.keywords:
                        if kw.arg == "help":
                            help_txt = redact_text(_const_str(kw.value) or "")[:80]
                    info["cli_commands"].append({"name": cmd, "help": help_txt, "lineno": node.lineno})
            elif node.func.attr == "add_argument" and node.args:
                flags = [_const_str(a) for a in node.args]
                if any(f == "--port" for f in flags if f):
                    for kw in node.keywords:
                        if kw.arg == "default":
                            p = _const_port(kw.value)
                            if p is not None:
                                ports_seen.add(p)
        # Port constants (DEFAULT_PORT = 8801, SERVER_PORT: int = 8803, etc.)
        elif isinstance(node, ast.Assign):
            val_port = _const_port(node.value)
            if val_port is not None:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and (
                        tgt.id.upper() == "PORT"
                        or tgt.id.upper().endswith("_PORT")
                        or tgt.id.upper().startswith("DEFAULT_PORT")
                    ):
                        ports_seen.add(val_port)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            val_port = _const_port(node.value)
            if val_port is not None and (
                node.target.id.upper() == "PORT"
                or node.target.id.upper().endswith("_PORT")
            ):
                ports_seen.add(val_port)
        # HTTP BaseHTTPRequestHandler do_GET/do_POST/... and decorator routes
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in HTTP_METHOD_FUNCS:
                method = HTTP_METHOD_FUNCS[node.name]
                extracted = _extract_path_candidates_from_node(node)
                for rpath in extracted:
                    _add_route(method, rpath, node.lineno)
            # Decorator-style routes (@app.get("/api/foo"), @router.route("/bar", methods=["POST"]))
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    if dec.func.attr in ROUTE_DECORATOR_METHODS and dec.args:
                        rpath = _const_str(dec.args[0])
                        if rpath and rpath.startswith("/"):
                            if dec.func.attr == "route":
                                methods: list[str] = []
                                for kw in dec.keywords:
                                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                                        for e in kw.value.elts:
                                            m = _const_str(e)
                                            if m:
                                                methods.append(m.upper())
                                for m in (methods or ["GET"]):
                                    _add_route(m, rpath, dec.lineno)
                            else:
                                _add_route(dec.func.attr.upper(), rpath, dec.lineno)

    info["ports"] = sorted(ports_seen)
    info["http_routes"].sort(key=lambda r: (r["path"], r["method"]))
    return info


def parse_js_module(path: Path, rel_posix: str) -> dict[str, Any]:
    """Lightweight static scan for JS/TS frontend modules."""
    text = read_text_safe(path)
    lines = text.splitlines()
    code_lines = sum(1 for ln in lines if ln.strip() and not ln.strip().startswith("//"))

    fns = sorted(set(_RE_JS_EXPORT_FN.findall(text)))
    api_calls_set: set[str] = set()
    for m in _RE_JS_FETCH.finditer(text):
        raw_url = m.group(2)
        if raw_url.startswith("/"):
            norm = normalize_api_path(raw_url)
            if norm and (norm.startswith("/api") or norm.startswith("/health") or norm.startswith("/ui")):
                api_calls_set.add(norm)
    for m in _RE_JS_API_LITERAL.finditer(text):
        norm = normalize_api_path(m.group(1))
        if norm and norm != "/api":
            api_calls_set.add(norm)

    return {
        "id": rel_posix,
        "name": Path(rel_posix).name,
        "dotted": "",
        "ext": path.suffix.lower(),
        "kind": "javascript",
        "lines": len(lines),
        "code_lines": code_lines,
        "bytes": len(text.encode("utf-8")),
        "docstring": "",
        "classes": [],
        "functions": [{"name": n, "lineno": 0, "is_async": False, "args_count": 0, "is_test": False} for n in fns[:40]],
        "test_functions_count": 0,
        "complexity": 0,
        "raw_imports": [],
        "cli_commands": [],
        "http_routes": [],
        "ports": [],
        "api_calls": sorted(api_calls_set),
        "has_main_guard": False,
        "parse_error": "",
    }


def parse_ps1_module(path: Path, rel_posix: str) -> dict[str, Any]:
    """Lightweight static scan for PowerShell scripts."""
    text = read_text_safe(path)
    lines = text.splitlines()
    code_lines = sum(1 for ln in lines if ln.strip() and not ln.strip().startswith("#"))
    fns = sorted(set(_RE_PS1_FN.findall(text)))
    ports: set[int] = set()
    api_calls: set[str] = set()
    for m in _RE_PS1_API.finditer(text):
        p_str, r_str = m.group(1), m.group(2)
        if p_str:
            p = int(p_str)
            if 1 <= p <= 65535:
                ports.add(p)
        if r_str:
            norm = normalize_api_path(r_str)
            if norm and (norm.startswith("/api") or norm.startswith("/health")):
                api_calls.add(norm)
    has_param = bool(_RE_PS1_PARAM.search(text))
    return {
        "id": rel_posix,
        "name": Path(rel_posix).name,
        "dotted": "",
        "ext": path.suffix.lower(),
        "kind": "powershell",
        "lines": len(lines),
        "code_lines": code_lines,
        "bytes": len(text.encode("utf-8")),
        "docstring": "PowerShell 脚本（含 param 入口）" if has_param else "PowerShell 脚本",
        "classes": [],
        "functions": [{"name": n, "lineno": 0, "is_async": False, "args_count": 0, "is_test": False} for n in fns[:40]],
        "test_functions_count": 0,
        "complexity": 0,
        "raw_imports": [],
        "cli_commands": [],
        "http_routes": [],
        "ports": sorted(ports),
        "api_calls": sorted(api_calls),
        "has_main_guard": has_param,
        "parse_error": "",
    }


def parse_json_module(path: Path, rel_posix: str) -> dict[str, Any]:
    """Lightweight static scan for JSON config/preset files."""
    text = read_text_safe(path)
    lines = text.splitlines()
    summary = "JSON 配置"
    parse_error = ""
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            keys = list(data.keys())[:6]
            summary = f"JSON 配置（{len(data)} 个顶层键: {', '.join(redact_text(str(k)) for k in keys)}）"
        elif isinstance(data, list):
            summary = f"JSON 数组（{len(data)} 项）"
    except json.JSONDecodeError as exc:
        parse_error = f"JSONDecodeError line {exc.lineno}: {exc.msg}"
    return {
        "id": rel_posix,
        "name": Path(rel_posix).name,
        "dotted": "",
        "ext": ".json",
        "kind": "json",
        "lines": len(lines),
        "code_lines": sum(1 for ln in lines if ln.strip()),
        "bytes": len(text.encode("utf-8")),
        "docstring": redact_text(summary)[:140],
        "classes": [],
        "functions": [],
        "test_functions_count": 0,
        "complexity": 0,
        "raw_imports": [],
        "cli_commands": [],
        "http_routes": [],
        "ports": [],
        "api_calls": [],
        "has_main_guard": False,
        "parse_error": parse_error,
    }


def parse_md_module(path: Path, rel_posix: str) -> dict[str, Any]:
    """Lightweight static scan for Markdown documentation entries."""
    text = read_text_safe(path)
    lines = text.splitlines()
    m = _RE_MD_H1.search(text)
    summary = redact_text(m.group(1))[:120] if m else "Markdown 文档"
    return {
        "id": rel_posix,
        "name": Path(rel_posix).name,
        "dotted": "",
        "ext": ".md",
        "kind": "markdown",
        "lines": len(lines),
        "code_lines": sum(1 for ln in lines if ln.strip()),
        "bytes": len(text.encode("utf-8")),
        "docstring": summary,
        "classes": [],
        "functions": [],
        "test_functions_count": 0,
        "complexity": 0,
        "raw_imports": [],
        "cli_commands": [],
        "http_routes": [],
        "ports": [],
        "api_calls": [],
        "has_main_guard": False,
        "parse_error": "",
    }


def is_test_module(rel_posix: str, mod: dict[str, Any]) -> bool:
    parts = rel_posix.lower().split("/")
    fname = parts[-1]
    if any(seg in ("tests", "test", "__tests__") for seg in parts[:-1]):
        return True
    if fname.startswith("test_") or fname.endswith("_test.py") or fname == "conftest.py":
        return True
    if fname.startswith("bench_") and fname.endswith(".py"):
        return True
    return False


def classify_layer(mod: dict[str, Any]) -> str:
    """Assign each module to one of 5 canonical architectural layers."""
    rel = mod["id"]
    low = rel.lower()
    fname = mod["name"].lower()
    kind = mod["kind"]

    if is_test_module(rel, mod):
        return "test_ci"

    if kind in ("json", "markdown"):
        return "data_cfg"

    if kind == "javascript":
        return "ui_cli"

    if mod["http_routes"] or (mod["ports"] and any(k in fname for k in ("server", "bridge", "http", "service"))):
        return "http_sec"

    if any(k in fname for k in ("server.py", "redact.py", "guard", "security", "policy", "auth")):
        return "http_sec"

    if (
        mod["cli_commands"]
        or fname.endswith("_cli.py")
        or fname in ("cli.py", "main.py", "__main__.py")
        or fname.startswith("launch_")
        or fname.startswith("run_")
    ):
        return "ui_cli"

    if any(k in fname for k in ("config.py", "settings.py", "schema", "presets", "archive.py", "store.py", "db.py")):
        return "data_cfg"

    if any(seg in low.split("/")[:-1] for seg in ("presets", "config", "schemas", "docs")):
        return "data_cfg"

    return "core"


def build_import_index(modules: list[dict[str, Any]]) -> tuple[dict[str, str], dict[str, str]]:
    """Build dotted-name -> module_id and unique-basename-stem -> module_id maps."""
    dotted_map: dict[str, str] = {}
    stem_counts: Counter[str] = Counter()
    stem_map: dict[str, str] = {}
    for m in modules:
        if m["kind"] != "python":
            continue
        dotted = m["dotted"]
        if dotted:
            dotted_map[dotted] = m["id"]
        if m["name"] != "__init__.py":
            stem = Path(m["name"]).stem
            stem_counts[stem] += 1
            stem_map[stem] = m["id"]
    unique_stems = {k: v for k, v in stem_map.items() if stem_counts[k] == 1}
    return dotted_map, unique_stems


def resolve_python_imports(
    src_mod: dict[str, Any],
    dotted_map: dict[str, str],
    unique_stems: dict[str, str],
) -> list[str]:
    """Resolve raw AST imports of a Python module to internal module IDs."""
    src_id = src_mod["id"]
    src_parts = src_id.split("/")[:-1]
    targets: set[str] = set()

    def _try_dotted(cand: str) -> bool:
        if not cand:
            return False
        if cand in dotted_map:
            targets.add(dotted_map[cand])
            return True
        return False

    for imp in src_mod["raw_imports"]:
        level = imp["level"]
        mod_name = imp["module"]
        names = imp["names"]

        if level > 0:
            # Relative import: climb (level - 1) directories from src_parts
            up = level - 1
            base_parts = src_parts[: len(src_parts) - up] if up <= len(src_parts) else []
            base_prefix = ".".join(base_parts)
            if mod_name:
                full = f"{base_prefix}.{mod_name}" if base_prefix else mod_name
                if not _try_dotted(full):
                    # Try submodule imported via from .pkg import sub
                    for nm in names:
                        if nm != "*":
                            _try_dotted(f"{full}.{nm}")
                else:
                    for nm in names:
                        if nm != "*":
                            _try_dotted(f"{full}.{nm}")
            else:
                for nm in names:
                    if nm != "*":
                        full = f"{base_prefix}.{nm}" if base_prefix else nm
                        _try_dotted(full)
        else:
            if imp["kind"] == "import":
                if not _try_dotted(mod_name):
                    # Fallback for sub-root scripts inside tools/<subdir>/
                    if src_parts:
                        sub_root = ".".join(src_parts) + "." + mod_name
                        if not _try_dotted(sub_root) and "." not in mod_name and mod_name in unique_stems:
                            tid = unique_stems[mod_name]
                            if tid != src_id:
                                targets.add(tid)
            else:
                matched = False
                if mod_name:
                    # Check from pkg.mod import submod first
                    for nm in names:
                        if nm != "*" and _try_dotted(f"{mod_name}.{nm}"):
                            matched = True
                    if _try_dotted(mod_name):
                        matched = True
                    if not matched and src_parts:
                        pref = ".".join(src_parts)
                        for nm in names:
                            if nm != "*" and _try_dotted(f"{pref}.{mod_name}.{nm}"):
                                matched = True
                        if _try_dotted(f"{pref}.{mod_name}"):
                            matched = True
                    # Support sibling import when scanning a parent dir like tools/
                    if not matched and len(src_parts) >= 2:
                        top_pref = src_parts[0]
                        for nm in names:
                            if nm != "*" and _try_dotted(f"{top_pref}.{mod_name}.{nm}"):
                                matched = True
                        if _try_dotted(f"{top_pref}.{mod_name}"):
                            matched = True
                    # Unique top-level stem fallback for simple local imports
                    if not matched and "." not in mod_name and mod_name in unique_stems:
                        tid = unique_stems[mod_name]
                        if tid != src_id:
                            targets.add(tid)
    return sorted(targets)


def find_cycles(nodes: list[str], adjacency: dict[str, list[str]]) -> list[list[str]]:
    """Tarjan SCC algorithm to detect all strongly connected dependency cycles."""
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    node_set = set(nodes)
    # Iterative Tarjan to avoid Python recursion limit on huge repos
    for start in nodes:
        if start in indices:
            continue
        call_stack: list[tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index
        index += 1
        stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, ni = call_stack[-1]
            nbrs = [w for w in adjacency.get(v, []) if w in node_set]
            if ni < len(nbrs):
                call_stack[-1] = (v, ni + 1)
                w = nbrs[ni]
                if w not in indices:
                    indices[w] = lowlink[w] = index
                    index += 1
                    stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[v])
                if lowlink[v] == indices[v]:
                    scc: list[str] = []
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        scc.append(w)
                        if w == v:
                            break
                    if len(scc) > 1:
                        cycles.append(sorted(scc))
                    elif v in adjacency.get(v, []):
                        cycles.append([v])
    cycles.sort(key=lambda c: (-len(c), c[0]))
    return cycles


def analyze_repository(
    target_dir: str | Path,
    title: str | None = None,
    extra_excludes: list[str] | None = None,
) -> dict[str, Any]:
    """Perform complete read-only static analysis of a local repository."""
    t0 = time.perf_counter()
    root = Path(target_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Target directory does not exist or is not a directory: {redact_text(str(root))}")

    excludes = frozenset(e.strip() for e in (extra_excludes or []) if e.strip())
    skipped_reparse = 0
    skipped_dirs = 0
    ext_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"count": 0, "lines": 0, "bytes": 0})
    modules: list[dict[str, Any]] = []

    def _walk(cur: Path) -> None:
        nonlocal skipped_reparse, skipped_dirs
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name.lower())
        except OSError:
            return
        for entry in entries:
            full = Path(entry.path)
            if is_reparse_or_symlink(full):
                skipped_reparse += 1
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if should_skip_dir(entry.name, excludes):
                    skipped_dirs += 1
                    continue
                _walk(full)
            else:
                ext = full.suffix.lower() or "(no-ext)"
                if ext in (".pyc", ".pyo", ".pyd"):
                    continue
                try:
                    st = os.lstat(full)
                    fsize = int(st.st_size)
                except OSError:
                    continue
                ext_stats[ext]["count"] += 1
                ext_stats[ext]["bytes"] += fsize

                # Skip huge non-source blobs (>2 MiB)
                if fsize > 2 * 1024 * 1024:
                    continue
                rel_posix = full.relative_to(root).as_posix()

                if ext == ".py":
                    mod = parse_python_module(full, rel_posix)
                    ext_stats[ext]["lines"] += mod["lines"]
                    modules.append(mod)
                elif ext in (".js", ".mjs", ".cjs", ".ts"):
                    mod = parse_js_module(full, rel_posix)
                    ext_stats[ext]["lines"] += mod["lines"]
                    modules.append(mod)
                elif ext in (".ps1", ".psm1"):
                    mod = parse_ps1_module(full, rel_posix)
                    ext_stats[ext]["lines"] += mod["lines"]
                    modules.append(mod)
                elif ext == ".json":
                    mod = parse_json_module(full, rel_posix)
                    ext_stats[ext]["lines"] += mod["lines"]
                    modules.append(mod)
                elif ext == ".md":
                    mod = parse_md_module(full, rel_posix)
                    ext_stats[ext]["lines"] += mod["lines"]
                    modules.append(mod)
                elif ext in TEXT_EXT_WHITELIST:
                    try:
                        ext_stats[ext]["lines"] += len(read_text_safe(full).splitlines())
                    except OSError:
                        pass

    _walk(root)

    # Sort modules deterministically
    modules.sort(key=lambda m: m["id"].lower())

    # Resolve internal import edges (keep self-imports for cycle check, omit self-loop visuals)
    dotted_map, unique_stems = build_import_index(modules)
    edges: list[dict[str, str]] = []
    adj: dict[str, list[str]] = defaultdict(list)
    rev_adj: dict[str, list[str]] = defaultdict(list)
    edge_set: set[tuple[str, str, str]] = set()
    self_cycles: list[str] = []

    for m in modules:
        if m["kind"] == "python":
            targets = resolve_python_imports(m, dotted_map, unique_stems)
            for tid in targets:
                if tid == m["id"]:
                    self_cycles.append(tid)
                    continue
                key = (m["id"], tid, "import")
                if key not in edge_set:
                    edge_set.add(key)
                    edges.append({"source": m["id"], "target": tid, "kind": "import"})
                    adj[m["id"]].append(tid)
                    rev_adj[tid].append(m["id"])

    # Build HTTP API Contract (join backend routes with frontend calls)
    backend_routes: dict[tuple[str, str], dict[str, Any]] = {}
    all_ports: set[int] = set()
    for m in modules:
        all_ports.update(m["ports"])
        for r in m["http_routes"]:
            key = (r["method"], r["path"])
            backend_routes[key] = {
                "method": r["method"],
                "path": r["path"],
                "module": m["id"],
                "lineno": r["lineno"],
                "ports": list(m["ports"]),
                "callers": [],
                "status": "backend-only",
            }

    # Index backend routes by normalized path (ignoring method) for frontend matching
    by_path: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for key in backend_routes:
        by_path[key[1]].append(key)

    frontend_only_calls: dict[str, list[str]] = defaultdict(list)
    frontend_edge_seen: set[tuple[str, str]] = set()
    for m in modules:
        for call_path in m["api_calls"]:
            matched_keys = by_path.get(call_path, [])
            if not matched_keys:
                # Prefix match for dynamic trailing segments like /api/download/{id}
                for bpath, bkeys in by_path.items():
                    if bpath.startswith(call_path + "/") or call_path.startswith(bpath.rstrip("/") + "/"):
                        matched_keys.extend(bkeys)
            if matched_keys:
                for key in set(matched_keys):
                    entry = backend_routes[key]
                    if m["id"] not in entry["callers"]:
                        entry["callers"].append(m["id"])
                    entry["status"] = "matched"
                    ek = (m["id"], entry["module"])
                    if ek[0] != ek[1] and ek not in frontend_edge_seen:
                        frontend_edge_seen.add(ek)
                        edges.append({"source": ek[0], "target": ek[1], "kind": "api"})
                        adj[ek[0]].append(ek[1])
                        rev_adj[ek[1]].append(ek[0])
            else:
                if m["id"] not in frontend_only_calls[call_path]:
                    frontend_only_calls[call_path].append(m["id"])

    api_contracts: list[dict[str, Any]] = sorted(
        backend_routes.values(),
        key=lambda x: (x["path"], x["method"]),
    )
    for fpath, callers in sorted(frontend_only_calls.items()):
        api_contracts.append({
            "method": "CALL",
            "path": fpath,
            "module": "",
            "lineno": 0,
            "ports": [],
            "callers": sorted(callers),
            "status": "frontend-only",
        })

    # Classify layers and compute degree & test mapping
    test_modules = [m for m in modules if is_test_module(m["id"], m)]
    test_ids = {m["id"] for m in test_modules}
    test_stem_index: list[tuple[str, str]] = []
    for tm in test_modules:
        tstem = Path(tm["name"]).stem.lower()
        if tstem.startswith("test_"):
            tstem = tstem[5:]
        elif tstem.endswith("_test"):
            tstem = tstem[:-5]
        if len(tstem) >= 3:
            test_stem_index.append((tstem, tm["id"]))

    mod_map = {m["id"]: m for m in modules}
    cycles = find_cycles([m["id"] for m in modules], adj)
    for sc in sorted(set(self_cycles)):
        if [sc] not in cycles:
            cycles.append([sc])
    cycles.sort(key=lambda c: (-len(c), c[0]))
    cycle_members: set[str] = set()
    for cyc in cycles:
        cycle_members.update(cyc)

    # Calculate hub threshold from non-trivial in-degrees (capped at 3 for clear hub surfacing)
    indeg_values = sorted(len(set(rev_adj.get(m["id"], []))) for m in modules)
    hub_threshold = 3
    if len(indeg_values) >= 5:
        nonzero = [v for v in indeg_values if v > 0]
        if nonzero:
            hub_threshold = max(2, min(3, nonzero[int(len(nonzero) * 0.65)]))

    total_test_functions = 0
    untested_modules: list[str] = []
    hub_nodes: list[dict[str, Any]] = []
    parse_errors: list[dict[str, str]] = []
    cli_commands_total: list[dict[str, Any]] = []

    for m in modules:
        mid = m["id"]
        layer = classify_layer(m)
        m["layer"] = layer
        m["upstream"] = sorted(set(rev_adj.get(mid, [])))
        m["downstream"] = sorted(set(adj.get(mid, [])))
        m["in_degree"] = len(m["upstream"])
        m["out_degree"] = len(m["downstream"])
        m["in_cycle"] = mid in cycle_members
        m["is_hub"] = m["in_degree"] >= hub_threshold and layer != "test_ci"
        if m["is_hub"]:
            hub_nodes.append({
                "id": mid,
                "name": m["name"],
                "layer": layer,
                "in_degree": m["in_degree"],
                "out_degree": m["out_degree"],
            })

        total_test_functions += m["test_functions_count"]
        if m["parse_error"]:
            parse_errors.append({"module": mid, "error": redact_text(m["parse_error"])})
        for c in m["cli_commands"]:
            cli_commands_total.append({"module": mid, "command": c["name"], "help": c["help"], "lineno": c["lineno"]})

        # Map covering tests for production Python modules
        covering: set[str] = set()
        if m["kind"] == "python" and mid not in test_ids and m["name"] != "__init__.py":
            for u in m["upstream"]:
                if u in test_ids and mod_map[u]["test_functions_count"] > 0:
                    covering.add(u)
            mstem = Path(m["name"]).stem.lower()
            if len(mstem) >= 3:
                for tstem, tid in test_stem_index:
                    if mod_map[tid]["test_functions_count"] == 0:
                        continue
                    if tstem == mstem or mstem.startswith(tstem) or tstem in mstem:
                        covering.add(tid)
        m["covering_tests"] = sorted(covering)
        m["is_untested"] = (
            m["kind"] == "python"
            and mid not in test_ids
            and m["name"] != "__init__.py"
            and m["code_lines"] > 0
            and not covering
        )
        if m["is_untested"]:
            untested_modules.append(mid)

        # Remove raw_imports from exported payload to keep output crisp
        m.pop("raw_imports", None)

    hub_nodes.sort(key=lambda h: (-h["in_degree"], h["id"]))
    untested_modules.sort()
    cli_commands_total.sort(key=lambda x: (x["module"], x["command"]))

    # Layer counts
    layer_counts = Counter(m["layer"] for m in modules)

    # Sort extension stats
    file_types = [
        {"ext": ext, "count": d["count"], "lines": d["lines"], "bytes": d["bytes"]}
        for ext, d in sorted(ext_stats.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
    ]

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    repo_title = redact_text(title.strip()) if title else redact_text(root.name)

    report = {
        "schema": "archify-local/v1",
        "version": VERSION,
        "title": repo_title,
        "root_label": redact_text(str(root)),
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_ms": elapsed_ms,
        "layers": LAYER_DEFS,
        "summary": {
            "modules_total": len(modules),
            "python_modules": sum(1 for m in modules if m["kind"] == "python"),
            "js_modules": sum(1 for m in modules if m["kind"] == "javascript"),
            "ps1_modules": sum(1 for m in modules if m["kind"] == "powershell"),
            "json_modules": sum(1 for m in modules if m["kind"] == "json"),
            "md_modules": sum(1 for m in modules if m["kind"] == "markdown"),
            "edges_total": len(edges),
            "import_edges": sum(1 for e in edges if e["kind"] == "import"),
            "api_edges": sum(1 for e in edges if e["kind"] == "api"),
            "http_routes_count": sum(1 for a in api_contracts if a["status"] != "frontend-only"),
            "api_contracts_total": len(api_contracts),
            "api_matched_count": sum(1 for a in api_contracts if a["status"] == "matched"),
            "cli_commands_count": len(cli_commands_total),
            "test_files_count": sum(1 for m in test_modules if m["test_functions_count"] > 0),
            "test_functions_count": total_test_functions,
            "hub_count": len(hub_nodes),
            "cycles_count": len(cycles),
            "untested_count": len(untested_modules),
            "parse_errors_count": len(parse_errors),
            "skipped_dirs": skipped_dirs,
            "skipped_reparse": skipped_reparse,
            "ports": sorted(all_ports),
            "total_lines": sum(m["lines"] for m in modules),
            "layer_counts": {ld["id"]: layer_counts.get(ld["id"], 0) for ld in LAYER_DEFS},
        },
        "hubs": hub_nodes,
        "cycles": cycles,
        "untested_modules": untested_modules,
        "parse_errors": parse_errors,
        "cli_commands": cli_commands_total,
        "api_contracts": api_contracts,
        "file_types": file_types,
        "modules": modules,
        "edges": sorted(edges, key=lambda e: (e["source"], e["target"], e["kind"])),
    }
    return redact_obj(report)


def _mermaid_label(text: str) -> str:
    s = redact_text(text)
    s = s.replace("\r", " ").replace("\n", " ")
    s = s.replace('"', "'").replace("[", "(").replace("]", ")").replace("`", "'")
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    return s


def render_mermaid(report: dict[str, Any]) -> str:
    """Export architecture topology as valid Mermaid flowchart LR source."""
    lines: list[str] = [
        f"%% archify-local v{VERSION} | {_mermaid_label(report['title'])}",
        f"%% modules={report['summary']['modules_total']} edges={report['summary']['edges_total']} routes={report['summary']['http_routes_count']} tests={report['summary']['test_functions_count']}",
        "flowchart LR",
    ]
    node_ids: dict[str, str] = {}
    by_layer: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for i, m in enumerate(report["modules"]):
        nid = f"n{i}"
        node_ids[m["id"]] = nid
        by_layer[m["layer"]].append(m)

    for layer in LAYER_DEFS:
        lid = layer["id"]
        mods = by_layer.get(lid, [])
        if not mods:
            continue
        lines.append(f'  subgraph {lid}["{_mermaid_label(layer["label"])}"]')
        for m in mods:
            nid = node_ids[m["id"]]
            tag = ""
            if m["in_cycle"]:
                tag = " [CYCLE]"
            elif m["is_hub"]:
                tag = " [HUB]"
            label = _mermaid_label(f"{m['id']}{tag} ({m['lines']}L)")
            lines.append(f'    {nid}["{label}"]')
        lines.append("  end")

    for e in report["edges"]:
        s = node_ids.get(e["source"])
        t = node_ids.get(e["target"])
        if not s or not t:
            continue
        if e["kind"] == "api":
            lines.append(f"  {s} -. api .-> {t}")
        else:
            lines.append(f"  {s} --> {t}")

    lines.append("  classDef ui_cli fill:#1e293b,stroke:#38bdf8,color:#f1f5f9")
    lines.append("  classDef http_sec fill:#1e293b,stroke:#34d399,color:#f1f5f9")
    lines.append("  classDef core fill:#1e293b,stroke:#818cf8,color:#f1f5f9")
    lines.append("  classDef data_cfg fill:#1e293b,stroke:#fbbf24,color:#f1f5f9")
    lines.append("  classDef test_ci fill:#1e293b,stroke:#a78bfa,color:#f1f5f9")
    for layer in LAYER_DEFS:
        lid = layer["id"]
        nids = [node_ids[m["id"]] for m in by_layer.get(lid, [])]
        if nids:
            lines.append(f"  class {','.join(nids)} {lid}")

    return redact_text("\n".join(lines)) + "\n"


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for inline <script type='application/json'> embedding."""
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _compute_layout(report: dict[str, Any]) -> dict[str, Any]:
    """Compute collision-free layered SVG coordinates for all nodes."""
    by_layer: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for m in report["modules"]:
        by_layer[m["layer"]].append(m)

    node_w = 216
    node_h = 54
    gap_x = 24
    gap_y = 14
    layer_pad_x = 20
    layer_pad_top = 48
    layer_pad_bot = 20
    layer_gap = 46
    max_rows_per_col = 12
    canvas_pad_x = 28
    canvas_pad_y = 24

    positions: dict[str, dict[str, Any]] = {}
    layer_boxes: list[dict[str, Any]] = []

    cur_x = canvas_pad_x
    max_h = 320

    for layer in LAYER_DEFS:
        lid = layer["id"]
        mods = by_layer.get(lid, [])
        if not mods:
            continue
        # Order within layer: hubs first, then higher degree, then lines desc
        mods_sorted = sorted(mods, key=lambda x: (not x["is_hub"], -x["in_degree"], -x["lines"], x["id"]))
        n = len(mods_sorted)
        if n <= max_rows_per_col:
            cols = 1
        elif n <= max_rows_per_col * 2:
            cols = 2
        else:
            cols = 3
        rows = (n + cols - 1) // cols

        box_w = layer_pad_x * 2 + cols * node_w + (cols - 1) * gap_x
        box_h = layer_pad_top + rows * node_h + (rows - 1) * gap_y + layer_pad_bot
        max_h = max(max_h, box_h + canvas_pad_y * 2)

        layer_boxes.append({
            "id": lid,
            "label": layer["label"],
            "color": layer["color"],
            "count": n,
            "x": cur_x,
            "y": canvas_pad_y,
            "w": box_w,
            "h": box_h,
        })

        for idx, m in enumerate(mods_sorted):
            c = idx // rows
            r = idx % rows
            nx = cur_x + layer_pad_x + c * (node_w + gap_x)
            ny = canvas_pad_y + layer_pad_top + r * (node_h + gap_y)
            positions[m["id"]] = {
                "x": nx,
                "y": ny,
                "w": node_w,
                "h": node_h,
                "cx": nx + node_w / 2.0,
                "cy": ny + node_h / 2.0,
                "layer": lid,
            }

        cur_x += box_w + layer_gap

    total_w = max(920, cur_x - layer_gap + canvas_pad_x)
    # Stretch layer boxes evenly for cleaner visual rhythm
    for lb in layer_boxes:
        lb["h"] = max_h - canvas_pad_y * 2
    return {
        "width": total_w,
        "height": max_h,
        "layer_boxes": layer_boxes,
        "positions": positions,
    }


def _short_label(text: str, max_len: int = 26) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "…"


def render_html(report: dict[str, Any], mermaid_src: str) -> str:
    """Render a 100% offline self-contained deep blue-gray interactive HTML report."""
    layout = _compute_layout(report)
    s = report["summary"]
    esc = html.escape

    # Build static inline SVG topology (works even if JS disabled; enhanced by inline JS)
    svg_parts: list[str] = []
    svg_parts.append(
        f'<svg id="topo-svg" xmlns="http://www.w3.org/2000/svg" '
        f'viewBox="0 0 {layout["width"]} {layout["height"]}" '
        f'width="{layout["width"]}" height="{layout["height"]}" role="img" aria-label="分层架构拓扑图">'
    )
    svg_parts.append(
        "<defs>"
        '<marker id="arr-dim" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/></marker>'
        '<marker id="arr-down" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/></marker>'
        '<marker id="arr-up" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#fbbf24"/></marker>'
        '<marker id="arr-api" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#34d399"/></marker>'
        "</defs>"
    )

    # Layer swimlanes
    for lb in layout["layer_boxes"]:
        svg_parts.append(
            f'<g class="layer-box" data-layer="{esc(lb["id"], quote=True)}">'
            f'<rect x="{lb["x"]}" y="{lb["y"]}" width="{lb["w"]}" height="{lb["h"]}" rx="12" '
            f'fill="#162033" stroke="#334155" stroke-width="1"/>'
            f'<rect x="{lb["x"]}" y="{lb["y"]}" width="{lb["w"]}" height="34" rx="12" '
            f'fill="#1e293b" stroke="none"/>'
            f'<rect x="{lb["x"]}" y="{lb["y"] + 22}" width="{lb["w"]}" height="12" fill="#1e293b" stroke="none"/>'
            f'<circle cx="{lb["x"] + 16}" cy="{lb["y"] + 17}" r="4.5" fill="{esc(lb["color"], quote=True)}"/>'
            f'<text x="{lb["x"] + 28}" y="{lb["y"] + 21}" fill="#e2e8f0" font-size="12.5" font-weight="600">'
            f'{esc(lb["label"])} ({lb["count"]})</text>'
            "</g>"
        )

    # Edges
    svg_parts.append('<g id="topo-edges">')
    pos = layout["positions"]
    for idx, e in enumerate(report["edges"]):
        sp = pos.get(e["source"])
        tp = pos.get(e["target"])
        if not sp or not tp:
            continue
        if abs(sp["cx"] - tp["cx"]) < 10:
            # Same column curve to the right
            sx = sp["x"] + sp["w"]
            sy = sp["cy"]
            tx = tp["x"] + tp["w"]
            ty = tp["cy"]
            dx = max(28, min(64, abs(ty - sy) * 0.35))
            d = f"M {sx:.1f} {sy:.1f} C {sx + dx:.1f} {sy:.1f}, {tx + dx:.1f} {ty:.1f}, {tx:.1f} {ty:.1f}"
        elif sp["cx"] < tp["cx"]:
            sx = sp["x"] + sp["w"]
            sy = sp["cy"]
            tx = tp["x"]
            ty = tp["cy"]
            mid = (sx + tx) / 2.0
            d = f"M {sx:.1f} {sy:.1f} C {mid:.1f} {sy:.1f}, {mid:.1f} {ty:.1f}, {tx:.1f} {ty:.1f}"
        else:
            sx = sp["x"]
            sy = sp["cy"]
            tx = tp["x"] + tp["w"]
            ty = tp["cy"]
            mid = (sx + tx) / 2.0
            d = f"M {sx:.1f} {sy:.1f} C {mid:.1f} {sy:.1f}, {mid:.1f} {ty:.1f}, {tx:.1f} {ty:.1f}"
        is_api = e["kind"] == "api"
        stroke = "#34d399" if is_api else "#475569"
        dash = ' stroke-dasharray="5 4"' if is_api else ""
        marker = "url(#arr-api)" if is_api else "url(#arr-dim)"
        svg_parts.append(
            f'<path class="edge" data-idx="{idx}" data-src="{esc(e["source"], quote=True)}" '
            f'data-tgt="{esc(e["target"], quote=True)}" data-kind="{esc(e["kind"], quote=True)}" '
            f'd="{d}" fill="none" stroke="{stroke}" stroke-width="1.35" stroke-opacity="0.58"{dash} '
            f'marker-end="{marker}"/>'
        )
    svg_parts.append("</g>")

    # Nodes
    svg_parts.append('<g id="topo-nodes">')
    for m in report["modules"]:
        p = pos.get(m["id"])
        if not p:
            continue
        lc = LAYER_MAP[m["layer"]]["color"]
        border = "#fb7185" if m["in_cycle"] else ("#fbbf24" if m["is_hub"] else "#334155")
        sw = "2" if (m["in_cycle"] or m["is_hub"]) else "1.1"
        sub = f"{m['lines']}L · in:{m['in_degree']} out:{m['out_degree']}"
        if m["http_routes"]:
            sub += f" · {len(m['http_routes'])}R"
        elif m["test_functions_count"]:
            sub += f" · {m['test_functions_count']}T"
        badge_txt = ""
        badge_fill = ""
        if m["in_cycle"]:
            badge_txt = "环"
            badge_fill = "#be123c"
        elif m["is_hub"]:
            badge_txt = "枢纽"
            badge_fill = "#b45309"
        elif m["is_untested"]:
            badge_txt = "未测"
            badge_fill = "#475569"
        badge_svg = ""
        if badge_txt:
            bw = 30
            bx = p["x"] + p["w"] - bw - 7
            by = p["y"] + 7
            badge_svg = (
                f'<rect x="{bx}" y="{by}" width="{bw}" height="16" rx="4" fill="{badge_fill}"/>'
                f'<text x="{bx + bw / 2}" y="{by + 11.5}" text-anchor="middle" fill="#f8fafc" font-size="9.5" font-weight="600">{esc(badge_txt)}</text>'
            )
        parent_dir = str(Path(m["id"]).parent.as_posix())
        if parent_dir == ".":
            parent_dir = "/"
        title_txt = _short_label(m["name"], 21 if badge_txt else 26)
        svg_parts.append(
            f'<g class="node" data-id="{esc(m["id"], quote=True)}" data-layer="{esc(m["layer"], quote=True)}" '
            f'data-search="{esc((m["id"] + " " + m["docstring"] + " " + " ".join(c["name"] for c in m["cli_commands"])).lower(), quote=True)}" '
            f'tabindex="0" role="button" aria-label="{esc(m["id"], quote=True)}">'
            f'<rect class="node-bg" x="{p["x"]}" y="{p["y"]}" width="{p["w"]}" height="{p["h"]}" rx="8" '
            f'fill="#1e293b" stroke="{border}" stroke-width="{sw}"/>'
            f'<rect x="{p["x"]}" y="{p["y"] + 8}" width="3.5" height="{p["h"] - 16}" rx="2" fill="{lc}"/>'
            f'<text x="{p["x"] + 11}" y="{p["y"] + 21}" fill="#f1f5f9" font-size="11.5" font-weight="600">{esc(title_txt)}</text>'
            f'<text x="{p["x"] + 11}" y="{p["y"] + 36}" fill="#94a3b8" font-size="9.8">{esc(_short_label(parent_dir, 28))}</text>'
            f'<text x="{p["x"] + 11}" y="{p["y"] + 48}" fill="#cbd5e1" font-size="9.4">{esc(sub)}</text>'
            f'{badge_svg}'
            f'<title>{esc(m["id"])} | {esc(sub)}</title>'
            "</g>"
        )
    svg_parts.append("</g></svg>")
    topo_svg = "\n".join(svg_parts)

    # Module scale bar chart (top 20 modules by lines)
    top_mods = sorted(report["modules"], key=lambda m: (-m["lines"], m["id"]))[:20]
    max_lines = max((m["lines"] for m in top_mods), default=1) or 1
    bar_row_h = 28
    bar_w_max = 460
    label_w = 260
    bar_svg_h = max(120, 36 + len(top_mods) * bar_row_h)
    bar_svg_w = label_w + bar_w_max + 96
    bar_parts = [
        f'<svg id="scale-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {bar_svg_w} {bar_svg_h}" '
        f'width="100%" style="max-width:{bar_svg_w}px" role="img" aria-label="模块规模分布柱图">'
    ]
    for i, m in enumerate(top_mods):
        y = 18 + i * bar_row_h
        bw = max(4, round((m["lines"] / max_lines) * bar_w_max, 1))
        lc = LAYER_MAP[m["layer"]]["color"]
        bar_parts.append(
            f'<g class="bar-row" data-jump="{esc(m["id"], quote=True)}" style="cursor:pointer">'
            f'<text x="{label_w - 10}" y="{y + 15}" text-anchor="end" fill="#cbd5e1" font-size="11.5">{esc(_short_label(m["id"], 34))}</text>'
            f'<rect x="{label_w}" y="{y + 3}" width="{bar_w_max}" height="16" rx="4" fill="#1e293b"/>'
            f'<rect x="{label_w}" y="{y + 3}" width="{bw}" height="16" rx="4" fill="{lc}" fill-opacity="0.86"/>'
            f'<text x="{label_w + bw + 8}" y="{y + 15}" fill="#e2e8f0" font-size="11">{m["lines"]} 行</text>'
            "</g>"
        )
    bar_parts.append("</svg>")
    scale_svg = "\n".join(bar_parts)

    # Embedded JSON (XSS-safe)
    data_payload = _safe_json_for_script({
        "title": report["title"],
        "root_label": report["root_label"],
        "summary": report["summary"],
        "layers": report["layers"],
        "modules": report["modules"],
        "edges": report["edges"],
        "hubs": report["hubs"],
        "cycles": report["cycles"],
        "untested_modules": report["untested_modules"],
        "parse_errors": report["parse_errors"],
        "api_contracts": report["api_contracts"],
        "file_types": report["file_types"],
        "cli_commands": report["cli_commands"],
        "mermaid": mermaid_src,
    })

    # Pre-render KPI strip & static summary rows so HTML is informative even without JS
    ports_txt = ", ".join(str(p) for p in s["ports"]) if s["ports"] else "无"

    html_doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(report["title"])} · 离线架构全景图谱</title>
<style>
:root {{
  --bg: #0f172a;
  --panel: #162033;
  --card: #1e293b;
  --card-hover: #26354d;
  --border: #334155;
  --border-soft: rgba(148,163,184,0.18);
  --text: #f1f5f9;
  --text-2: #cbd5e1;
  --muted: #94a3b8;
  --sky: #38bdf8;
  --emerald: #34d399;
  --indigo: #818cf8;
  --amber: #fbbf24;
  --rose: #fb7185;
  --violet: #a78bfa;
}}
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0; padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", "PingFang SC", sans-serif;
  font-size: 13.5px;
  line-height: 1.5;
}}
.topbar {{
  position: sticky; top: 0; z-index: 30;
  background: rgba(15,23,42,0.95);
  backdrop-filter: blur(8px);
  border-bottom: 1px solid var(--border);
  padding: 12px 20px;
  display: flex; flex-wrap: wrap; align-items: center; gap: 12px; justify-content: space-between;
}}
.brand {{ display: flex; flex-direction: column; gap: 2px; min-width: 220px; }}
.brand h1 {{ margin: 0; font-size: 16.5px; font-weight: 700; color: var(--text); letter-spacing: 0.2px; }}
.brand .sub {{ font-size: 11.5px; color: var(--muted); }}
.controls {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
input[type="search"] {{
  background: var(--card); color: var(--text);
  border: 1px solid var(--border); border-radius: 8px;
  padding: 6px 11px; font-size: 12.5px; width: 220px; outline: none;
}}
input[type="search"]:focus {{ border-color: var(--sky); }}
.btn {{
  background: var(--card); color: var(--text-2);
  border: 1px solid var(--border); border-radius: 8px;
  padding: 6px 11px; font-size: 12px; cursor: pointer;
  transition: background 0.15s, border-color 0.15s, color 0.15s;
}}
.btn:hover {{ background: var(--card-hover); color: var(--text); border-color: #475569; }}
.btn.active {{ background: #1d3557; color: var(--sky); border-color: var(--sky); }}
.btn-primary {{ background: #164e63; color: #e0f2fe; border-color: #0284c7; }}
.btn-primary:hover {{ background: #0c4a6e; }}
.kpi-strip {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(128px, 1fr));
  gap: 10px;
  padding: 14px 20px 6px;
}}
.kpi {{
  background: var(--panel); border: 1px solid var(--border-soft);
  border-radius: 10px; padding: 10px 12px;
}}
.kpi .val {{ font-size: 20px; font-weight: 700; color: var(--text); }}
.kpi .lbl {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; }}
.kpi.warn .val {{ color: var(--amber); }}
.kpi.danger .val {{ color: var(--rose); }}
.kpi.good .val {{ color: var(--emerald); }}
.tabs {{
  display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
  padding: 10px 20px;
  border-bottom: 1px solid var(--border-soft);
}}
.chip {{
  display: inline-flex; align-items: center; gap: 5px;
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 999px; padding: 3px 10px; font-size: 11.5px; color: var(--text-2);
  cursor: pointer; user-select: none;
}}
.chip .dot {{ width: 8px; height: 8px; border-radius: 50%; }}
.chip.off {{ opacity: 0.42; }}
.chip.hub {{ border-color: rgba(251,191,36,0.5); color: #fde68a; }}
.chip.cyc {{ border-color: rgba(251,113,133,0.55); color: #fecdd3; }}
.main-wrap {{ padding: 14px 20px 28px; }}
.view {{ display: none; }}
.view.active {{ display: block; }}
.topo-layout {{
  display: grid; grid-template-columns: 1fr 340px; gap: 14px; align-items: start;
}}
@media (max-width: 1100px) {{
  .topo-layout {{ grid-template-columns: 1fr; }}
}}
.canvas-card {{
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 12px; overflow: hidden;
}}
.canvas-toolbar {{
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 8px; padding: 8px 12px; background: var(--card);
  border-bottom: 1px solid var(--border-soft); font-size: 11.5px; color: var(--muted);
}}
.legend {{ display: flex; flex-wrap: wrap; gap: 12px; align-items: center; }}
.legend span {{ display: inline-flex; align-items: center; gap: 5px; }}
.legend i {{ display: inline-block; width: 14px; height: 3px; border-radius: 2px; }}
.svg-scroll {{
  overflow: auto; max-height: 72vh; padding: 8px;
  background: var(--bg);
}}
svg .node {{ cursor: pointer; transition: opacity 0.16s; outline: none; }}
svg .node:hover .node-bg {{ fill: #26354d; }}
svg .node.dimmed {{ opacity: 0.18; }}
svg .edge.dimmed {{ opacity: 0.06 !important; }}
svg .node.selected .node-bg {{ stroke: #38bdf8 !important; stroke-width: 2.6 !important; fill: #1e3a5f; }}
svg .node.upstream .node-bg {{ stroke: #fbbf24 !important; stroke-width: 2.2 !important; }}
svg .node.downstream .node-bg {{ stroke: #38bdf8 !important; stroke-width: 2.2 !important; }}
svg .edge.active-up {{ stroke: #fbbf24 !important; stroke-opacity: 0.96 !important; stroke-width: 2.2 !important; }}
svg .edge.active-down {{ stroke: #38bdf8 !important; stroke-opacity: 0.96 !important; stroke-width: 2.2 !important; }}
.inspector {{
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 12px; padding: 14px; max-height: 78vh; overflow: auto;
}}
.inspector h2 {{ margin: 0 0 6px; font-size: 14.5px; word-break: break-all; color: var(--text); }}
.inspector .meta {{ font-size: 11.5px; color: var(--muted); margin-bottom: 10px; }}
.sec {{ margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--border-soft); }}
.sec h3 {{ margin: 0 0 6px; font-size: 12px; color: var(--text-2); text-transform: uppercase; letter-spacing: 0.4px; }}
.pill-list {{ display: flex; flex-wrap: wrap; gap: 6px; }}
.link-pill {{
  background: var(--card); border: 1px solid var(--border); border-radius: 6px;
  padding: 2px 8px; font-size: 11.2px; color: var(--sky); cursor: pointer;
  max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}}
.link-pill:hover {{ background: var(--card-hover); }}
.link-pill.up {{ color: var(--amber); border-color: rgba(251,191,36,0.35); }}
.link-pill.down {{ color: var(--sky); border-color: rgba(56,189,248,0.35); }}
.link-pill.test {{ color: var(--violet); border-color: rgba(167,139,250,0.35); }}
.mini-list {{ margin: 0; padding-left: 16px; font-size: 11.8px; color: var(--text-2); }}
.mini-list li {{ margin: 2px 0; word-break: break-word; }}
.badge {{
  display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 10.5px;
  font-weight: 600; margin-right: 4px;
}}
.b-hub {{ background: rgba(251,191,36,0.18); color: #fde68a; border: 1px solid rgba(251,191,36,0.4); }}
.b-cyc {{ background: rgba(251,113,133,0.18); color: #fecdd3; border: 1px solid rgba(251,113,133,0.45); }}
.b-untest {{ background: rgba(148,163,184,0.18); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.35); }}
.b-ok {{ background: rgba(52,211,153,0.16); color: #a7f3d0; border: 1px solid rgba(52,211,153,0.38); }}
.b-only {{ background: rgba(56,189,248,0.16); color: #bae6fd; border: 1px solid rgba(56,189,248,0.35); }}
.panel-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 14px; }}
.card {{
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 12px; padding: 14px 16px; overflow: auto;
}}
.card h2 {{ margin: 0 0 10px; font-size: 14px; color: var(--text); }}
table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border-soft); vertical-align: top; }}
th {{ color: var(--muted); font-weight: 600; background: var(--card); position: sticky; top: 0; }}
tr:hover td {{ background: rgba(30,41,59,0.55); }}
code {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11.5px; color: #bae6fd; background: rgba(30,41,59,0.85);
  padding: 1px 5px; border-radius: 4px;
}}
pre.mermaid-box {{
  margin: 0; padding: 14px; background: var(--bg); color: #e2e8f0;
  border: 1px solid var(--border); border-radius: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px; line-height: 1.5; overflow: auto; max-height: 62vh; white-space: pre;
}}
.diag-strip {{
  display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center;
}}
.toast {{
  position: fixed; right: 20px; bottom: 20px;
  background: #164e63; color: #f0f9ff; border: 1px solid #38bdf8;
  padding: 8px 14px; border-radius: 8px; font-size: 12.5px;
  opacity: 0; pointer-events: none; transition: opacity 0.2s; z-index: 50;
}}
.toast.show {{ opacity: 1; }}
.footer {{
  padding: 10px 20px 24px; color: var(--muted); font-size: 11.5px;
  border-top: 1px solid var(--border-soft);
}}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <h1>{esc(report["title"])} · 架构全景图谱</h1>
    <div class="sub">离线静态分析 · {esc(report["root_label"])} · 生成于 {esc(report["generated_at"])} · 耗时 {s["modules_total"]} 模块 / {report["elapsed_ms"]} ms</div>
  </div>
  <div class="controls">
    <input id="search-box" type="search" placeholder="搜索模块 / 函数 / 路由 / 命令..." autocomplete="off">
    <button class="btn" id="btn-reset" type="button">重置高亮</button>
    <button class="btn" id="btn-zoom-in" type="button">放大 +</button>
    <button class="btn" id="btn-zoom-out" type="button">缩小 -</button>
    <button class="btn" id="btn-zoom-fit" type="button">适应画布</button>
  </div>
</header>

<section class="kpi-strip">
  <div class="kpi"><div class="val">{s["modules_total"]}</div><div class="lbl">扫描模块数（{s["total_lines"]} 行）</div></div>
  <div class="kpi"><div class="val">{s["edges_total"]}</div><div class="lbl">内部依赖边（导入 {s["import_edges"]} / API {s["api_edges"]}）</div></div>
  <div class="kpi good"><div class="val">{s["http_routes_count"]}</div><div class="lbl">HTTP 路由（对齐 {s["api_matched_count"]}）</div></div>
  <div class="kpi"><div class="val">{s["cli_commands_count"]}</div><div class="lbl">CLI 子命令</div></div>
  <div class="kpi good"><div class="val">{s["test_functions_count"]}</div><div class="lbl">测试函数（{s["test_files_count"]} 文件）</div></div>
  <div class="kpi warn"><div class="val">{s["hub_count"]}</div><div class="lbl">核心枢纽节点</div></div>
  <div class="kpi {'danger' if s['cycles_count'] else 'good'}"><div class="val">{s["cycles_count"]}</div><div class="lbl">循环依赖</div></div>
  <div class="kpi {'warn' if s['untested_count'] else 'good'}"><div class="val">{s["untested_count"]}</div><div class="lbl">无测试覆盖模块</div></div>
</section>

<nav class="tabs" aria-label="视图切换">
  <button class="btn active" data-view="topo" type="button">架构拓扑</button>
  <button class="btn" data-view="scale" type="button">规模与分布</button>
  <button class="btn" data-view="api" type="button">HTTP API 契约</button>
  <button class="btn" data-view="mermaid" type="button">Mermaid 源码</button>
  <span style="flex:1"></span>
  <span id="layer-chips" style="display:flex;flex-wrap:wrap;gap:6px;"></span>
</nav>

<main class="main-wrap">
  <section id="view-topo" class="view active">
    <div class="diag-strip" id="diag-strip"></div>
    <div class="topo-layout">
      <div class="canvas-card">
        <div class="canvas-toolbar">
          <div class="legend">
            <span><i style="background:#fbbf24"></i>上游调用者</span>
            <span><i style="background:#38bdf8"></i>下游依赖</span>
            <span><i style="background:#34d399"></i>API 虚线边</span>
            <span><i style="background:#fb7185"></i>循环依赖</span>
          </div>
          <div>点击任意节点高亮上下游并查看明细 · 端口：{esc(ports_txt)}</div>
        </div>
        <div class="svg-scroll" id="svg-scroll">{topo_svg}</div>
      </div>
      <aside class="inspector" id="inspector">
        <h2>模块详情面板</h2>
        <div class="meta">在左侧架构拓扑中点击任意节点，即可查看其上下游依赖、类与函数清单、CLI 子命令、HTTP 路由及对应单测。</div>
        <div class="sec">
          <h3>诊断摘要</h3>
          <ul class="mini-list">
            <li>跳过目录：{s["skipped_dirs"]} 个（含缓存/虚拟环境等）</li>
            <li>跳过 symlink / NTFS 重解析点：{s["skipped_reparse"]} 个</li>
            <li>解析错误：{s["parse_errors_count"]} 个</li>
            <li>识别端口：{esc(ports_txt)}</li>
          </ul>
        </div>
      </aside>
    </div>
  </section>

  <section id="view-scale" class="view">
    <div class="panel-grid">
      <div class="card">
        <h2>Top 20 模块规模分布（代码行数，点击跳转拓扑）</h2>
        {scale_svg}
      </div>
      <div class="card">
        <h2>文件类型占比</h2>
        <table id="filetype-table">
          <thead><tr><th>扩展名</th><th>文件数</th><th>行数</th><th>字节数</th></tr></thead>
          <tbody></tbody>
        </table>
      </div>
      <div class="card">
        <h2>CLI 子命令清单</h2>
        <table id="cli-table">
          <thead><tr><th>子命令</th><th>模块</th><th>行号</th><th>说明</th></tr></thead>
          <tbody></tbody>
        </table>
      </div>
      <div class="card">
        <h2>无测试覆盖模块与循环依赖</h2>
        <div id="diag-detail"></div>
      </div>
    </div>
  </section>

  <section id="view-api" class="view">
    <div class="card">
      <h2>HTTP API 契约汇总表（后端路由 × 前端调用点自动对账）</h2>
      <table id="api-table">
        <thead><tr><th>方法</th><th>路径</th><th>状态</th><th>后端模块</th><th>端口</th><th>前端调用点</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
  </section>

  <section id="view-mermaid" class="view">
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap;">
        <h2 style="margin:0;">Mermaid flowchart LR 源码（已脱敏，可一键复制）</h2>
        <button class="btn btn-primary" id="btn-copy-mmd" type="button">复制 Mermaid 源码</button>
      </div>
      <pre class="mermaid-box" id="mermaid-src">{esc(mermaid_src)}</pre>
    </div>
  </section>
</main>

<footer class="footer">
  archify-local v{VERSION} · 纯 Python 3.12 标准库离线生成 · 零外链 / 零网络请求 / 已脱敏用户路径与邮箱 · 深蓝灰主题
</footer>
<div class="toast" id="toast">已复制到剪贴板</div>

<script id="archify-data" type="application/json">{data_payload}</script>
<script>
(function() {{
  "use strict";
  const rawEl = document.getElementById("archify-data");
  const DATA = JSON.parse(rawEl.textContent || "{{}}");
  const modMap = Object.create(null);
  (DATA.modules || []).forEach(function(m) {{ modMap[m.id] = m; }});
  const layerMap = Object.create(null);
  (DATA.layers || []).forEach(function(l) {{ layerMap[l.id] = l; }});

  const hiddenLayers = new Set();
  let selectedId = null;
  let searchQuery = "";

  function esc(s) {{
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }}

  function showToast(msg) {{
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.classList.add("show");
    window.setTimeout(function() {{ t.classList.remove("show"); }}, 1800);
  }}

  // View tabs
  document.querySelectorAll("nav.tabs button[data-view]").forEach(function(btn) {{
    btn.addEventListener("click", function() {{
      const v = btn.getAttribute("data-view");
      document.querySelectorAll("nav.tabs button[data-view]").forEach(function(b) {{
        b.classList.toggle("active", b === btn);
      }});
      document.querySelectorAll("main .view").forEach(function(sec) {{
        sec.classList.toggle("active", sec.id === "view-" + v);
      }});
    }});
  }});

  // Layer chips
  const chipsHost = document.getElementById("layer-chips");
  (DATA.layers || []).forEach(function(l) {{
    const cnt = (DATA.summary.layer_counts || {{}})[l.id] || 0;
    if (!cnt) return;
    const ch = document.createElement("span");
    ch.className = "chip";
    ch.innerHTML = '<span class="dot" style="background:' + esc(l.color) + '"></span>' + esc(l.label) + ' ' + esc(cnt);
    ch.addEventListener("click", function() {{
      if (hiddenLayers.has(l.id)) {{ hiddenLayers.delete(l.id); ch.classList.remove("off"); }}
      else {{ hiddenLayers.add(l.id); ch.classList.add("off"); }}
      applyFilters();
    }});
    chipsHost.appendChild(ch);
  }});

  // Diagnosis strip (hubs & cycles)
  const diagStrip = document.getElementById("diag-strip");
  (DATA.hubs || []).slice(0, 8).forEach(function(h) {{
    const c = document.createElement("span");
    c.className = "chip hub";
    c.textContent = "枢纽 " + h.name + " (in:" + h.in_degree + ")";
    c.addEventListener("click", function() {{ jumpToNode(h.id); }});
    diagStrip.appendChild(c);
  }});
  (DATA.cycles || []).forEach(function(cyc, idx) {{
    const c = document.createElement("span");
    c.className = "chip cyc";
    c.textContent = "循环 #" + (idx + 1) + ": " + cyc.map(function(id) {{ return id.split("/").pop(); }}).join(" ⇄ ");
    c.addEventListener("click", function() {{ if (cyc.length) jumpToNode(cyc[0]); }});
    diagStrip.appendChild(c);
  }});

  // SVG references
  const svg = document.getElementById("topo-svg");
  const nodeEls = Array.from(svg.querySelectorAll(".node"));
  const edgeEls = Array.from(svg.querySelectorAll(".edge"));
  const origVB = (svg.getAttribute("viewBox") || "0 0 1200 700").split(/\\s+/).map(Number);
  let zoom = 1.0;

  function applyZoom() {{
    const w = Math.max(400, Math.round(origVB[2] * zoom));
    const h = Math.max(260, Math.round(origVB[3] * zoom));
    svg.setAttribute("width", String(w));
    svg.setAttribute("height", String(h));
  }}
  document.getElementById("btn-zoom-in").addEventListener("click", function() {{
    zoom = Math.min(2.6, +(zoom * 1.18).toFixed(2)); applyZoom();
  }});
  document.getElementById("btn-zoom-out").addEventListener("click", function() {{
    zoom = Math.max(0.45, +(zoom / 1.18).toFixed(2)); applyZoom();
  }});
  document.getElementById("btn-zoom-fit").addEventListener("click", function() {{
    const box = document.getElementById("svg-scroll");
    if (box && box.clientWidth > 200) {{
      zoom = Math.max(0.45, Math.min(1.2, +((box.clientWidth - 20) / origVB[2]).toFixed(2)));
    }} else {{ zoom = 1.0; }}
    applyZoom();
  }});

  function applyFilters() {{
    const q = searchQuery.trim().toLowerCase();
    const sel = selectedId ? modMap[selectedId] : null;
    const upSet = new Set(sel ? sel.upstream : []);
    const downSet = new Set(sel ? sel.downstream : []);

    nodeEls.forEach(function(el) {{
      const id = el.getAttribute("data-id");
      const layer = el.getAttribute("data-layer");
      const hay = el.getAttribute("data-search") || "";
      const hidden = hiddenLayers.has(layer);
      const matchSearch = !q || hay.indexOf(q) !== -1;

      el.style.display = hidden ? "none" : "";
      el.classList.remove("selected", "upstream", "downstream", "dimmed");

      if (sel) {{
        if (id === selectedId) el.classList.add("selected");
        else if (upSet.has(id)) el.classList.add("upstream");
        else if (downSet.has(id)) el.classList.add("downstream");
        else el.classList.add("dimmed");
      }} else if (q && !matchSearch) {{
        el.classList.add("dimmed");
      }}
    }});

    edgeEls.forEach(function(el) {{
      const src = el.getAttribute("data-src");
      const tgt = el.getAttribute("data-tgt");
      const isApi = el.getAttribute("data-kind") === "api";
      const sMod = modMap[src];
      const tMod = modMap[tgt];
      const hide = (sMod && hiddenLayers.has(sMod.layer)) || (tMod && hiddenLayers.has(tMod.layer));
      el.style.display = hide ? "none" : "";
      el.classList.remove("active-up", "active-down", "dimmed");
      el.setAttribute("marker-end", isApi ? "url(#arr-api)" : "url(#arr-dim)");

      if (sel) {{
        if (tgt === selectedId) {{
          el.classList.add("active-up");
          el.setAttribute("marker-end", "url(#arr-up)");
        }} else if (src === selectedId) {{
          el.classList.add("active-down");
          el.setAttribute("marker-end", "url(#arr-down)");
        }} else {{
          el.classList.add("dimmed");
        }}
      }} else if (q) {{
        const sm = sMod && (sMod.id + " " + sMod.docstring).toLowerCase().indexOf(q) !== -1;
        const tm = tMod && (tMod.id + " " + tMod.docstring).toLowerCase().indexOf(q) !== -1;
        if (!sm && !tm) el.classList.add("dimmed");
      }}
    }});

    filterTables(q);
  }}

  function renderInspector(id) {{
    const box = document.getElementById("inspector");
    const m = modMap[id];
    if (!m) return;
    const layer = layerMap[m.layer] || {{ label: m.layer, color: "#94a3b8" }};
    let badges = "";
    if (m.in_cycle) badges += '<span class="badge b-cyc">循环依赖</span>';
    if (m.is_hub) badges += '<span class="badge b-hub">核心枢纽</span>';
    if (m.is_untested) badges += '<span class="badge b-untest">无测试覆盖</span>';
    if (m.covering_tests && m.covering_tests.length) badges += '<span class="badge b-ok">已覆盖 ' + m.covering_tests.length + ' 测</span>';

    const upHtml = (m.upstream || []).length
      ? m.upstream.map(function(u) {{ return '<span class="link-pill up" data-jump="' + esc(u) + '">' + esc(u) + '</span>'; }}).join("")
      : '<span style="color:#94a3b8;font-size:11.5px;">无上游调用者</span>';
    const downHtml = (m.downstream || []).length
      ? m.downstream.map(function(d) {{ return '<span class="link-pill down" data-jump="' + esc(d) + '">' + esc(d) + '</span>'; }}).join("")
      : '<span style="color:#94a3b8;font-size:11.5px;">无下游内部依赖</span>';
    const testHtml = (m.covering_tests || []).length
      ? m.covering_tests.map(function(t) {{ return '<span class="link-pill test" data-jump="' + esc(t) + '">' + esc(t) + '</span>'; }}).join("")
      : (m.test_functions_count ? '<span class="badge b-ok">本文件含 ' + m.test_functions_count + ' 个测试函数</span>' : '<span style="color:#94a3b8;font-size:11.5px;">未映射到测试文件</span>');

    let extra = "";
    if (m.http_routes && m.http_routes.length) {{
      extra += '<div class="sec"><h3>HTTP 路由 (' + m.http_routes.length + ')</h3><ul class="mini-list">' +
        m.http_routes.map(function(r) {{ return '<li><code>' + esc(r.method) + '</code> <code>' + esc(r.path) + '</code> <span style="color:#94a3b8">L' + esc(r.lineno) + '</span></li>'; }}).join("") +
        '</ul></div>';
    }}
    if (m.api_calls && m.api_calls.length) {{
      extra += '<div class="sec"><h3>前端/脚本 API 调用 (' + m.api_calls.length + ')</h3><ul class="mini-list">' +
        m.api_calls.map(function(p) {{ return '<li><code>' + esc(p) + '</code></li>'; }}).join("") +
        '</ul></div>';
    }}
    if (m.cli_commands && m.cli_commands.length) {{
      extra += '<div class="sec"><h3>CLI 子命令 (' + m.cli_commands.length + ')</h3><ul class="mini-list">' +
        m.cli_commands.map(function(c) {{ return '<li><code>' + esc(c.name) + '</code> ' + esc(c.help) + '</li>'; }}).join("") +
        '</ul></div>';
    }}
    if (m.classes && m.classes.length) {{
      extra += '<div class="sec"><h3>类定义 (' + m.classes.length + ')</h3><ul class="mini-list">' +
        m.classes.slice(0, 20).map(function(c) {{ return '<li><code>' + esc(c.name) + '</code> <span style="color:#94a3b8">(' + (c.methods || []).length + ' 方法, L' + esc(c.lineno) + ')</span></li>'; }}).join("") +
        '</ul></div>';
    }}
    if (m.functions && m.functions.length) {{
      extra += '<div class="sec"><h3>顶层函数 (' + m.functions.length + ')</h3><ul class="mini-list">' +
        m.functions.slice(0, 25).map(function(f) {{ return '<li><code>' + esc(f.name) + '</code>' + (f.lineno ? ' <span style="color:#94a3b8">L' + esc(f.lineno) + '</span>' : '') + '</li>'; }}).join("") +
        '</ul></div>';
    }}
    if (m.parse_error) {{
      extra += '<div class="sec"><h3>解析警告</h3><div style="color:#fda4af;font-size:11.8px;">' + esc(m.parse_error) + '</div></div>';
    }}

    box.innerHTML =
      '<h2>' + esc(m.id) + '</h2>' +
      '<div class="meta">' +
        '<span style="color:' + esc(layer.color) + '">●</span> ' + esc(layer.label) +
        ' · ' + esc(m.lines) + ' 行（代码 ' + esc(m.code_lines) + '）' +
        (m.complexity ? ' · 分支复杂度 ' + esc(m.complexity) : '') +
        (m.ports && m.ports.length ? ' · 端口 ' + esc(m.ports.join(",")) : '') +
      '</div>' +
      '<div>' + badges + '</div>' +
      (m.docstring ? '<div style="margin-top:8px;color:#cbd5e1;font-size:12px;">' + esc(m.docstring) + '</div>' : '') +
      '<div class="sec"><h3>上游调用者 (' + m.in_degree + ')</h3><div class="pill-list">' + upHtml + '</div></div>' +
      '<div class="sec"><h3>下游依赖 (' + m.out_degree + ')</h3><div class="pill-list">' + downHtml + '</div></div>' +
      '<div class="sec"><h3>测试覆盖</h3><div class="pill-list">' + testHtml + '</div></div>' +
      extra;

    box.querySelectorAll("[data-jump]").forEach(function(el) {{
      el.addEventListener("click", function() {{ jumpToNode(el.getAttribute("data-jump")); }});
    }});
  }}

  function jumpToNode(id) {{
    if (!modMap[id]) return;
    // Switch back to topology tab
    document.querySelectorAll("nav.tabs button[data-view]").forEach(function(b) {{
      b.classList.toggle("active", b.getAttribute("data-view") === "topo");
    }});
    document.querySelectorAll("main .view").forEach(function(sec) {{
      sec.classList.toggle("active", sec.id === "view-topo");
    }});
    selectedId = id;
    applyFilters();
    renderInspector(id);
    const targetEl = nodeEls.find(function(el) {{ return el.getAttribute("data-id") === id; }});
    if (targetEl && targetEl.scrollIntoView) {{
      targetEl.scrollIntoView({{ block: "center", inline: "center", behavior: "smooth" }});
    }}
  }}

  nodeEls.forEach(function(el) {{
    el.addEventListener("click", function() {{
      const id = el.getAttribute("data-id");
      if (selectedId === id) {{ selectedId = null; applyFilters(); return; }}
      selectedId = id;
      applyFilters();
      renderInspector(id);
    }});
    el.addEventListener("keydown", function(ev) {{
      if (ev.key === "Enter" || ev.key === " ") {{ ev.preventDefault(); el.click(); }}
    }});
  }});

  document.querySelectorAll("#scale-svg .bar-row").forEach(function(row) {{
    row.addEventListener("click", function() {{ jumpToNode(row.getAttribute("data-jump")); }});
  }});

  document.getElementById("btn-reset").addEventListener("click", function() {{
    selectedId = null;
    searchQuery = "";
    document.getElementById("search-box").value = "";
    hiddenLayers.clear();
    chipsHost.querySelectorAll(".chip").forEach(function(c) {{ c.classList.remove("off"); }});
    applyFilters();
  }});

  document.getElementById("search-box").addEventListener("input", function(ev) {{
    searchQuery = ev.target.value || "";
    applyFilters();
  }});

  // Populate tables
  function fillFileTypes() {{
    const tb = document.querySelector("#filetype-table tbody");
    tb.innerHTML = (DATA.file_types || []).map(function(ft) {{
      return '<tr><td><code>' + esc(ft.ext) + '</code></td><td>' + esc(ft.count) + '</td><td>' + esc(ft.lines) + '</td><td>' + esc(ft.bytes) + '</td></tr>';
    }}).join("") || '<tr><td colspan="4" style="color:#94a3b8">无数据</td></tr>';
  }}

  function fillCliTable() {{
    const tb = document.querySelector("#cli-table tbody");
    tb.innerHTML = (DATA.cli_commands || []).map(function(c) {{
      return '<tr data-row="' + esc((c.command + " " + c.module + " " + c.help).toLowerCase()) + '">' +
        '<td><code>' + esc(c.command) + '</code></td>' +
        '<td><span class="link-pill" data-jump="' + esc(c.module) + '">' + esc(c.module) + '</span></td>' +
        '<td>L' + esc(c.lineno) + '</td>' +
        '<td>' + esc(c.help) + '</td></tr>';
    }}).join("") || '<tr><td colspan="4" style="color:#94a3b8">未检测到 add_parser 子命令</td></tr>';
    tb.querySelectorAll("[data-jump]").forEach(function(el) {{
      el.addEventListener("click", function() {{ jumpToNode(el.getAttribute("data-jump")); }});
    }});
  }}

  function fillApiTable() {{
    const tb = document.querySelector("#api-table tbody");
    tb.innerHTML = (DATA.api_contracts || []).map(function(a) {{
      const st = a.status === "matched"
        ? '<span class="badge b-ok">已对齐</span>'
        : (a.status === "backend-only" ? '<span class="badge b-only">仅后端</span>' : '<span class="badge b-hub">仅前端调用</span>');
      const modHtml = a.module ? '<span class="link-pill" data-jump="' + esc(a.module) + '">' + esc(a.module) + '</span>' : '<span style="color:#94a3b8">—</span>';
      const callersHtml = (a.callers || []).length
        ? a.callers.map(function(c) {{ return '<span class="link-pill" data-jump="' + esc(c) + '">' + esc(c) + '</span>'; }}).join(" ")
        : '<span style="color:#94a3b8">—</span>';
      const ports = (a.ports || []).length ? a.ports.join(",") : "—";
      return '<tr data-row="' + esc((a.method + " " + a.path + " " + a.module + " " + (a.callers || []).join(" ")).toLowerCase()) + '">' +
        '<td><code>' + esc(a.method) + '</code></td>' +
        '<td><code>' + esc(a.path) + '</code></td>' +
        '<td>' + st + '</td>' +
        '<td>' + modHtml + '</td>' +
        '<td>' + esc(ports) + '</td>' +
        '<td>' + callersHtml + '</td></tr>';
    }}).join("") || '<tr><td colspan="6" style="color:#94a3b8">未检测到 HTTP API 路由</td></tr>';
    tb.querySelectorAll("[data-jump]").forEach(function(el) {{
      el.addEventListener("click", function() {{ jumpToNode(el.getAttribute("data-jump")); }});
    }});
  }}

  function fillDiagDetail() {{
    const host = document.getElementById("diag-detail");
    let html = "";
    if ((DATA.cycles || []).length) {{
      html += '<h3 style="margin:0 0 6px;font-size:12.5px;color:#fecdd3;">循环依赖 (' + DATA.cycles.length + ')</h3><ul class="mini-list">';
      DATA.cycles.forEach(function(c) {{
        html += '<li>' + c.map(function(id) {{ return '<code>' + esc(id) + '</code>'; }}).join(" ⇄ ") + '</li>';
      }});
      html += '</ul>';
    }} else {{
      html += '<div style="color:#a7f3d0;margin-bottom:10px;">未检出循环依赖</div>';
    }}
    const ut = DATA.untested_modules || [];
    html += '<h3 style="margin:10px 0 6px;font-size:12.5px;color:#fde68a;">无测试覆盖模块 (' + ut.length + ')</h3>';
    if (ut.length) {{
      html += '<div class="pill-list">' + ut.map(function(id) {{
        return '<span class="link-pill" data-jump="' + esc(id) + '">' + esc(id) + '</span>';
      }}).join("") + '</div>';
    }} else {{
      html += '<div style="color:#a7f3d0;">所有生产 Python 模块均有映射测试</div>';
    }}
    if ((DATA.parse_errors || []).length) {{
      html += '<h3 style="margin:10px 0 6px;font-size:12.5px;color:#fda4af;">解析错误</h3><ul class="mini-list">';
      DATA.parse_errors.forEach(function(pe) {{
        html += '<li><code>' + esc(pe.module) + '</code>: ' + esc(pe.error) + '</li>';
      }});
      html += '</ul>';
    }}
    host.innerHTML = html;
    host.querySelectorAll("[data-jump]").forEach(function(el) {{
      el.addEventListener("click", function() {{ jumpToNode(el.getAttribute("data-jump")); }});
    }});
  }}

  function filterTables(q) {{
    document.querySelectorAll("tr[data-row]").forEach(function(tr) {{
      const hay = tr.getAttribute("data-row") || "";
      tr.style.display = (!q || hay.indexOf(q) !== -1) ? "" : "none";
    }});
  }}

  // Copy Mermaid (file:// safe fallback)
  document.getElementById("btn-copy-mmd").addEventListener("click", function() {{
    const text = DATA.mermaid || "";
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(text).then(
        function() {{ showToast("Mermaid 源码已复制"); }},
        function() {{ fallbackCopy(text); }}
      );
    }} else {{
      fallbackCopy(text);
    }}
  }});

  function fallbackCopy(text) {{
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {{ document.execCommand("copy"); showToast("Mermaid 源码已复制"); }}
    catch (err) {{ showToast("请手动全选复制"); }}
    document.body.removeChild(ta);
  }}

  fillFileTypes();
  fillCliTable();
  fillApiTable();
  fillDiagDetail();
}})();
</script>
</body>
</html>
"""
    return html_doc


def _write_utf8(path: str | Path, content: str) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8", newline="\n")
    return p


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="archify",
        description="Offline single-file interactive repository architecture map generator (pure stdlib).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    pa = sub.add_parser("analyze", help="Analyze a local repository read-only and export HTML/Mermaid/JSON.")
    pa.add_argument("target_dir", help="Target directory to analyze (read-only).")
    pa.add_argument("--title", default=None, help="Report title (defaults to directory name).")
    pa.add_argument("--html", dest="html_out", default=None, help="Output path for standalone interactive HTML.")
    pa.add_argument("--mermaid", dest="mermaid_out", default=None, help="Output path for Mermaid flowchart LR (.mmd).")
    pa.add_argument("--json-out", dest="json_out", default=None, help="Output path for structured JSON report.")
    pa.add_argument("--exclude", action="append", default=[], help="Extra directory name to skip (repeatable).")
    pa.add_argument("--json", action="store_true", help="Print full JSON summary to stdout.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        extra_excludes: list[str] = []
        for item in args.exclude:
            extra_excludes.extend(x.strip() for x in item.split(",") if x.strip())
        try:
            report = analyze_repository(args.target_dir, title=args.title, extra_excludes=extra_excludes)
        except FileNotFoundError as exc:
            print(redact_text(str(exc)), file=sys.stderr)
            return 2

        mermaid_src = render_mermaid(report)
        outputs: dict[str, str] = {}
        if args.mermaid_out:
            p = _write_utf8(args.mermaid_out, mermaid_src)
            outputs["mermaid"] = redact_text(str(p))
        if args.json_out:
            p = _write_utf8(args.json_out, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
            outputs["json"] = redact_text(str(p))
        if args.html_out:
            html_src = render_html(report, mermaid_src)
            p = _write_utf8(args.html_out, html_src)
            outputs["html"] = redact_text(str(p))

        if args.json:
            payload = dict(report["summary"])
            payload["title"] = report["title"]
            payload["elapsed_ms"] = report["elapsed_ms"]
            payload["outputs"] = outputs
            print(json.dumps(redact_obj(payload), ensure_ascii=False, indent=2))
        else:
            s = report["summary"]
            print(
                f"[archify] {report['title']}: modules={s['modules_total']} "
                f"edges={s['edges_total']} routes={s['http_routes_count']} "
                f"cli={s['cli_commands_count']} tests={s['test_functions_count']} "
                f"hubs={s['hub_count']} cycles={s['cycles_count']} "
                f"untested={s['untested_count']} elapsed={report['elapsed_ms']}ms"
            )
            for k, v in outputs.items():
                print(f"  -> {k}: {v}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
