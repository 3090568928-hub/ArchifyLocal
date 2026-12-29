#!/usr/bin/env python3
"""Offline unit tests for archify-local (pure Python 3.12 stdlib)."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPT_DIR))

import archify  # noqa: E402


def _write(base: Path, rel: str, text: str) -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")
    return p


class TestArchify(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="archify_test_")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_sample_repo(self) -> Path:
        r = self.root / "sample_repo"
        r.mkdir(parents=True, exist_ok=True)
        _write(r, "app/__init__.py", '"""Sample app package."""\n')
        _write(
            r,
            "app/config.py",
            '"""Config module."""\nDEFAULT_TIMEOUT = 10\nSETTINGS = {"env": "local"}\n',
        )
        _write(
            r,
            "app/core.py",
            '"""Core business logic."""\n'
            "from . import config\n"
            "class Engine:\n"
            "    def run(self, x):\n"
            "        if x > 0:\n"
            "            return x + 1\n"
            "        return 0\n"
            "def compute(v):\n"
            "    return Engine().run(v) if v else 0\n",
        )
        _write(
            r,
            "app/server.py",
            '"""HTTP server."""\n'
            "import http.server\n"
            "from app.core import compute\n"
            "from app import config\n"
            "DEFAULT_PORT = 8899\n"
            "class Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            '        path = self.path\n'
            '        if path == "/api/status":\n'
            "            return None\n"
            '        if path.startswith("/api/items/"):\n'
            "            return None\n"
            '        if path == "/healthz":\n'
            "            return None\n"
            "    def do_POST(self):\n"
            '        route = self.path\n'
            '        if route == "/api/run":\n'
            "            return None\n"
            "        routes = {'/api/reset': lambda: None}\n"
            "        return routes.get(route)\n",
        )
        _write(
            r,
            "app/routes_deco.py",
            "class DummyApp:\n"
            "    def get(self, p): return lambda f: f\n"
            "    def route(self, p, methods=None): return lambda f: f\n"
            "app = DummyApp()\n"
            '@app.get("/api/ping")\n'
            "def ping(): pass\n"
            '@app.route("/api/batch", methods=["POST", "PUT"])\n'
            "def batch(): pass\n",
        )
        _write(
            r,
            "cli.py",
            '"""CLI entrypoint."""\n'
            "import argparse\n"
            "from app.core import compute\n"
            "from app.server import DEFAULT_PORT\n"
            "def main():\n"
            "    p = argparse.ArgumentParser()\n"
            '    p.add_argument("--port", default=8898, type=int)\n'
            "    sub = p.add_subparsers(dest='cmd')\n"
            '    sub.add_parser("serve", help="Start HTTP server")\n'
            '    sub.add_parser("check", help="Run offline checks")\n'
            'if __name__ == "__main__":\n'
            "    main()\n",
        )
        _write(
            r,
            "app/untested_helper.py",
            '"""Orphan helper without tests."""\ndef orphan(): return 42\n',
        )
        _write(
            r,
            "web/app.js",
            "async function load() {\n"
            '  await fetch("/api/status");\n'
            '  await apiFetch(`/api/items/${id}?full=1`);\n'
            '  await fetch("/api/run", { method: "POST" });\n'
            '  await fetch("/api/missing_endpoint");\n'
            "}\n",
        )
        _write(
            r,
            "scripts/probe.ps1",
            "param([string]$HostName = '127.0.0.1')\n"
            "function Invoke-Probe {\n"
            "  Invoke-RestMethod 'http://127.0.0.1:8899/healthz'\n"
            "}\n",
        )
        _write(r, "presets/default.json", '{"mode": "fast", "limit": 5}\n')
        _write(r, "README.md", "# Sample Repo\nContact dev@example.com\n")
        _write(
            r,
            "tests/test_core.py",
            "from app.core import compute\n"
            "def test_compute_pos(): assert compute(1) == 2\n"
            "class TestCoreExtra:\n"
            "    def test_zero(self): assert compute(0) == 0\n",
        )
        _write(
            r,
            "tests/test_server.py",
            "import app.server\n"
            "def test_port(): assert app.server.DEFAULT_PORT == 8899\n",
        )
        _write(r, "tests/fakes/mock_srv.py", "def make_fake(): return {}\n")
        return r

    def test_01_ast_import_edges_and_relative_imports(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r, title="Sample")
        edges = {(e["source"], e["target"], e["kind"]) for e in rep["edges"]}
        self.assertIn(("app/core.py", "app/config.py", "import"), edges)
        self.assertIn(("app/server.py", "app/core.py", "import"), edges)
        self.assertIn(("app/server.py", "app/config.py", "import"), edges)
        self.assertIn(("cli.py", "app/core.py", "import"), edges)
        self.assertIn(("cli.py", "app/server.py", "import"), edges)

    def test_02_classes_functions_complexity_and_main_guard(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r)
        mods = {m["id"]: m for m in rep["modules"]}
        core = mods["app/core.py"]
        self.assertEqual([c["name"] for c in core["classes"]], ["Engine"])
        self.assertEqual(core["classes"][0]["methods"], ["run"])
        self.assertIn("compute", [f["name"] for f in core["functions"]])
        self.assertGreaterEqual(core["complexity"], 3)
        self.assertTrue(mods["cli.py"]["has_main_guard"])
        self.assertFalse(core["has_main_guard"])

    def test_03_cli_subcommand_extraction(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r)
        cmds = {c["command"]: c["help"] for c in rep["cli_commands"]}
        self.assertEqual(cmds["serve"], "Start HTTP server")
        self.assertEqual(cmds["check"], "Run offline checks")
        self.assertEqual(rep["summary"]["cli_commands_count"], 2)

    def test_04_http_routes_and_decorators(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r)
        routes = {(a["method"], a["path"]) for a in rep["api_contracts"] if a["status"] != "frontend-only"}
        self.assertIn(("GET", "/api/status"), routes)
        self.assertIn(("GET", "/api/items"), routes)
        self.assertIn(("GET", "/healthz"), routes)
        self.assertIn(("POST", "/api/run"), routes)
        self.assertIn(("POST", "/api/reset"), routes)
        self.assertIn(("GET", "/api/ping"), routes)
        self.assertIn(("POST", "/api/batch"), routes)
        self.assertIn(("PUT", "/api/batch"), routes)

    def test_05_port_detection(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r)
        self.assertIn(8899, rep["summary"]["ports"])
        self.assertIn(8898, rep["summary"]["ports"])

    def test_06_circular_dependency_detection(self) -> None:
        r = self.root / "cyc_repo"
        _write(r, "a.py", "import b\n")
        _write(r, "b.py", "import c\n")
        _write(r, "c.py", "import a\n")
        _write(r, "solo.py", "import solo\n")
        _write(r, "clean.py", "x = 1\n")
        rep = archify.analyze_repository(r)
        self.assertEqual(rep["summary"]["cycles_count"], 2)
        cycs = rep["cycles"]
        self.assertIn(["a.py", "b.py", "c.py"], cycs)
        self.assertIn(["solo.py"], cycs)
        mods = {m["id"]: m for m in rep["modules"]}
        self.assertTrue(mods["a.py"]["in_cycle"])
        self.assertFalse(mods["clean.py"]["in_cycle"])

    def test_07_acyclic_repo_zero_cycles_and_hub_detection(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r)
        self.assertEqual(rep["summary"]["cycles_count"], 0)
        hub_ids = {h["id"] for h in rep["hubs"]}
        self.assertIn("app/core.py", hub_ids)
        for h in rep["hubs"]:
            self.assertNotEqual(h["layer"], "test_ci")

    def test_08_test_mapping_and_untested_detection(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r)
        mods = {m["id"]: m for m in rep["modules"]}
        self.assertEqual(rep["summary"]["test_functions_count"], 3)
        self.assertEqual(rep["summary"]["test_files_count"], 2)
        self.assertIn("tests/test_core.py", mods["app/core.py"]["covering_tests"])
        self.assertFalse(mods["app/core.py"]["is_untested"])
        self.assertTrue(mods["app/untested_helper.py"]["is_untested"])
        self.assertIn("app/untested_helper.py", rep["untested_modules"])
        self.assertFalse(mods["app/__init__.py"]["is_untested"])

    def test_09_js_api_contract_reconciliation(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r)
        by_path = {(a["method"], a["path"]): a for a in rep["api_contracts"]}
        self.assertEqual(by_path[("GET", "/api/status")]["status"], "matched")
        self.assertEqual(by_path[("POST", "/api/run")]["status"], "matched")
        self.assertEqual(by_path[("GET", "/api/items")]["status"], "matched")
        self.assertEqual(by_path[("CALL", "/api/missing_endpoint")]["status"], "frontend-only")
        self.assertEqual(by_path[("GET", "/api/ping")]["status"], "backend-only")
        api_edges = [e for e in rep["edges"] if e["kind"] == "api"]
        self.assertTrue(any(e["source"] == "web/app.js" and e["target"] == "app/server.py" for e in api_edges))

    def test_10_ps1_json_md_and_file_type_stats(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r)
        mods = {m["id"]: m for m in rep["modules"]}
        self.assertEqual(mods["scripts/probe.ps1"]["kind"], "powershell")
        self.assertIn("Invoke-Probe", [f["name"] for f in mods["scripts/probe.ps1"]["functions"]])
        self.assertIn("/healthz", mods["scripts/probe.ps1"]["api_calls"])
        self.assertEqual(mods["presets/default.json"]["kind"], "json")
        self.assertIn("mode", mods["presets/default.json"]["docstring"])
        self.assertEqual(mods["README.md"]["kind"], "markdown")
        exts = {ft["ext"] for ft in rep["file_types"]}
        self.assertTrue({".py", ".js", ".ps1", ".json", ".md"}.issubset(exts))

    def test_11_parse_error_resilience(self) -> None:
        r = self.root / "bad_repo"
        _write(r, "broken.py", "def bad(:\n    pass\n")
        _write(r, "bad.json", "{not valid json")
        _write(r, "ok.py", "x = 1\n")
        rep = archify.analyze_repository(r)
        self.assertEqual(rep["summary"]["parse_errors_count"], 2)
        err_mods = {pe["module"] for pe in rep["parse_errors"]}
        self.assertEqual(err_mods, {"broken.py", "bad.json"})

    def test_12_skip_noise_dirs_and_exclude_flag(self) -> None:
        r = self.root / "skip_repo"
        _write(r, "real.py", "a = 1\n")
        _write(r, ".git/ignored.py", "a = 1\n")
        _write(r, "__pycache__/ignored.py", "a = 1\n")
        _write(r, ".venv/ignored.py", "a = 1\n")
        _write(r, "node_modules/ignored.js", "function f(){}\n")
        _write(r, ".edge-profile/cache.json", '{"a":1}\n')
        _write(r, ".backup-20261229/old.py", "a = 1\n")
        _write(r, "custom_skip/skip.py", "a = 1\n")
        rep = archify.analyze_repository(r, extra_excludes=["custom_skip"])
        ids = {m["id"] for m in rep["modules"]}
        self.assertEqual(ids, {"real.py"})
        self.assertGreaterEqual(rep["summary"]["skipped_dirs"], 7)

    def test_13_reparse_point_and_symlink_skipped(self) -> None:
        r = self.root / "link_repo"
        _write(r, "keep.py", "x = 1\n")
        reparse_file = _write(r, "junction_file.py", "x = 2\n")
        orig_fn = archify.is_reparse_or_symlink

        def fake_check(p):
            try:
                if Path(p).resolve() == reparse_file.resolve():
                    return True
            except OSError:
                pass
            return orig_fn(p)

        with mock.patch.object(archify, "is_reparse_or_symlink", side_effect=fake_check):
            rep = archify.analyze_repository(r)
        ids = {m["id"] for m in rep["modules"]}
        self.assertEqual(ids, {"keep.py"})
        self.assertEqual(rep["summary"]["skipped_reparse"], 1)

        # Also verify FILE_ATTRIBUTE_REPARSE_POINT bit detection directly
        fake_stat = mock.Mock(st_mode=0o040755, st_file_attributes=archify.FILE_ATTRIBUTE_REPARSE_POINT)
        with mock.patch("archify.os.lstat", return_value=fake_stat):
            self.assertTrue(archify.is_reparse_or_symlink(r))

    def test_14_layer_classification_all_five(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r)
        mods = {m["id"]: m["layer"] for m in rep["modules"]}
        self.assertEqual(mods["cli.py"], "ui_cli")
        self.assertEqual(mods["web/app.js"], "ui_cli")
        self.assertEqual(mods["app/server.py"], "http_sec")
        self.assertEqual(mods["app/core.py"], "core")
        self.assertEqual(mods["presets/default.json"], "data_cfg")
        self.assertEqual(mods["app/config.py"], "data_cfg")
        self.assertEqual(mods["tests/test_core.py"], "test_ci")

    def test_15_mermaid_export_validity(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r, title='Repo [Test] "X"')
        mmd = archify.render_mermaid(rep)
        self.assertIn("flowchart LR", mmd)
        self.assertIn("subgraph ui_cli", mmd)
        self.assertIn("subgraph http_sec", mmd)
        self.assertIn("-->", mmd)
        self.assertIn("-. api .->", mmd)
        self.assertIn("classDef core", mmd)
        self.assertNotIn("dev@example.com", mmd)

    def test_16_html_theme_offline_and_security_hygiene(self) -> None:
        r = self._build_sample_repo()
        rep = archify.analyze_repository(r, title="Hygiene Check")
        mmd = archify.render_mermaid(rep)
        doc = archify.render_html(rep, mmd)
        low = doc.lower()
        # Deep blue-gray theme required
        self.assertIn("#0f172a", low)
        self.assertIn("#162033", low)
        self.assertIn("#1e293b", low)
        # Strict bans
        self.assertNotIn("#000000", low)
        self.assertNotIn("setinterval", low)
        self.assertIsNone(re.search(r"""(?:src|href)\s*=\s*["']https?:""", low))
        self.assertNotIn("@import", low)
        self.assertNotIn("cdn.", low)
        # Self-contained SVG & JS data
        self.assertIn("<svg id=\"topo-svg\"", doc)
        self.assertIn('id="archify-data"', doc)
        self.assertIn("flowchart LR", doc)

    def test_17_xss_escaping_and_script_breakout_defense(self) -> None:
        r = self.root / "xss_repo"
        payload = '</script><script>alert(1)</script><img src=x onerror=alert(2)>'
        _write(r, "evil.py", f'"""{payload}"""\ndef fn(): pass\n')
        _write(r, "README.md", f"# {payload}\n")
        rep = archify.analyze_repository(r, title=payload)
        mmd = archify.render_mermaid(rep)
        doc = archify.render_html(rep, mmd)
        # Must not contain unescaped breakout script tags
        self.assertNotIn("<script>alert(1)</script>", doc)
        self.assertNotIn("<img src=x onerror=alert(2)>", doc)
        # Embedded JSON must escape </script>
        m = re.search(r'<script id="archify-data" type="application/json">(.*?)</script>', doc, re.DOTALL)
        self.assertIsNotNone(m)
        json_text = m.group(1)
        self.assertNotIn("<", json_text)
        parsed = json.loads(json_text)
        self.assertIn("evil.py", [x["id"] for x in parsed["modules"]])

    def test_18_global_redaction_paths_and_emails(self) -> None:
        r = self.root / "redact_repo"
        p_alice = "\\".join(["C:", "Users", "Alice", "proj"])
        p_charlie = "\\".join(["C:", "Users", "Charlie", "secret.txt"])
        p_bob = "/".join(["", "home", "bob", "work"])
        p_dave = "/".join(["", "Users", "Dave", "data"])
        e_alice = "@".join(["alice", "example.org"])
        e_ops = "@".join(["ops", "example.net"])
        e_dev = "@".join(["dev", "example.com"])
        p_alice_esc = p_alice.replace("\\", "\\\\")
        _write(
            r,
            "info.py",
            f'"""Owner: {e_alice} path {p_alice_esc} and {p_bob}."""\n'
            f"USER_PATH = r'{p_charlie}'\n"
            f"CONTACT = '{e_ops}'\n",
        )
        _write(r, "README.md", f"# Docs for {e_dev}\nSee {p_dave}\n")
        rep = archify.analyze_repository(r, title=p_alice)
        mmd = archify.render_mermaid(rep)
        doc = archify.render_html(rep, mmd)
        blob = json.dumps(rep, ensure_ascii=False) + "\n" + mmd + "\n" + doc
        for leak in ("Alice", "bob", "Charlie", "Dave", e_alice, e_ops, e_dev):
            self.assertNotIn(leak, blob, f"Leaked sensitive token: {leak}")
        self.assertIn("<USER_HOME>", blob)
        self.assertIn("[REDACTED_EMAIL]", blob)

    def test_19_cli_exit_codes_and_outputs(self) -> None:
        r = self._build_sample_repo()
        out_dir = self.root / "out"
        html_p = out_dir / "map.html"
        mmd_p = out_dir / "map.mmd"
        json_p = out_dir / "map.json"
        script = str(SCRIPT_DIR / "archify.py")

        proc = subprocess.run(
            [
                sys.executable, "-B", script, "analyze", str(r),
                "--title", "CLI Test",
                "--html", str(html_p),
                "--mermaid", str(mmd_p),
                "--json-out", str(json_p),
                "--json",
            ],
            capture_output=True, text=True, encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["title"], "CLI Test")
        self.assertGreaterEqual(summary["modules_total"], 12)
        self.assertTrue(html_p.exists() and html_p.stat().st_size > 10000)
        self.assertTrue(mmd_p.exists() and "flowchart LR" in mmd_p.read_text(encoding="utf-8"))
        self.assertTrue(json_p.exists() and json.loads(json_p.read_text(encoding="utf-8"))["schema"] == "archify-local/v1")

        # Missing target directory returns exit code 2
        proc_bad = subprocess.run(
            [sys.executable, "-B", script, "analyze", str(self.root / "does_not_exist")],
            capture_output=True, text=True, encoding="utf-8",
        )
        self.assertEqual(proc_bad.returncode, 2)

    def test_20_layout_no_overlapping_nodes(self) -> None:
        r = self.root / "big_repo"
        for i in range(40):
            _write(r, f"pkg/mod_{i:02d}.py", f'"""Module {i}."""\ndef f{i}(): return {i}\n')
        rep = archify.analyze_repository(r)
        layout = archify._compute_layout(rep)
        rects = list(layout["positions"].values())
        self.assertEqual(len(rects), 40)
        for i in range(len(rects)):
            a = rects[i]
            for j in range(i + 1, len(rects)):
                b = rects[j]
                overlap_x = a["x"] < b["x"] + b["w"] and a["x"] + a["w"] > b["x"]
                overlap_y = a["y"] < b["y"] + b["h"] and a["y"] + a["h"] > b["y"]
                self.assertFalse(overlap_x and overlap_y, f"Overlap between node {i} and {j}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
