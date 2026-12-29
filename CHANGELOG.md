# Changelog

## 1.0.0 - 2026-12-29

### Added
- **Pure-stdlib static AST & multi-language topology analyzer (`archify.py`)**:
  - Python AST import graph (including relative imports), classes/methods/functions, branch-count complexity, `if __name__ == "__main__"`, `argparse` subcommands, and port constants.
  - Lightweight scanners for JavaScript/TypeScript (`fetch`, API literals), PowerShell (`function`, local API calls), JSON presets, and Markdown headings.
- **5-layer non-overlapping SVG layout & interactive HTML**:
  - Layers: `ui_cli`, `http_sec`, `core`, `data_cfg`, `test_ci`.
  - Click-to-highlight upstream/downstream call graph, zero external CDNs, dark slate-blue theme (`#0f172a` / `#162033` / `#1e293b`), XSS-safe JSON embedding.
- **Tarjan SCC circular dependency detection** & **HTTP API contract reconciliation** (`matched`, `frontend-only`, `backend-only`).
- **Mermaid `flowchart LR` exporter** and **global path/email redaction**.
- **Cross-platform CI** (`ubuntu-latest` + `windows-latest`, Python 3.12), 20 offline unit tests, and 4 generic structural privacy tests.
