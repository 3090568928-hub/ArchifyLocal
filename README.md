# ArchifyLocal

[![CI](https://github.com/3090568928-hub/ArchifyLocal/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ArchifyLocal/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/deps-stdlib%20only-34d399)
![License](https://img.shields.io/badge/license-MIT-slate)

**Repository:** <https://github.com/3090568928-hub/ArchifyLocal>

零外部依赖（纯 Python 标准库）、完全离线、只读静态分析的交互式代码仓库架构图谱生成器。Inspired by [tt-a1i/archify](https://github.com/tt-a1i/archify) (Apache-2.0).

A zero-dependency, completely offline, read-only static analyzer that generates single-file interactive repository architecture maps with SVG topology, cycle detection, API contract reconciliation, and Mermaid export.

---

## Architecture / 架构总览

```mermaid
flowchart LR
    A["Repository Source\nPy / JS / PS1 / JSON / MD"] --> B["Static Parsers\nAST imports, routes, CLI, tests\nSkip symlinks / reparse points"]
    B --> C["Graph Analysis\n5-Layer Classification\nTarjan SCC Cycle Detection\nHub & Untested Mapping"]
    C --> D["API Contract Reconciler\nmatched / frontend-only / backend-only"]
    C --> E["Non-Overlapping Layout\n5-layer SVG coordinates"]
    D --> F["Offline Single-File HTML\nClick upstream/downstream highlight"]
    E --> F
    C --> G["Mermaid flowchart LR\n& Redacted JSON Report"]
```

---

## Features / 核心特性

- **Zero dependencies**: pure Python 3.10+ standard library (no `pip install`, no Node.js, no network calls).
- **Read-only & safe**: skips symlinks and Windows NTFS reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
- **5-layer topology**: classifies modules into `ui_cli`, `http_sec`, `core`, `data_cfg`, and `test_ci` with mathematically non-overlapping SVG coordinates.
- **Cycle & hub analysis**: Tarjan SCC circular dependency detection, hub module ranking, and test coverage / untested module mapping.
- **API contract reconciliation**: extracts Python HTTP handlers (`do_GET`/`do_POST`/decorators), JS `fetch`/`apiFetch`, and PowerShell calls to flag `matched`, `frontend-only`, and `backend-only` routes.
- **Privacy redaction & offline HTML**: masks user-profile paths (`<USER_HOME>`) and emails (`[REDACTED_EMAIL]`), escapes XSS payloads, uses dark slate-blue theme (`#0f172a` / `#162033` / `#1e293b`), zero external URLs/CDNs.

---

## Quick Start / 快速开始

```bash
python -B archify.py analyze <repo-dir> \
  --title "My Project Architecture" \
  --html out/archify-map.html \
  --mermaid out/archify-map.mmd \
  --json-out out/archify-map.json \
  --json
```

Optional extra directory exclusions:

```bash
python -B archify.py analyze <repo-dir> --exclude dist --exclude generated --html out/map.html
```

---

## Testing / 离线测试

```bash
python -B -m compileall -q archify.py tests
python -B -m unittest discover -s tests -v
```

`tests/test_privacy.py` scans the repository with generic structural patterns (Windows default hostnames, RFC1918 IPv4 literals, concrete user-profile paths, non-example emails) and supports runtime extensions via `ARCHIFYLOCAL_PRIVACY_DENYLIST` or a git-ignored `.privacy-denylist` file.

---

## Acknowledgements / 开源致谢

Inspired by [tt-a1i/archify](https://github.com/tt-a1i/archify) (Apache-2.0).

## License

[MIT](LICENSE)
