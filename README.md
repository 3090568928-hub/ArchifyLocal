# 离线代码架构图谱生成器（ArchifyLocal）

> 纯标准库、只读静态分析的单文件交互式代码仓库架构拓扑生成器。

[![CI](https://github.com/3090568928-hub/ArchifyLocal/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ArchifyLocal/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 核心能力

- **零外部依赖静态解析**：纯 Python 3.10+ 标准库解析 Python / JS / PS1 / JSON / MD 中的 AST 导入、路由、CLI 与测试映射，无需 `pip install`、Node.js 或联网调用。
- **五层防重叠 SVG 拓扑**：自动将模块划分为 `ui_cli`、`http_sec`、`core`、`data_cfg`、`test_ci` 五层并生成无重叠坐标的单文件交互图谱，支持点击高亮上下游依赖链路。
- **循环依赖与枢纽分析**：内置 Tarjan SCC 算法精准检出循环依赖，统计枢纽模块排行及测试覆盖/未测模块映射。
- **API 契约对账与多格式导出**：自动抽取后端 HTTP 路由与前端 `fetch` / PowerShell 调用并标记 `matched` / `frontend-only` / `backend-only`，同步导出 Mermaid `flowchart LR` 与脱敏 JSON。

## 快速开始

```bash
python -B archify.py analyze <repo-dir> \
  --title "My Project Architecture" \
  --html out/archify-map.html \
  --mermaid out/archify-map.mmd \
  --json-out out/archify-map.json \
  --json

# 额外排除生成目录
python -B archify.py analyze <repo-dir> --exclude dist --exclude generated --html out/map.html

# 运行离线单元测试
python -B -m unittest discover -s tests -v
```

## 设计原则与安全边界

- **严格只读与防循环遍历**：绝不修改目标仓库，自动跳过符号链接与 Windows NTFS 重解析点（`FILE_ATTRIBUTE_REPARSE_POINT`）。
- **离线自包含与隐私脱敏**：输出 HTML 采用深蓝灰主题（`#0f172a` / `#162033` / `#1e293b`），零外网 CDN 并转义 XSS；用户路径替换为 `<USER_HOME>`、邮箱替换为 `[REDACTED_EMAIL]`。
- **开源致谢**：架构可视化思路借鉴自 [tt-a1i/archify](https://github.com/tt-a1i/archify)（Apache-2.0）。

---

<details>
<summary>English Documentation</summary>

# ArchifyLocal

**Repository:** <https://github.com/3090568928-hub/ArchifyLocal>

A zero-dependency, completely offline, read-only static analyzer that generates single-file interactive repository architecture maps with SVG topology, cycle detection, API contract reconciliation, and Mermaid export. Inspired by [tt-a1i/archify](https://github.com/tt-a1i/archify) (Apache-2.0).

## Architecture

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

## Features

- **Zero dependencies**: pure Python 3.10+ standard library (no `pip install`, no Node.js, no network calls).
- **Read-only & safe**: skips symlinks and Windows NTFS reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
- **5-layer topology**: classifies modules into `ui_cli`, `http_sec`, `core`, `data_cfg`, and `test_ci` with mathematically non-overlapping SVG coordinates.
- **Cycle & hub analysis**: Tarjan SCC circular dependency detection, hub module ranking, and test coverage / untested module mapping.
- **API contract reconciliation**: extracts Python HTTP handlers (`do_GET`/`do_POST`/decorators), JS `fetch`/`apiFetch`, and PowerShell calls to flag `matched`, `frontend-only`, and `backend-only` routes.
- **Privacy redaction & offline HTML**: masks user-profile paths (`<USER_HOME>`) and emails (`[REDACTED_EMAIL]`), escapes XSS payloads, uses dark slate-blue theme (`#0f172a` / `#162033` / `#1e293b`), zero external URLs/CDNs.

## Quick Start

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

## Testing

```bash
python -B -m compileall -q archify.py tests
python -B -m unittest discover -s tests -v
```

`tests/test_privacy.py` scans the repository with generic structural patterns (Windows default hostnames, RFC1918 IPv4 literals, concrete user-profile paths, non-example emails) and supports runtime extensions via `ARCHIFYLOCAL_PRIVACY_DENYLIST` or a git-ignored `.privacy-denylist` file.

## Acknowledgements

Inspired by [tt-a1i/archify](https://github.com/tt-a1i/archify) (Apache-2.0).

## License

[MIT](LICENSE)

</details>
