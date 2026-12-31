# 离线代码架构图谱生成器（ArchifyLocal）

> 纯 Python 标准库、只读零联网的单文件交互式代码仓库架构拓扑、循环依赖与 API 契约对账生成器。

[![CI](https://github.com/3090568928-hub/ArchifyLocal/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ArchifyLocal/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-0284c7)](https://github.com/3090568928-hub/ArchifyLocal/releases/tag/v1.0.0)
[![Python 3.10+ | Zero-Dep Stdlib](https://img.shields.io/badge/python-3.10%2B%20%7C%200%20deps-334155)](#安装与命令行速查)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 项目定位与核心价值

在中大型多语言代码仓库的演进与重构过程中，架构文档极易与真实源码脱节：Python 模块间隐蔽的循环依赖难以人工排查，前端 `fetch` 请求与后端 HTTP 路由可能出现契约断层，新增业务模块缺少对应的单测映射；而依赖 Node.js、Graphviz 或云端服务的图谱工具往往面临环境部署繁琐或源码外发合规限制。

**ArchifyLocal** 仅使用 Python 3.10+ 标准库（`ast`、`json`、`re`、`html`、`pathlib`），无需安装任何第三方依赖，也不执行目标仓库中的任何代码。工具在本地以严格只读方式完成毫秒级静态扫描，一次性输出自包含交互式 SVG 架构全景 HTML、Mermaid `flowchart LR` 拓扑源码与全量脱敏 JSON 报告（`archify-local/v1`）。

**目录导航**

- [项目定位与核心价值](#项目定位与核心价值)
- [系统架构与工作流](#系统架构与工作流)
- [核心功能与模块机制](#核心功能与模块机制)
- [安装与命令行速查](#安装与命令行速查)
- [设计原则与安全边界](#设计原则与安全边界)
- [项目结构与测试排障](#项目结构与测试排障)
- [开源协议与致谢](#开源协议与致谢)
- [English Documentation](#english-documentation)

## 系统架构与工作流

```mermaid
flowchart LR
    A["本地目标仓库 (.py / .js / .ts / .ps1 / .json / .md)"] --> B["安全目录遍历器 (跳过缓存目录与 symlink / NTFS 重解析点)"]
    B --> C["多语言静态解析器 (Python AST / JS 路由扫描 / PS1 / JSON / MD)"]
    C --> D["依赖图与拓扑诊断 (5 层归类 / Tarjan SCC 环检测 / 枢纽与未测映射)"]
    C --> E["HTTP API 契约对账器 (matched / frontend-only / backend-only)"]
    D --> F["防重叠 SVG 坐标引擎 (5 泳道自适应分列与三次贝塞尔连线)"]
    E --> F
    D --> G["全局隐私脱敏器 (替换 <USER_HOME> 与 [REDACTED_EMAIL])"]
    F --> G
    G --> H["单文件交互式 HTML (--html 深蓝灰零外链报告)"]
    G --> I["Mermaid 拓扑源码 (--mermaid flowchart LR)"]
    G --> J["结构化诊断数据 (--json-out archify-local/v1)"]
```

## 核心功能与模块机制

### 1. 多语言静态解析与抽取维度

解析器对小于 `2 MiB` 的源码文件执行零执行静态抽取，遇到语法损坏的源文件自动记入 `parse_errors` 并继续扫描其余模块：

| 语言 / 文件类型 | 匹配扩展名 | 解析机制 | 核心抽取维度 |
| :--- | :--- | :--- | :--- |
| **Python** | `.py` | `ast.parse` 纯语法树遍历 | 内部绝对与相对导入（`level >= 1` 及同级回退）、顶层类与继承基类/方法、同步与异步函数、`test_*` 计数、AST 分支复杂度、`if __name__ == "__main__"`、`argparse` `add_parser` 子命令、端口常量（`PORT` / `*_PORT` / `--port`）、`BaseHTTPRequestHandler`（`do_GET`..`do_OPTIONS`）及 `@app.route`/`@app.get` 装饰器路由 |
| **JavaScript / TypeScript** | `.js`, `.mjs`, `.cjs`, `.ts` | 轻量静态正则扫描 | 顶层及导出 `function` / `async function` 清单、`fetch` / `apiFetch` / `request` / `axios.*` / `.open()` 调用及 `/api/*`、`/health*` 路径字面量（自动归一 `${...}` 为 `{param}`） |
| **PowerShell** | `.ps1`, `.psm1` | 轻量静态正则扫描 | `function` 定义清单、`param(...)` 入口声明、针对 `127.0.0.1` 或 `localhost` 的本地端口与 `/api*`、`/health*` 接口调用 |
| **JSON / Markdown** | `.json`, `.md` | `json.loads` / 标题提取 | JSON 顶层键名摘要（前 6 项）或数组长度并捕获 `JSONDecodeError` 行号；Markdown 首条一级标题（`# H1`）摘要 |
| **其他文本资产** | `.toml`, `.yaml`, `.yml`, `.jsx`, `.tsx`, `.css`, `.html`, `.sh` 等 | `TEXT_EXT_WHITELIST` 统计 | 纳入 `file_types` 汇总各扩展名的文件数量、总行数与字节占比（跳过 `.pyc` / `.pyo` / `.pyd`） |

### 2. 五层架构自动归类与防重叠 SVG 布局

`classify_layer` 按确定性优先级将每个模块归入五大标准架构泳道，随后由 `_compute_layout` 以固定节点盒（`216 × 54` px，水平间距 `24` px、垂直间距 `14` px，单列上限 `12` 行并按规模自动扩展为 `1–3` 列）计算严格零碰撞的 SVG 坐标：

| 层级 ID | 泳道名称 | 主题色 | 归类判定规则（按源码评估优先级） | 泳道内排序与连线渲染 |
| :--- | :--- | :--- | :--- | :--- |
| `test_ci` | 测试与 CI 层 | `#a78bfa` | 位于 `tests/`、`test/`、`__tests__/` 目录，或文件名为 `test_*`、`*_test.py`、`conftest.py`、`bench_*.py` | 按 `(not is_hub, -in_degree, -lines, id)` 排序 |
| `data_cfg` | 数据与配置层 | `#fbbf24` | `.json` / `.md` 模块；或含 `config.py`、`settings.py`、`schema`、`presets`、`archive.py`、`store.py`、`db.py` 及 `presets/`、`config/`、`schemas/`、`docs/` 目录下的模块 | 同列内部调用向右弧线绕行，跨层采用三次贝塞尔曲线 |
| `ui_cli` | UI / CLI 入口层 | `#38bdf8` | JS/TS 前端模块；或含 `cli_commands`、`*_cli.py`、`cli.py`、`main.py`、`__main__.py`、`launch_*`、`run_*` 的入口模块 | 点击或按 `Enter` 选中节点：上游入边高亮 `#fbbf24`，下游出边高亮 `#38bdf8` |
| `http_sec` | HTTP 服务与安全层 | `#34d399` | 定义了 `http_routes`，或含端口且文件名匹配 `server`/`bridge`/`http`/`service`，或匹配 `server.py`、`redact.py`、`guard`、`security`、`policy`、`auth` | Python `import` 渲染为实线边，跨语言 `api` 调用渲染为 `#34d399` 虚线边 |
| `core` | 核心算法 / 业务层 | `#818cf8` | 未命中上述专项规则的领域流水线、核心引擎与通用业务模块 | 环节点描边 `#fb7185`（`环`），枢纽描边 `#fbbf24`（`枢纽`） |

### 3. 循环依赖、核心枢纽与测试覆盖映射

- **非递归 Tarjan 强连通分量（SCC）环检测**：`find_cycles` 采用显式调用栈的非递归 Tarjan 算法，避免超深依赖图触发 Python 递归栈上限；同时识别多节点循环环路（`A -> B -> C -> A`）与模块自导入环（`[solo.py]`），标记 `in_cycle: true`。
- **自适应核心枢纽（Hub）识别**：取全仓非零入度（`in_degree`）分布的 65% 分位数并钳制在 `[2, 3]` 区间作为 `hub_threshold`（默认 `3`），将非 `test_ci` 层的高入度被依赖模块标记为 `is_hub: true`。
- **测试覆盖与未测模块定位**：结合测试模块的直接 AST 导入入边与规范化文件词干匹配（`test_<stem>` / `<stem>_test`，词干长度 `>= 3`），为生产 Python 模块生成 `covering_tests` 列表；凡 `code_lines > 0`、非 `__init__.py` 且无任何映射测试的生产 Python 模块均标记 `is_untested: true` 并汇总至 `untested_modules`。

### 4. 前后端 HTTP API 契约三态对账与多格式导出

对账器将 Python 后端路由与 JS/TS/PowerShell 调用路径经 `normalize_api_path` 归一化后执行精确匹配与动态路径前缀匹配：

| 对账状态 | 含义 | 图谱与报告行为 |
| :--- | :--- | :--- |
| `matched` | 后端已声明路由，且仓库内存在至少 1 处前端或脚本调用点 | 记录后端模块、行号、端口与全部 `callers`，并在模块间自动生成 `"kind": "api"` 跨语言依赖边 |
| `frontend-only` | 前端或脚本发起了该路径请求（标记 `method: "CALL"`），但未检出对应后端路由 | 在 HTML「HTTP API 契约」面板高亮告警，辅助排查拼写漂移、废弃接口或外部网关路由 |
| `backend-only` | 后端已实现该 HTTP 路由，但当前仓库内未检出静态前端或脚本调用点 | 标注为仅后端暴露路由，便于核对对外开放 API 或未清理的历史端点 |

导出产物支持三种互补格式：
- **单文件交互式 HTML（`--html`）**：内联全部 CSS、静态 SVG 与 JSON 数据，零外部请求即可在浏览器直接打开。
- **Mermaid 源码（`--mermaid`）**：按 5 大泳道生成 `subgraph`、标记 `[CYCLE]` / `[HUB]` 并附深蓝灰 `classDef` 样式的 `flowchart LR` 文件。
- **结构化脱敏 JSON（`--json-out`）**：遵循 `"schema": "archify-local/v1"`，便于接入 CI 架构守护门禁或二次分析。

| 产物维度 | 视图 / 顶层字段 | 真实结构与交互能力说明 |
| :--- | :--- | :--- |
| **HTML 视图 1** | `架构拓扑` (`#view-topo`) | 顶部 8 项 KPI 卡片、枢纽与循环依赖快捷诊断条、5 泳道交互式 SVG 画布（点击/键盘 `Enter` 高亮上下游、缩放与适应画布）及右侧模块详情检查器 |
| **HTML 视图 2** | `规模与分布` (`#view-scale`) | Top 20 模块代码行数横向 SVG 柱图（点击直接跳转拓扑节点）、`file_types` 扩展名占比表、`cli_commands` 子命令表、循环依赖与未测模块明细 |
| **HTML 视图 3** | `HTTP API 契约` (`#view-api`) | 后端路由方法、归一化路径、三态对账徽章（已对齐 / 仅后端 / 仅前端调用）、后端实现模块、监听端口与前端调用点互跳列表 |
| **HTML 视图 4** | `Mermaid 源码` (`#view-mermaid`) | 预渲染完整已脱敏 `flowchart LR` 文本，内置 `navigator.clipboard` 与离线 `file://` 兼容剪贴板复制回退 |
| **JSON 顶层摘要** | `schema` / `version` / `summary` | 固定 `"archify-local/v1"` 与 `"1.0.0"`；`summary` 含 `modules_total`、`edges_total`（`import_edges` / `api_edges`）、`http_routes_count`、`api_matched_count`、`cli_commands_count`、`test_files_count`、`test_functions_count`、`hub_count`、`cycles_count`、`untested_count`、`parse_errors_count`、`skipped_dirs`、`skipped_reparse`、`ports`、`total_lines`、`layer_counts` |
| **JSON 拓扑明细** | `modules` / `edges` / `hubs` / `cycles` | `modules` 含每个模块的 `id`、`layer`、`lines`、`code_lines`、`complexity`、`classes`、`functions`、`http_routes`、`api_calls`、`upstream`、`downstream`、`in_degree`、`out_degree`、`in_cycle`、`is_hub`、`covering_tests`、`is_untested`；同步输出 `untested_modules`、`api_contracts`、`cli_commands`、`file_types`、`parse_errors` |

### CI 架构门禁集成示例

由于 `--json` 会向标准输出打印结构化统计摘要，可在本地或 CI 流水线中直接断言零循环依赖与零解析错误：

```bash
python -B archify.py analyze . --json-out out/arch.json --json
```

## 安装与命令行速查

仅需 Python `>= 3.10`（跨平台 CI 在 Ubuntu 与 Windows 的 Python `3.12` 下持续验证）。可直接以源码脚本运行，也可通过可编辑模式注册 `archify-local` 命令入口：

```bash
# 方式一：直接通过源码运行（推荐加 -B 禁用字节码生成）
python -B archify.py analyze --help

# 方式二：安装命令行入口 archify-local（零第三方依赖包下载）
pip install --no-deps -e .
archify-local analyze --help
```

### `analyze` 子命令参数表

| 参数 | 类型 / 默认值 | 说明 |
| :--- | :--- | :--- |
| `target_dir` | 位置参数（必填） | 待执行只读静态分析的本地代码仓库根目录 |
| `--title <TEXT>` | `str` / 默认取目录名 | 自定义报告标题（同步写入 HTML 顶栏、Mermaid 注释头与 JSON `title`） |
| `--html <PATH>` | `str` / `None` | 输出单文件离线交互式 HTML 报告路径（自动创建父目录） |
| `--mermaid <PATH>` | `str` / `None` | 输出 Mermaid `flowchart LR` 拓扑源码（`.mmd`）路径 |
| `--json-out <PATH>` | `str` / `None` | 输出 `archify-local/v1` 完整结构化脱敏 JSON 报告路径 |
| `--exclude <DIR>` | 可重复或逗号分隔 / `[]` | 在内置忽略列表（`.git`、`__pycache__`、`.venv`、`node_modules`、`.backup*` 等）之外额外跳过的目录名 |
| `--json` | 布尔开关 / `False` | 向标准输出（`stdout`）打印含 `summary`、`elapsed_ms` 与 `outputs` 的 JSON 摘要（默认打印单行文本摘要） |

**退出码与环境变量**
- 退出码 `0`：扫描与指定导出全部成功；退出码 `2`：`target_dir` 不存在、非目录或命令行参数错误。
- `ARCHIFYLOCAL_PRIVACY_DENYLIST`：`tests/test_privacy.py` 运行时附加敏感词黑名单（英文逗号分隔，亦可置于已被 Git 忽略的 `.privacy-denylist` 文件中）。

### 多场景实战示例

```bash
# 1. 全量生成交互式 HTML、Mermaid 与 JSON 报告，并在终端输出 JSON 摘要
python -B archify.py analyze /path/to/repo \
  --title "Core Service Topology" \
  --html out/archify-map.html \
  --mermaid out/archify-map.mmd \
  --json-out out/archify-map.json \
  --json

# 2. 排除构建产物与自动生成代码目录（支持多次传参或逗号拼接）
python -B archify.py analyze /path/to/repo \
  --exclude dist,generated \
  --exclude third_party \
  --html out/clean-map.html
```

## 设计原则与安全边界

- **严格只读与防重解析点环路**：全程不向目标仓库写入任何文件，设置 `sys.dont_write_bytecode = True`；目录遍历前通过 `os.lstat` 检测符号链接与 Windows NTFS 重解析点（`FILE_ATTRIBUTE_REPARSE_POINT = 0x400`），遇到 Junction 或软链立即跳过并计入 `skipped_reparse`，彻底杜绝跨目录逃逸与死循环。
- **全局隐私自动脱敏**：`redact_obj` 在数据导出前递归清洗所有字符串与字典键，将 Windows（`C:\Users\<user>`）与 POSIX（`/home/...`、`/Users/...`）用户主目录统一替换为 `<USER_HOME>`，将邮箱地址统一替换为 `[REDACTED_EMAIL]`。
- **零外链防 XSS 深蓝灰 HTML**：输出 HTML 采用深蓝灰配色（`#0f172a` 背景、`#162033` 面板、`#1e293b` 卡片），零外部 CDN、零远程字体、零 `setInterval` 轮询；所有动态文本均经 `html.escape` 转义，内嵌 `<script id="archify-data" type="application/json">` 额外将 `<`、`>`、`&`、`\u2028`、`\u2029` 编码为 Unicode 转义序列以阻断 `</script>` 闭合注入。
- **已知静态分析边界**：大于 `2 MiB` 的大体积单文件仅计入 `file_types` 字节统计而不进入 AST 解析；运行期动态拼接的 URL 或 `importlib.import_module` 动态导入不在纯静态 AST 推导范围内；JS/TS 模块聚焦于函数声明与前端 HTTP API 调用抽取，不解析前端打包器别名导入图。

## 项目结构与测试排障

```text
ArchifyLocal/
├── .github/workflows/ci.yml   # Ubuntu + Windows (Python 3.12) 双平台离线 CI
├── tests/
│   ├── __init__.py
│   ├── test_archify.py        # 20 项核心功能单测（AST/分层/环检测/API 对账/防重叠/防 XSS/脱敏）
│   └── test_privacy.py        # 4 项仓库结构隐私与二进制洁净度门禁单测
├── .gitignore
├── CHANGELOG.md
├── LICENSE                    # MIT 开源协议
├── README.md
├── archify.py                 # 单文件零依赖核心引擎与 CLI 入口
└── pyproject.toml             # 标准 PEP 621 元数据（archify-local 命令行入口）
```

运行离线字节码编译检查与完整单元测试套件（实测共 **24** 个测试用例全部通过）：

```bash
python -B -m compileall -q archify.py tests
python -B -m unittest discover -s tests -v
```

### 常见问题排障表

| 现象 | 常见原因 | 处理方式 |
| :--- | :--- | :--- |
| 执行 `analyze` 返回退出码 `2` | `target_dir` 路径不存在、指向了普通文件而非目录，或必选参数缺失 | 核对目标仓库目录路径拼写，确认传入的是有效目录 |
| 部分目录或文件未出现在拓扑图中 | 命中了内置忽略列表（如 `.venv`、`node_modules`、`.backup*`）、属于符号链接/NTFS Junction，或单文件体积超过 `2 MiB` | 查看报告右侧诊断摘要中的 `skipped_dirs` 与 `skipped_reparse` 计数；大体积生成物属预期跳过 |
| 某源文件未生成类或函数明细 | 源文件存在语法错误（如损坏的 `.py` 或非法 `.json`） | 在 HTML「规模与分布」底部的解析错误区或 JSON `parse_errors` 字段查看具体行号与异常信息 |
| 后端路由被标记为 `backend-only` | 前端使用运行期动态变量拼接完整路径，或该接口仅供外部客户端/命令行调用 | 将前端请求前缀收敛为静态可识别的 `/api/...` 模板字符串（如 `` `/api/items/${id}` ``），解析器可自动归一为 `/api/items/{param}` 对齐 |
| 生产模块被标记为 `is_untested` | 测试文件既未直接 `import` 该模块，测试文件名也未遵循 `test_<模块词干>.py` 命名 | 在对应单测中显式导入目标模块，或按 `test_<stem>.py` / `<stem>_test.py` 规范命名测试文件 |
| `test_privacy.py` 报错失败 | 工作区文本中混入了私有网段 IPv4、真实主机名、具体用户目录、非示例域名邮箱或 `.pyc` 文件 | 使用 `python -B` 运行避免生成字节码，并将文档与示例中的路径/地址替换为 `<USER_HOME>`、`127.0.0.1` 或 `example.com` |

## 开源协议与致谢

本项目基于 [MIT License](LICENSE) 开源。代码架构静态可视化的设计思路受 [tt-a1i/archify](https://github.com/tt-a1i/archify)（Apache-2.0）启发，全部解析、布局与渲染代码均基于 Python 标准库独立实现。

---

<a id="english-documentation"></a>
<details>
<summary>English Documentation</summary>

# ArchifyLocal

**Repository:** <https://github.com/3090568928-hub/ArchifyLocal> · **Version:** `v1.0.0` · **Python:** `>=3.10` (0 external dependencies)

ArchifyLocal is a zero-dependency, completely offline, read-only static analyzer that generates single-file interactive repository architecture maps with collision-free 5-layer SVG topology, iterative Tarjan SCC circular dependency detection, hub and untested module surfacing, HTTP API contract reconciliation, and Mermaid export. Inspired by [tt-a1i/archify](https://github.com/tt-a1i/archify) (Apache-2.0).

## System Architecture

```mermaid
flowchart LR
    A["Repository Source (.py / .js / .ts / .ps1 / .json / .md)"] --> B["Safe Scanner (Skip noise dirs & symlinks / NTFS reparse points)"]
    B --> C["Static Parsers (Python AST, JS fetch, PS1, JSON, Markdown)"]
    C --> D["Topology Engine (5-Layer Classification, Tarjan SCC, Hubs & Tests)"]
    C --> E["API Contract Reconciler (matched / frontend-only / backend-only)"]
    D --> F["Collision-Free 5-Swimlane SVG Layout & Redactor"]
    E --> F
    F --> G["Standalone Offline HTML (--html Dark Slate-Blue Report)"]
    F --> H["Mermaid flowchart LR (--mermaid) & JSON (--json-out)"]
```

## Key Capabilities Matrix

| Capability | Implementation Details |
| :--- | :--- |
| **Multi-Language Static Parsing** | Pure `ast.parse` for Python (relative/dotted imports, classes, sync/async functions, branch complexity, `argparse` subcommands, port constants, `do_*` & `@app.route`/`@app.get` HTTP routes); lightweight scanners for JS/TS (`fetch`/`apiFetch`/`axios`), PowerShell (`function`, loopback API calls), JSON top-level keys, and Markdown H1 headings. |
| **5-Layer Non-Overlapping SVG** | Automatically classifies modules into `ui_cli` (`#38bdf8`), `http_sec` (`#34d399`), `core` (`#818cf8`), `data_cfg` (`#fbbf24`), and `test_ci` (`#a78bfa`) with `216x54` px cards and click-to-highlight upstream/downstream call chains. |
| **Cycles, Hubs & Test Mapping** | Iterative Tarjan SCC detects multi-node and self-import cycles; 65th-percentile adaptive in-degree threshold highlights hub modules; import edges + filename stems (`test_<stem>`) identify `untested_modules`. |
| **API Contract Reconciliation** | Normalizes query strings and `${param}` templates to cross-check backend HTTP handlers against frontend/script calls (`matched`, `frontend-only`, `backend-only`) and synthesizes cross-language `api` edges. |
| **Safety & Privacy Hygiene** | Read-only execution (`sys.dont_write_bytecode = True`), skips symlinks and Windows `FILE_ATTRIBUTE_REPARSE_POINT`, masks user home paths (`<USER_HOME>`) and emails (`[REDACTED_EMAIL]`), zero external CDNs, full HTML/JSON `<script>` XSS escaping. |

## CLI Quick Start

```bash
# Export interactive HTML, Mermaid flowchart, and redacted JSON report
python -B archify.py analyze <repo-dir> \
  --title "My Project Architecture" \
  --html out/archify-map.html \
  --mermaid out/archify-map.mmd \
  --json-out out/archify-map.json \
  --json

# Skip additional build or generated directories (exit code 0 on success, 2 on invalid path)
python -B archify.py analyze <repo-dir> --exclude dist --exclude generated --html out/map.html
```

## Offline Testing

```bash
python -B -m compileall -q archify.py tests
python -B -m unittest discover -s tests -v
```

Runs **24** offline unit tests (`20` analyzer/layout/security tests in `tests/test_archify.py` + `4` repository privacy & hygiene gates in `tests/test_privacy.py`, extensible via `ARCHIFYLOCAL_PRIVACY_DENYLIST` or `.privacy-denylist`).

## License

Released under the [MIT License](LICENSE).

</details>
