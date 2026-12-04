# 多语言适配架构设计与开发文档（Polyglot Architecture Plan）

[Back to README](../README.md) · [Architecture](architecture.md) · [Roadmap](roadmap.md) · [Validation](validation.md) · [AGENTS.md](../AGENTS.md)

---

## 1. 核心结论：能否一次适配当前所有主流语言？

**分层来看：可以一次打通所有主流语言的「结构解析 + 语义发现 + Critic 评审 + 基础静态质量 + PR/SARIF 报告」；但「深度语义规则」和「容器化可执行校验/动态复现」必须按语言生态分批落地。**

| 能力层 | 能否一次覆盖所有主流语言 | 实现机制 | 首批覆盖语言 |
| :--- | :--- | :--- | :--- |
| **L0 编排与评审内核**（Triage/Bundling/Discovery/Critic/Report/MCP） | **是（100% 通用）** | 去掉 `.py` 硬编码扩展名过滤，改由 `LanguageRegistry` 驱动 | 所有文本语言 |
| **L1 通用语法与结构索引**（符号切片、行数、嵌套深度、圈复杂度、调用/导入骨架、文件 Bundle） | **是（一次覆盖）** | `SyntaxAdapter` + `tree-sitter-language-pack` 统一语法树与节点分类表 | Python, JS/TS/TSX, Go, Java, Rust, C/C++, C#, Ruby, PHP, Kotlin, Swift, Bash |
| **L2 确定性缺陷/质量规则**（硬编码密钥、命令/SQL 注入、空检查、阻塞/锁、冗余 AST） | **通用规则一次覆盖；深规则分梯队** | 跨语言通用正则 + 声明式 Tree-sitter `.scm` 查询规则包（Tier A / B / C） | Tier A：Python, TS/JS, Go, Java；Tier B：Rust, C/C++, C#, PHP, Ruby, Kotlin |
| **L3 容器可执行校验与动态复现**（Lint/Types/Tests/Build/Sandbox Repro） | **否（按生态插件化逐个接入）** | `CheckToolchainAdapter` 抽象接口 + 按语言分拆硬化离线容器镜像 | M1 保持 Python；M4 扩展 JS/TS (`eslint`/`tsc`/`vitest`), Go (`go vet`/`go test`), Java/Rust |

**推荐总体方案**：采用 **`Tree-sitter`（`tree-sitter-language-pack`，内置 Python 3.11+ 预编译轮子，许可证干净、覆盖全部主流语言）作为统一 AST 底座**，同时保留标准库 `ast` 作为 Python 的零开销高速后端，并复用已落地的只读 MCP Client 缝隙可选挂载外部 LSP（`pyright` / `typescript-language-server` / `gopls` / `rust-analyzer`）补齐跨文件类型与调用解析。

---

## 2. 当前代码库 Python 强耦合点审计

通过对 [src/sentinel/](../src/sentinel/) 全量扫描，当前所有阻断多语言的耦合集中在以下模块：

| 模块 | 当前 Python 强耦合点 | 改造目标 |
| :--- | :--- | :--- |
| [repository.py](../src/sentinel/repository.py) | `relative.suffix == ".py"`、`ast.parse`、`tokenize.detect_encoding`；将 JS/TS/Go/Rust 等直接写入 `uninspected_files`；`CONTEXT_NAMES` 缺少 `go.mod` / `Cargo.toml` / `pom.xml` / `tsconfig.json` 等多语言清单 | 委托 `LanguageRegistry` 与 `SyntaxAdapter` 判断是否受支持并做 fail-closed 语法校验；补齐常见工程清单文件；未知或二进制/超预算文件继续走原预算与逃逸检查 |
| [snapshot.py](../src/sentinel/snapshot.py) | `is_test_file()` 仅识别 `test_*.py` / `*_test.py` | 扩展识别各语言测试文件约定（`*.test.ts`、`*.spec.js`、`*_test.go`、`*Test.java`、`*_spec.rb`、`*Tests.cs` 等） |
| [triage.py](../src/sentinel/agents/triage.py) | `slice_ast_symbols()` 直接调用 `ast.parse`；`if not file_path.endswith(".py"): continue`；`classify_trust_zone` 仅匹配 Python 装饰器 | 通过 `SyntaxAdapter.slice_symbols()` 提取作用域、导入和跨语言信任边界装饰器/注解/属性 |
| [quality/index.py](../src/sentinel/quality/index.py) | 仅收集 `.py`；依赖 `ast.Module` 解析 `Import`/`ImportFrom` 与 `Call`；`build_semantic_bundles` / `expand_delta_scope` 过滤 `.py`；`_test_file_neighbors` 仅剥离 `test_`/`_test` | 抽象为多语言 `RepositoryIndex`：保存 `ParsedUnit` 与 `ExtractedSymbol`（保留 Python `trees` 高速路径），统一填充 `symbols`、`dependencies`、`calls`、`hashes` 与多语言测试邻接 |
| [quality/analyzers.py](../src/sentinel/quality/analyzers.py) | `redundancy` / `readability` / `maintainability` / `performance` / `security` 直接遍历 `ast.*` 节点（`ast.If`, `ast.For`, `ast.Try` 等） | M1 将 `readability` / `maintainability` / `redundancy` 扩展为基于 `ExtractedSymbol` 预计算结构指标；`performance` / `security` 保留 Python 精确语义并于 M2 接入跨语言 `.scm` 规则包 |
| [quality/pipeline.py](../src/sentinel/quality/pipeline.py) | 使用 `index.trees` 统计 `analyzed_files` 与 `complete` 门禁，且限制提示文案硬编码为 Python | 改为基于 `index.units` 判定覆盖率与完整性，并如实披露多语言静态分析能力边界 |
| [agents/logic.py](../src/sentinel/agents/logic.py) | 硬编码 `ast.FunctionDef` 与 `global` / `items=[]` | Python 规则留在 Python 快速路径；非 Python 符号通过 `SyntaxAdapter.run_declarative_rules()` 执行声明式 `.scm` 检查 |
| [agents/security.py](../src/sentinel/agents/security.py) | `SECRET_PATTERNS` 通用，`shell=True` / `eval` / SQL 拼接硬编码 `ast.Call`；`synthetic_secret_fixture` 调用 `ast.parse` | 密钥扫描升级为全语言通用；Python AST 注入规则与 `synthetic_secret_fixture` 仅作用于 Python，其余语言在 M2 迁移至 `.scm` 危险 Sink 表 |
| [agents/anti_bloat.py](../src/sentinel/agents/anti_bloat.py) | 硬编码检查 Python `if x is None` 与裸 `except:` | M1 仅对 Python 启用 `ast` 检查避免语法误解析；M2 按语言接入 `.scm` 空 `catch` / 吞错误与内部空检查规则 |
| [agents/risk.py](../src/sentinel/agents/risk.py) & [critic.py](../src/sentinel/agents/critic.py) | `risk.py` 使用 `ast.parse` 算复杂度；`critic.py` 硬编码 `endswith(".py")`、`"test" in path` 及 `_valid_concurrency_source` | 复杂度委托 `SyntaxAdapter`；测试路径复用 `is_test_file()`；并发复核按语言隔离；预算统计覆盖全部受支持源码文件 |
| [agents/discovery.py](../src/sentinel/agents/discovery.py) & [quality/contextual.py](../src/sentinel/quality/contextual.py) | 过滤 `endswith(".py")` 与 `prompt` 默认假定 Python | `LanguageRegistry` 驱动文件过滤；`select_rule_templates` 按文件语言与测试文件约定注入对应检查清单 |
| [conventions.py](../src/sentinel/conventions.py) | `select_rule_templates()` 硬编码 `tests/` 与 `test_` 判断测试文件 | 统一复用 `snapshot.is_test_file()` 识别多语言测试文件 |
| [agents/consolidator.py](../src/sentinel/agents/consolidator.py) | 使用 `ast.parse()` 校验 GitHub ````suggestion```` 替换块语法 | 通过 `SyntaxAdapter.is_valid_syntax()` 校验任意语言的修复建议代码块 |
| [agents/test_synthesizer.py](../src/sentinel/agents/test_synthesizer.py) | 仅支持生成并语法校验 `pytest` 脚本，未按文件语言门控 | 显式限定仅对 Python 发现生成/修复 `pytest` 复现脚本；非 Python `LOGIC` 发现直接标记 `UNTESTED`，不浪费 LLM 配额 |
| [checks/runner.py](../src/sentinel/checks/runner.py) | 硬编码 `ruff` / `mypy` / `pytest` / `build` / `pip-audit` | 抽象 `CheckToolchainAdapter` 协议，按仓库清单文件（`pyproject.toml` / `package.json` / `go.mod` / `pom.xml` / `Cargo.toml`）选择验证器 |
| [graph.py](../src/sentinel/graph.py) & [llm.py](../src/sentinel/llm.py) | `_SECURITY_SENSITIVE_TOKENS` 偏重 Python；`set_review_snapshot` 只过滤 `.py`；`reviewer_implementation_hash()` 仅哈希 `.py` | 扩展 `_SECURITY_SENSITIVE_TOKENS` 覆盖多语言危险 Sink；`set_review_snapshot` 覆盖全部受支持源码；`reviewer_implementation_hash()` 同时纳入 `.py` 与 `.scm` |
| [agents/project.py](../src/sentinel/agents/project.py) & [report.py](../src/sentinel/report.py) | `project.py` 仅统计 `.py` 测试与 `pyproject.toml`；`report.py` 硬编码 `"Python files statically analyzed"` 与 `"No Python files"` | 统一统计多语言源码、测试文件与多生态清单文件，并在报告文案中准确表述“受支持源码文件” |
| [harness/aacr_eval.py](../src/sentinel/harness/aacr_eval.py) | `load_aacr_dataset` 默认只过滤 `language == "python"` | 放宽为 `--languages python,typescript,go,java,...` 或 `all` |

---

## 3. 目标架构设计

```mermaid
flowchart TD
    Diff["Diff / Repository Files"] --> Registry["LanguageRegistry (src/sentinel/languages/registry.py)"]
    Registry --> Py["PythonASTAdapter (stdlib ast, fast path)"]
    Registry --> TS["TreeSitterAdapter (tree-sitter-language-pack: JS/TS/Go/Java/Rust/C/C++/C#/Ruby/PHP)"]
    Py --> IR["Unified Syntax IR (ParsedUnit · ExtractedSymbol · ExtractedImport · ExtractedCall)"]
    TS --> IR
    IR --> Index["Polyglot RepositoryIndex & Semantic Bundler"]
    IR --> Rules["Deterministic Rule Engine (Secret Patterns + Declarative .scm Query Rules)"]
    Index --> Discovery["Semantic Discovery (Prefix-Cached + Language Rule Templates)"]
    Discovery --> Repro["Sandbox Repro (Pluggable Language Runner / Fail-Closed)"]
    Rules --> Repro
    Repro --> Critic["Batched & Concurrent Critic + Evidence Ceiling"]
    Critic --> Quality["Language-Agnostic Quality Analyzers + Contextual Advice"]
    Quality --> Report["Consolidator (Syntax-Checked Suggestions · SARIF · PR Summary)"]
```

### 3.1 语言配置清单（Declarative `LanguageProfile`）

新增包 `src/sentinel/languages/`（保持位于依赖图底层，不依赖 `quality`/`agents`/`graph`/`cli`/`github`/`repository`）：

```text
src/sentinel/languages/
  __init__.py
  base.py            # SyntaxAdapter Protocol, ParsedUnit, ExtractedSymbol, LanguageProfile
  registry.py        # 文件扩展名 -> LanguageProfile 路由、测试命名判定与适配器缓存
  python_adapter.py  # 复用现有 stdlib ast 高速路径，零行为回退
  treesitter.py      # 统一 TreeSitterAdapter（驱动所有主流非 Python 语言）
  profiles.py        # 各语言声明式节点映射表（函数/类/分支/嵌套/终止符/导入/调用/测试命名）
  queries/           # 按语言与规则分类组织的 Tree-sitter .scm 查询文件（M2 填充，M1 预留打包与哈希）
    common_security/
    typescript/
    go/
    java/
    rust/
```

核心抽象接口（`src/sentinel/languages/base.py`）：

```python
@dataclass(frozen=True)
class LanguageProfile:
    name: str                                    # e.g. "typescript", "go", "java", "rust"
    ts_grammar: str                              # tree-sitter-language-pack grammar key
    extensions: tuple[str, ...]
    function_node_types: tuple[str, ...]
    class_node_types: tuple[str, ...]
    branch_node_types: tuple[str, ...]           # 计算圈复杂度
    nesting_node_types: tuple[str, ...]          # 计算最大嵌套深度
    import_node_types: tuple[str, ...]
    call_node_types: tuple[str, ...]
    terminator_node_types: tuple[str, ...]       # return / throw / break / continue（不可达代码检测）
    block_node_types: tuple[str, ...]            # 代码块容器节点
    perimeter_annotations: tuple[str, ...]       # @GetMapping, app.get(, http.HandleFunc 等
    test_filename_patterns: tuple[str, ...]      # *.test.ts, *_test.go, *Test.java 等
    comment_prefix: str

@dataclass(frozen=True)
class ExtractedSymbol:
    name: str
    qualified_name: str
    kind: Literal["function", "class"]
    start_line: int
    end_line: int
    body_start_line: int
    body_end_line: int
    syntax_node: Any
    cyclomatic_complexity: int
    max_nesting_depth: int
    statement_count: int
    canonical_body: str
    unreachable_locations: tuple[tuple[int, int, str, str], ...] = ()

class SyntaxAdapter(Protocol):
    profile: LanguageProfile
    def parse(self, path: str, source: str) -> ParsedUnit: ...
    def is_valid_syntax(self, code: str) -> bool: ...
    def slice_symbols(self, path: str, source: str, changed_lines: set[int], *, unit: Optional[ParsedUnit] = None) -> list[ASTSymbolScope]: ...
    def repository_symbols(self, path: str, source: str, *, unit: Optional[ParsedUnit] = None) -> list[ASTSymbolScope]: ...
    def extract_index_symbols(self, unit: ParsedUnit) -> list[ExtractedSymbol]: ...
    def extract_imports(self, unit: ParsedUnit) -> list[ExtractedImport]: ...
    def extract_calls(self, unit: ParsedUnit, symbols: list[ExtractedSymbol]) -> list[ExtractedCall]: ...
    def cyclomatic_complexity(self, code: str) -> int: ...
    def run_declarative_rules(self, unit: ParsedUnit, symbols: list[ASTSymbolScope]) -> list[Finding]: ...
```

### 3.2 用一张表一次适配 12+ 主流语言的设计要点与工程细节

为什么 `TreeSitterAdapter` 可以**不写 12 套分析器**，而通过配置驱动一次覆盖主流语言？因为：

1. **作用域切片（Slicing）与结构指标预计算**：
   - 只需在 `LanguageProfile` 中配置各语言的 `function_node_types` 与 `class_node_types`，共用同一套基于 byte/row 范围与 `changed_lines` 求交的切片引擎即可。
   - 圈复杂度、最大嵌套深度、归一化函数体指纹与不可达语句位置直接在 `extract_index_symbols(unit)` 遍历 `ParsedUnit` 节点时一次性算完，**避免从类方法中切出源码片段再重新解析导致缩进或无宿主类方法解析失败**；`cyclomatic_complexity(code)` 仅作为 `risk.py` 等单片段入口的兜底。
   - **必须处理语言语法树特例**：JS/TS `export_statement` 包裹导出函数/箭头函数、`arrow_function` 名称位于父级 `variable_declarator`、Rust `#[attr]` 是函数前置兄弟节点 `attribute_item`、C/C++ 函数名嵌套在 `function_declarator -> declarator` 内。
2. **Fail-Closed 语法错误门禁**：
   - 与 Python `ast.parse()` 不同，Tree-sitter 具备容错恢复能力，损坏源码仍会返回树但置 `tree.root_node.has_error == True`。
   - `is_valid_syntax()`、`collect_repository()` 与 `RepositoryIndex` 必须检查 `unit.has_syntax_error`，确保语法损坏文件 fail-closed 进入 `uninspected_files` 与 `index.errors`，且不生成损坏的 GitHub ````suggestion````。
3. **线程安全解析**：
   - `Language` 对象可进程级缓存复用，但 `tree_sitter.Parser(language)` 在并发 `ThreadPoolExecutor` 下应按次创建（轻量级句柄），避免多线程共享可变 Parser 状态。
4. **信任边界识别（`PERIMETER` / `INTER_MODULE` / `INTERNAL_CORE`）**：路径规则（`api/`, `routes/`, `controllers/`, `handlers/`, `cmd/`）本身语言无关，只需补充各语言 Web 框架装饰器/注解/签名关键字（如 Spring `@RestController`/`@RequestMapping`、Express `router.get`、Go `http.HandleFunc`/Gin `c.JSON`、Actix `#[get]`）。
5. **声明式 `.scm` 查询规则包**：安全与反膨胀规则在 M2 通过 Tree-sitter S-expression Query（例如识别空的 `catch_clause`、SQL 模板字符串传入 `query`/`exec`、硬编码密钥、`child_process.exec` / `exec.Command` 等）执行并自动映射 `file_path`、`start_line`、`end_line` 与 `TrustZone`。
6. **跨文件依赖与 LSP MCP 增强**：
   - `TreeSitterAdapter` 先提供保守的导入路径解析（ES/TS 相对路径及后缀/索引文件补全、Go/Java/Rust/C#/Ruby/PHP 保守包名/路径匹配）与直接标识符调用统计，复用现有 `build_semantic_bundles` 与 `pack_excerpts`；
   - 对于动态派发/接口实现/泛型解析，保留通过只读 `mcp_client.py` 接入各语言现成 LSP MCP Server（`typescript-language-server`、`gopls`、`jdtls`、`rust-analyzer`）的扩展通道，并在报告中继续如实披露 `unresolved_calls`。

---

## 4. 分阶段实施路线图（Milestones M1–M4）

### Milestone M1：语言抽象层与内核解耦（打通 L0 + L1，12+ 语言即刻可用）

- **目标**：消除 `src/sentinel/` 内 `.py` 与 `ast` 硬编码，在不改变任何 Python 现有行为前提下，让全部静态结构分析、Bundle 聚类、Semantic Discovery、Critic、Contextual Quality 与报告导出支持 12+ 主流语言。
- **核心改动**：
  1. 在 `pyproject.toml` 核心 `dependencies` 中引入 `tree-sitter>=0.25.2` 与 `tree-sitter-language-pack>=0.13.0,<1.0`（注意必须锁定 `<1.0`，因为 `1.x` 改为按需从 GitHub Releases 下载解析器动态库，而 `0.13.0` 将全部解析器直接内置于 wheel 中，保证 `--network=none` 离线环境零网络下载可用），并配置 `[tool.setuptools.package-data]` 包含 `languages/queries/**/*.scm`（同时在 `requirements-audit.txt` 精确锁定全部传递依赖并验证零 CVE）。
  2. 新建 `src/sentinel/languages/`（`base.py`、`profiles.py`、`registry.py`、`python_adapter.py`、`treesitter.py`），首版内置 12 种语言配置：`python`, `javascript`, `typescript`, `tsx`, `go`, `java`, `rust`, `c`, `cpp`, `csharp`, `ruby`, `php`。
  3. 改造 [triage.py](../src/sentinel/agents/triage.py)、[repository.py](../src/sentinel/repository.py)、[snapshot.py](../src/sentinel/snapshot.py)、[consolidator.py](../src/sentinel/agents/consolidator.py)、[discovery.py](../src/sentinel/agents/discovery.py)、[critic.py](../src/sentinel/agents/critic.py)、[risk.py](../src/sentinel/agents/risk.py)、[logic.py](../src/sentinel/agents/logic.py)、[security.py](../src/sentinel/agents/security.py)、[anti_bloat.py](../src/sentinel/agents/anti_bloat.py)、[test_synthesizer.py](../src/sentinel/agents/test_synthesizer.py)、[project.py](../src/sentinel/agents/project.py)、[conventions.py](../src/sentinel/conventions.py)、[graph.py](../src/sentinel/graph.py)、[llm.py](../src/sentinel/llm.py)、[report.py](../src/sentinel/report.py) 全部改为查询 `LanguageRegistry` 与 `SyntaxAdapter`。
  4. 改造 [quality/index.py](../src/sentinel/quality/index.py)、[quality/analyzers.py](../src/sentinel/quality/analyzers.py)、[quality/pipeline.py](../src/sentinel/quality/pipeline.py)、[quality/contextual.py](../src/sentinel/quality/contextual.py)：`RepositoryIndex` 基于 `ParsedUnit` 与 `ExtractedSymbol` 建图；`readability` / `maintainability` / `redundancy` 改为通用结构度量。
  5. 更新 [tests/test_repository.py](../tests/test_repository.py) 中原把 `.ts` 作为“不支持语言”夹具及 `"No Python files"` 断言（改用未支持扩展名 `.vue` 与 `"No supported source files"`），并在 [tests/test_architecture_fitness.py](../tests/test_architecture_fitness.py) 增加 `sentinel.languages` 边界约束。
- **验收标准**：
  - 现有 310+ Python 测试与全部 Eval 门禁 100% 通过无回退；
  - 新增 JS/TS/Go/Java/Rust 等 12 语言测试与多语言 PR/仓库集成测试：能够切分符号、建立语义 Bundle、执行 `discovery` + `critic` + `quality` 并输出带精确行号的 Diff 评论与 SARIF。

### Milestone M2：跨语言确定性规则包（L2 Tier A + 通用安全扫描）

- **目标**：把原本仅面向 Python 的规则扩展到高收益通用规则与第一梯队语言（TS/JS、Go、Java、Rust）专用规则。
- **核心改动**：
  1. **通用层（所有语言立刻生效）**：将 [security.py](../src/sentinel/agents/security.py) 中硬编码密钥/Token/私钥模式扫描已抽离为语言无关（保留仅豁免已知测试占位符的防隐藏策略）；新增空白 `catch` / 吞异常检查（跨 JS/TS/Java/C#/PHP/Go 忽略 error 返回值 `_ = err`）。
  2. **TS/JS 规则包（`queries/typescript/`）**：`eval` / `new Function`、`child_process.exec` 命令拼接、`innerHTML`/`dangerouslySetInnerHTML` XSS、SQL 模板字符串拼接、`==`/`!=` 隐式转换提示。
  3. **Go 规则包（`queries/go/`）**：未检查关键函数返回 `error`、`exec.Command("sh", "-c", ...)`、`fmt.Sprintf` SQL 拼接、循环内 `defer`、`go func()` 闭包循环变量/裸共享状态。
  4. **Java / Rust 规则包（`queries/java/`, `queries/rust/`）**：Java SQL `Statement.execute` 字符串拼接、`Runtime.getRuntime().exec`、空 `catch (Exception)`；Rust 新增不安全块（`unsafe`）与 `.unwrap()` 出现在 `PERIMETER` 处理路径的提示。
  5. 更新 [conventions.py](../src/sentinel/conventions.py) 中的 `select_rule_templates()`，根据 Bundle 实际语言动态注入对应语言的 Semantic Discovery / Critic 检查清单。
- **验收标准**：
  - 每种 Tier A 语言至少具备 4 条正例 + 反例回归测试（含 `PERIMETER` 不误报验证）；
  - Evidence Ceiling 与 Critic 审计逻辑跨语言统一。

### Milestone M3：多语言 `AACR-Bench` 评测闭环与缓存键扩展

- **目标**：用真实多语言 PR 样本而非纯人工猜测驱动准确率与 Token 成本调优。
- **核心改动**：
  1. 扩展 [harness/aacr_eval.py](../src/sentinel/harness/aacr_eval.py)：支持 `--languages python,typescript,go,java`（或 `all`），按语言分维度汇总 Precision / Recall / F1 / 中位延迟 / Token 消耗。
  2. 新增 `benchmarks/aacr-polyglot-sample.json` 及对应回放夹具 `benchmarks/aacr-polyglot-replay.json`，纳入 [ci.yml](../.github/workflows/ci.yml) 回归门禁。
  3. 验证 [llm.py](../src/sentinel/llm.py) `reviewer_implementation_hash()` 对 `.py` 与 `.scm` 规则查询文件的缓存隔离测试。
- **验收标准**：多语言评测 CLI 可稳定离线运行并接入 `--fail-on-regression`。

### Milestone M4：多语言容器化可执行校验 & LSP MCP 增强（L3 按生态扩展）

- **目标**：打破仅 Python Checkout 支持 `--checks lint,types,tests,build,dependencies` 的限制，并补齐复杂类型语言跨文件解析。
- **核心改动**：
  1. 在 `src/sentinel/checks/toolchains.py` 抽象 `CheckToolchainAdapter`：
     - `PythonToolchain`（现有 `ruff`/`mypy`/`pytest`/`build`/`pip-audit`）；
     - `NodeTSToolchain`（检测 `package.json` + `package-lock.json`：可选预制镜像执行 `eslint` / `tsc --noEmit` / `npm test` + `npm audit --offline` 或只查 CVE 清单）；
     - `GoToolchain`（检测 `go.mod`：执行 `go vet ./...` / `go test ./...` / `govulncheck`）；
     - 按相同硬化容器约束（`--network=none`、`--read-only`、tar-over-stdin、无宿主机挂载）执行，缺少对应工具链镜像或锁文件时返回 `incomplete`，**严禁降级为宿主机运行**。
  2. 为 [test_synthesizer.py](../src/sentinel/agents/test_synthesizer.py) 接入语言测试模板接口，仅在配置了对应可运行沙箱镜像时启用动态复现；否则维持静态证明或假设状态，不盲目报 `PASS`。
  3. 完善 [docs/validation.md](validation.md) 中的多语言检查镜像构建指南（如 `Dockerfile.checks.node`、`Dockerfile.checks.go`）。

---

## 5. 必须严守的安全红线与工程原则

1. **零宿主机执行与供应链隔离**：多语言项目的 `package.json`（含 `postinstall` 脚本）、`Makefile`、`build.rs`、`setup.py`、`pom.xml` **绝对禁止在 GitHub Runner 或开发机宿主机执行安装、构建或动态 `import`/`require`**；所有构建检查只能在 `--network=none` 的预制备硬化容器中运行，且解析源码只走静态 AST/Tree-sitter。
2. **明确披露语言能力边界**：对于未接入 L3 工具链或无专用 `.scm` 规则包的语言，必须在报告中明确标注“通用结构检查 + LLM 语义假设”，**禁止伪装成完整语言级静态证明**。
3. **不牺牲现有 Python 精度与速度**：Python 在具备标准库 `ast` 的前提下保留 `PythonASTAdapter` 作为快速路径（零额外反序列化成本），现有 310+ 测试和 `behavior_eval` / `quality_eval` / `aacr_eval` 必须全程保持零回归。
4. **控制依赖膨胀与许可证合规**：`tree-sitter-language-pack`（`<1.0` 离线预编译轮子）仅包含宽松许可证（MIT/Apache-2.0/BSD）语法器，免本地 C 编译且无运行时远端下载；所有新增依赖必须锁定进 `requirements-audit.txt` 并经 `pip-audit` 验证零已知漏洞。

---

## 6. 实施状态（已在 `feat/polyglot-adaptation` 分支完成 M1–M4 及 P1–P3）

- **M1（已完成）**：建立 `src/sentinel/languages/`（`SyntaxAdapter` + `tree-sitter-language-pack<1.0` 离线预编译轮子），完成核心图节点与 `RepositoryIndex` 解耦（覆盖 12 种主流语言）。
- **M2 + P3（已完成）**：落地通用密钥扫描 + 34 条跨语言 `.scm` 声明式规则包（Tier A：TS/JS/TSX、Go、Java、Rust；Tier B：C/C++、C#、Ruby、PHP）+ `conventions.select_rule_templates()` 12 语言清单注入 + `PolyglotLSPBridge` 只读 MCP 路由。
- **M3 + P3（已完成）**：扩展 `sentinel.harness.aacr_eval` 支持 `--languages` 与分语言指标汇总，新增 `benchmarks/aacr-polyglot-sample.json`（12 样本覆盖 8 语言）及 `aacr-polyglot-replay.json` 并接入 `.github/workflows/ci.yml` 门禁。
- **M4 + P1 + P2（已完成）**：落地 `Dockerfile.checks.{node,go,rust,java,ruby,php,csharp,cpp}`、`src/sentinel/checks/toolchains.py`、`src/sentinel/checks/lockfile_audit.py`、12 语言隔离动态复现沙盒与多语言 LLM 测试合成，并完成离线与真实 Docker 端到端验证。
- **26 语言与工具链全量扩展（已完成）**：新增 14 种语言/DSL（Kotlin、Swift、Scala、Dart、Elixir、Zig、Lua、Bash、Vue、Svelte、SQL、HCL、Dockerfile、Solidity）、35 条 `.scm` 规则（总计 69 条）与 Vue/Svelte 内嵌 TS 规则求值、4 套静态 lockfile 解析器（`gradle.lockfile` / `Package.resolved` / `pubspec.lock` / `mix.lock`）、10 个硬化检查镜像与工具链适配器（`src/sentinel/checks/toolchains_extended.py`），以及 8 套新增动态沙盒（`src/sentinel/harness/sandbox_extended.py`）。受平台硬限制场景（Apple `UIKit`/`SwiftUI`/`AppKit`、Flutter SDK、未缓存 SBT/Gradle、`terraform plan`、EVM 单测与纯声明式 DSL 动态执行）显式 Fail-Closed 返回 `incomplete` / `SANDBOX_UNAVAILABLE`。
- **无法适配原因显式告知（已完成）**：区分“离线容器缺第三方依赖/头文件/库/平台 SDK”与“代码编译错误”，点名未支持构建系统（Meson、Bazel、Autotools 等）及其余未支持语言/生态（如 Haskell `stack.yaml`、Julia `Project.toml`），并在 PR 审查与仓库审查中通过 `uninspected_files` + `uninspected_reasons` 显式列出未支持文件（`INCOMPLETE_REVIEW`）。
