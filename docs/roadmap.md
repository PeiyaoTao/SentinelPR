# 开发演进路线图（Architecture, Harness & MCP）

[Back to README](../README.md) · [Architecture](architecture.md) · [Development](development.md) · [Benchmarking](benchmarking.md) · [Delegation](delegation.md) · [AGENTS.md](../AGENTS.md)

> **实现状态**：Phase 1–4 核心架构深化、Harness 自检门禁、轻量确定性编排与 MCP Server/Client 能力已按本路线图落地并通过离线及合成基准验证；已实现行为同时同步于 [architecture.md](architecture.md) 与 [development.md](development.md)。

---

## 1. 不可妥协的工程与安全红线

所有后续演进必须继续严格遵守 [AGENTS.md](../AGENTS.md) 与 [validation.md](validation.md) 确立的五条边界：

1. **确定性发现 + 证据天花板**：候选缺陷与静态质量指标由确定性 AST / 依赖图规则产生；LLM 与外部 MCP 仅能提供有界上下文意见或补充线索，**永远不得创造 `ProofStatus`、不得推翻已验证的高危阻断项**。
2. **零宿主机执行**：目标仓库的可执行检查（`lint`/`types`/`tests`/`build`）与 PR 动态复现测试必须运行在 `--network=none` 硬化容器内；Docker 不可用时显式返回受阻/未完成状态，**严禁回退到宿主机执行**。
3. **诚实暴露不完整**：任何超时、预算耗尽、依赖版本不匹配、文件超限或上下文被裁剪的情况，都必须将 `CLEAN` 降级为 `INCOMPLETE_REVIEW` 或写入 `limitations`，禁止“静默报绿”。
4. **输入即不可信数据**：源码、diff、提交元数据及外部 MCP 返回内容一律作为不可信数据（untrusted data）处理，严格校验路径穿越、符号链接与行号引用范围，防范 Prompt Injection。
5. **底座深化优先于堆叠 Agent**：先消除浅模块、全局可变状态与跨模块重复实现，再引入条件路由与 MCP 生态，避免在脆弱缝隙上叠加复杂度。

---

## 2. 四阶段总体路线图

```mermaid
flowchart LR
  P1["Phase 1: 底座架构深化\nReport · Config · LLMGateway · Container · GitHub"] --> P2["Phase 2: Harness 与自检门禁\nEval CI · Fitness · 真实复现 · Trace/Red-Team"]
  P2 --> P3["Phase 3: 轻量确定性编排\n单次AST索引 · 条件路由 · 有界取证微循环"]
  P1 --> P4A["Phase 4A: 本地 MCP Server\nsentinel.mcp_server"]
  P3 --> P4B["Phase 4B: 只读外部 MCP Client\nLSP · SAST/SCA · Issue/ADR"]
```

| 阶段 | 核心目标 | 关键交付物 | 前置依赖 |
| :--- | :--- | :--- | :--- |
| **Phase 1** | 收拢浅模块与全局状态，建立深层抽象与清晰适配器缝隙 | 统一 `report`、冻结 `SentinelConfig`、`LLMGateway`、`ContainerRunner` / `snapshot`、`GitHubPRAdapter` | 无 |
| **Phase 2** | 建立自动评测回归门禁、架构自检与真实动态复现闭环 | Eval-Gated CI、架构适配度测试、[GLOSSARY.md](../GLOSSARY.md) & ADRs、LLM 辅助沙箱修复、Trace/Red-Team | Phase 1 |
| **Phase 3** | 消除重复解析，引入规则条件路由与单阶段有界微循环 | 统一参数化 `StateGraph`、单次 AST 索引、确定性路由与预算调度器、1–2 步上下文补读 | Phase 1–2 |
| **Phase 4** | 打通宿主 Coding Agent 原生集成并补齐跨文件语义/安全短板 | 本地 `stdio` MCP Server（优先）、只读外部 MCP Client（LSP / Semgrep / Issue） | Phase 1（Server）；Phase 3（Client） |

---

## 3. Phase 1 — 底座架构深化（Foundation Deepening）

### T1.1 统一报告组装与结果推导（[sentinel/report.py](../src/sentinel/report.py)）

- **现状痛点（代码依据）**：
  - 报告拼装分散在 10 余个模块中形成“字符串外科手术”：[consolidator.py](../src/sentinel/agents/consolidator.py) 与 `repository_report.py` 预先渲染 Markdown 与 SARIF 后，`critic_report.py`（24 行浅模块）、[llm_budget.py](../src/sentinel/llm_budget.py)、`checks/report.py`（78 行）、[delegate.py](../src/sentinel/delegate.py) 和 [github.py](../src/sentinel/github.py) 依次直接修改 `summary_markdown` 和 `sarif_json`，并反复调用 `refresh_executive_summary()`。
  - `checks/report.py:74` 使用 `report.summary_markdown.replace(previous.value, report.review_outcome.value)` 做全局字符串替换，会将说明文本中的 `"CLEAN"` 一并误改。
  - 结果状态与完整性判断分散在 [consolidator.py](../src/sentinel/agents/consolidator.py)、`repository_report.py`、`checks/report.py`、[github.py](../src/sentinel/github.py) 与 [behavior_eval.py](../src/sentinel/harness/behavior_eval.py)；4 文件产物导出在 [cli.py](../src/sentinel/cli.py)、[github.py](../src/sentinel/github.py) 和 [delegate.py](../src/sentinel/delegate.py) 重复 3 次；`ConsolidatedReport` 未直接持有 `verified_findings`。
- **涉及文件**：[state.py](../src/sentinel/state.py)、[consolidator.py](../src/sentinel/agents/consolidator.py)、`repository_report.py`、`checks/report.py`、`critic_report.py`、`pr_summary.py`、[llm_budget.py](../src/sentinel/llm_budget.py)、[delegate.py](../src/sentinel/delegate.py)、[cli.py](../src/sentinel/cli.py)、[github.py](../src/sentinel/github.py)、[html_report.py](../src/sentinel/html_report.py)。
- **设计方案**：
  - 在 `ConsolidatedReport` 上沉淀结构化事实字段（`verified_findings`、`llm_usage`、`llm_incomplete`、`validation`、`delegated_review`、`commit_context`、`mode`），不再把中间渲染字符串当作状态传递。
  - 新建深模块 [sentinel/report.py](../src/sentinel/report.py)，吸收 `repository_report.py`、`critic_report.py`、`checks/report.py` 与 `pr_summary.py`，对外暴露纯函数接口：`finalize_report(report)`、`outcome_exit_code(outcome)`、`render_pr_summary(report, ...)`、`export_report(report, ...)`。
  - 后置节点（`bounded_review`、checks 附加、delegation 导入、GitHub 上下文）仅附加结构化字段后调用 `finalize_report(report)` 一次性生成状态、Markdown、SARIF 与 HTML。
- **验收标准**：
  - 删除 `critic_report.py`、`checks/report.py` 等浅层字符串修补逻辑，全仓库不再出现 `.replace("CLEAN", ...)` 类修补。
  - [cli.py](../src/sentinel/cli.py)、[github.py](../src/sentinel/github.py)、[delegate.py](../src/sentinel/delegate.py) 统一复用 `export_report()` 与 `outcome_exit_code()`。

### T1.2 冻结配置与显式运行时注入（消除 `default_config` 单例与 `offline.py`）

- **现状痛点（代码依据）**：
  - [config.py](../src/sentinel/config.py#L199) 暴露全局可变单例 `default_config`，`offline.py` 直接原地改写 `default_config.provider = "heuristics"`，[cli.py](../src/sentinel/cli.py#L179-L191) 直接修改配置字段，导致无法同进程并发执行多组评审或评测。
  - [sandbox.py](../src/sentinel/harness/sandbox.py#L76) 在函数签名默认参数中提前绑定 `default_config.sandbox_timeout_seconds`，使后续运行时配置修改静默失效。
  - [config.py](../src/sentinel/config.py#L124-L195) 与 [llm.py](../src/sentinel/llm.py#L20-L64) 重复解析环境变量与厂商端点，且已发生漂移：`config.py` 设置 `gemini` 时遗漏更新 `base_url`（仍停留在 Ollama 的 `localhost:11434`）。
  - 超过 6 个测试文件依赖 `monkeypatch.setattr(default_config, ...)`；存在漂移的死配置（`config.py:91` 的 `use_docker` 全仓库零引用）及未实际导入的依赖声明（[pyproject.toml](../pyproject.toml#L19-L20) 中的 `tree-sitter` / `tree-sitter-python`）。
- **涉及文件**：[config.py](../src/sentinel/config.py)、`offline.py`、[llm.py](../src/sentinel/llm.py)、[llm_budget.py](../src/sentinel/llm_budget.py)、[sandbox.py](../src/sentinel/harness/sandbox.py)、[cli.py](../src/sentinel/cli.py)、[graph.py](../src/sentinel/graph.py)、[pyproject.toml](../pyproject.toml)。
- **设计方案**：
  - 将 `SentinelConfig` 设为不可变（`ConfigDict(frozen=True)`），把 `resolve_llm_credentials()` 收拢进 `SentinelConfig.from_env()` / `with_provider()` / `offline()`，删除 `offline.py`。
  - 将 `config` 与 `budget` 组合为每次评审独立的不可变/上下文隔离 `ReviewRuntime`，显式传入 `review_pr()`、`review_repository()` 与 `execute_test_script(..., timeout=...)`。
  - 清理 `use_docker` 死配置，并核实移除或按需启用 `tree-sitter` 依赖。
- **验收标准**：
  - 消除全仓库对全局 `default_config` 的运行时写入；支持同一进程内并发运行不同 `SentinelConfig` 的评审任务。
  - 测试套件直接构造 `SentinelConfig(...)` 实例，移除对 `default_config` 的 monkeypatch。

### T1.3 深化 LLM 网关（`LLMGateway`）与上下文打包（`RepositoryIndex.pack_excerpts`）

- **现状痛点（代码依据）**：
  - [llm.py](../src/sentinel/llm.py#L163-L171) 在校验 JSON Schema 和源码引用之前就写入缓存，迫使 [llm_budget.py](../src/sentinel/llm_budget.py#L20-L47) 维护 `pending_cache` 与 `invalid_model_response()` 事后删缓存文件，且 3 个调用方必须各自捕获异常并手动回滚。
  - [critic.py](../src/sentinel/agents/critic.py)、[contextual.py](../src/sentinel/quality/contextual.py) 和 [project.py](../src/sentinel/agents/project.py) 3 处重复实现了相同的“16KB 截断 -> `model_validate_json` -> 校验 `excerpts` 行号引用”协议以及相同的“邻域符号收集 + `len(json.dumps(payload)) > budget` 循环裁剪”逻辑。
  - `LLMClient._cache_path()` 在**每次** LLM 请求时重新扫描并哈希 `src/sentinel/` 下全部 `.py` 文件；[delegate.py](../src/sentinel/delegate.py) 与 [behavior_eval.py](../src/sentinel/harness/behavior_eval.py) 也各自重复实现包哈希。
  - `LLMClient` 直接调用 `subprocess.run(..., "sentinel.llm_transport")`，缺乏传输适配器缝隙；录制/回放逻辑（`RecordingClient` / `ReplayClient`）仅局限在 [quality_eval.py](../src/sentinel/harness/quality_eval.py) 中。
- **涉及文件**：[llm.py](../src/sentinel/llm.py)、[llm_budget.py](../src/sentinel/llm_budget.py)、[llm_transport.py](../src/sentinel/llm_transport.py)、[critic.py](../src/sentinel/agents/critic.py)、[contextual.py](../src/sentinel/quality/contextual.py)、[project.py](../src/sentinel/agents/project.py)、[index.py](../src/sentinel/quality/index.py)、[quality_eval.py](../src/sentinel/harness/quality_eval.py)。
- **设计方案**：
  - 抽象窄接口 `LLMTransport`（`send(endpoint, headers, payload, timeout) -> dict`），提供生产适配器 `SubprocessHTTPTransport` 与评测/测试适配器 `RecordingTransport` / `ReplayTransport`。
  - 在 `LLMGateway` 提供 `complete_json(stage, tier, messages, schema, *, max_chars=16000, validator=None)`：统一执行预算检查、缓存命中、传输调用、Token 结算、Pydantic 与引用校验，**仅在全部校验通过后才原子落盘缓存**，彻底删除 `pending_cache` 与 `invalid_model_response()`。
  - 提供进程级缓存的 `reviewer_implementation_hash()` 供缓存、委托与基准评测共用；将上下文邻域扩展与预算打包统一下沉到 [index.py](../src/sentinel/quality/index.py) 的 `RepositoryIndex.pack_excerpts()`。
- **验收标准**：
  - 校验失败的模型响应永远不会写入磁盘缓存；`tests/test_llm_runtime.py` 与 [quality_eval.py](../src/sentinel/harness/quality_eval.py) 通过注入 `ReplayTransport` 运行，不再 monkeypatch `subprocess.run`。

### T1.4 统一硬化容器运行器（[sentinel/container.py](../src/sentinel/container.py)）与快照采集（[sentinel/snapshot.py](../src/sentinel/snapshot.py)）

- **现状痛点（代码依据）**：
  - [checks/runner.py](../src/sentinel/checks/runner.py) 采用 `stdin` tar 流、`--read-only`、`--cap-drop=ALL`、`--security-opt=no-new-privileges`、`--pids-limit=128`、`--pull=never`、`--log-driver=none`、1MB 输出截断与超时 `docker rm -f`；而 [harness/sandbox.py](../src/sentinel/harness/sandbox.py) 仍用宿主机 `-v` 挂载且缺少上述内核权限加固、容器超时清理和 `pytest` 预装镜像（见 [validation.md](validation.md#L71)）。
  - Working-tree 遍历、Git 列表、符号链接检查、路径逃逸防御与字节/文件数预算在 [repository.py](../src/sentinel/repository.py)、[checks/runner.py](../src/sentinel/checks/runner.py)、`git_snapshot.py` 和 [cli.py](../src/sentinel/cli.py) 重复了 4 份，排除目录列表和 `is_test_file`（[repository.py](../src/sentinel/repository.py) vs [risk.py](../src/sentinel/agents/risk.py)）已出现漂移。
- **涉及文件**：[checks/runner.py](../src/sentinel/checks/runner.py)、[harness/sandbox.py](../src/sentinel/harness/sandbox.py)、[repository.py](../src/sentinel/repository.py)、`git_snapshot.py`、[cli.py](../src/sentinel/cli.py)、[risk.py](../src/sentinel/agents/risk.py)。
- **设计方案**：
  - 抽取 [sentinel/container.py](../src/sentinel/container.py)，定义 `ContainerRunner` 适配器接口（`DockerContainerRunner` 与测试用 `FakeContainerRunner`），将无挂载 tar 流、全套 `--cap-drop=ALL` / `--read-only` / `--network=none` 加固及超时强杀逻辑统一提供给 `checks` 和 `harness/sandbox.py`。
  - 抽取 [sentinel/snapshot.py](../src/sentinel/snapshot.py)，统一管理 `EXCLUDED` 目录、符号链接/重解析点阻断、路径逃逸校验、字节/数量预算、不可变 Git Blob 读取及唯一 `is_test_file()` 判定。
- **验收标准**：
  - `harness/sandbox.py` 继承与 `checks/runner.py` 完全一致的容器安全等级，且默认使用预装 `pytest` 的受信任镜像。
  - 全仓库仅保留一处快照收集与 `is_test_file` 实现。

### T1.5 GitHub 发布适配器与 Harness 目录清理

- **现状痛点（代码依据）**：
  - [github.py](../src/sentinel/github.py) 与 [github_comments.py](../src/sentinel/github_comments.py) 将环境变量解析、GitHub REST 调用和 5 处 `sys.exit()` 混在业务逻辑内，迫使测试全面 monkeypatch `requests` 并捕获 `SystemExit`。
  - [eval_suite.py](../src/sentinel/harness/eval_suite.py) 缺少 [behavior_eval.py](../src/sentinel/harness/behavior_eval.py) 的默认 `offline_mode()` 保护；14 行的测试夹具 [examples/demo_service.py](../examples/demo_service.py) 混在 `src/sentinel/harness/` 源码目录中。
- **涉及文件**：[github.py](../src/sentinel/github.py)、[github_comments.py](../src/sentinel/github_comments.py)、[eval_suite.py](../src/sentinel/harness/eval_suite.py)、[examples/demo_service.py](../examples/demo_service.py)。
- **设计方案**：
  - 抽出 `GitHubPRAdapter`（生产 REST 实现 + 测试用内存 Fake 实现），将 `run_github_auto_review()` 改为返回整型退出码，仅在 `__main__` 处调用 `sys.exit()`。
  - 为 `eval_suite.py` 增加默认离线保护（显式 `--live` 才联网）；将 `demo_service.py` 迁出 `src/sentinel/harness/`（移至 `tests/` 或 `examples/`）。

---

## 4. Phase 2 — Harness、评测门禁与自检体系加固

### T2.1 Eval-Gated CI 工作流（[.github/workflows/ci.yml](../.github/workflows/ci.yml)）

- **现状缺口**：现有 [sentinel_review.yml](../.github/workflows/sentinel_review.yml) 与 [sentinel_repo_audit.yml](../.github/workflows/sentinel_repo_audit.yml) 仅负责使用 SentinelPR 审查仓库，**尚无 PR 自动门禁运行评测基准对比**。
- **落地方案**：
  - 在仓库版本化固化 `benchmarks/behavior-baseline.json` 与 `quality_eval` 离线回放样本。
  - 新增 [.github/workflows/ci.yml](../.github/workflows/ci.yml)，在每次 PR 上自动执行：
    1. `python -m ruff check .` 与 `python -m mypy src`
    2. `python -m pytest -q`
    3. `python -m sentinel.harness.eval_suite`
    4. `python -m sentinel.harness.behavior_eval --compare benchmarks/behavior-baseline.json --output sentinel-artifacts/behavior-ci.json`
    5. `python -m sentinel.harness.quality_eval --responses ...`
  - 当对比结果出现**误报（FP）增加、漏报（FN）增加或 `incomplete_cases > 0`** 时，CI 直接失败阻断合并；同步扩充真实脱敏 PR 切片，提升基准样本覆盖度。

### T2.2 架构适配度函数与 Spec-to-Code 漂移自检

- **现状缺口**：项目内置了 `architecture` 规则与 `quality_forbidden_dependencies` 配置能力，却未对自身源码启用；且仓库缺少 [GLOSSARY.md](../GLOSSARY.md) 与 [docs/adr/](adr/)。
- **落地方案**：
  - 新增 `tests/test_architecture_fitness.py`，直接用 SentinelPR 自身的 `architecture` 静态专家检验 `src/sentinel/` 内部依赖方向（例如：`quality/` 禁止依赖 `cli`/`github`；除 `llm_transport.py` 外禁止绕过网关直接发起模型请求；除 `container.py` 外禁止直接调用 `docker`）。
  - 新增配置/依赖漂移测试：自动校验 `SentinelConfig` 字段与 `pyproject.toml` 核心依赖在仓库中存在真实消费方，杜绝死配置或幽灵依赖再次累积。
  - 补充项目根目录 [GLOSSARY.md](../GLOSSARY.md) 与 [docs/adr/](adr/)，将关键不可逆决策（独立子进程 HTTP 传输、LLM 证据天花板、零宿主机执行、无挂载容器流）沉淀为机器与后续 Agent 可读的契约。

### T2.3 动态复现闭环升级（Bounded Synthesis-Verify-Repair）

- **现状缺口**：[test_synthesizer.py](../src/sentinel/agents/test_synthesizer.py) 当前仅支持 `Mutable Default` 固定模板，其“反思修复”只是机械在脚本头部拼接 `import sys/os/pytest`。
- **落地方案**：
  - 基于 **T1.4** 的硬化 `ContainerRunner`（预装 `pytest` 与受控沙箱），为 `LOGIC` 与可复现的 `SECURITY` 候选提供**有界 LLM 合成-验证-修复闭环**：
    1. 优先命中确定性模板；无模板时在预算允许下由 `frontier_model` 生成最小独立 `pytest` 复现脚本文本；
    2. 在 `--network=none` 容器内执行并通过 `classify_pytest_output()` 严格判定；
    3. 仅当出现 `EXECUTION_FAILED` / `ENV_SETUP_ERROR` 时，将**脱敏截断后的 traceback** 喂回模型进行最多 2 轮有界修复；
    4. 达到重试上限仍未成功则保持 `UNTESTED` / `EXECUTION_FAILED`，绝不伪造 `REPRODUCED_DYNAMICALLY`。

### T2.4 全链路结构化 Trace、Cassette 回放与红队/变质测试

- **落地方案**：
  - **结构化 Trace**：输出脱敏 JSONL 节点追踪事件（每个节点的耗时、Token 预留/实际结算、上下文裁剪丢弃的 caller/test 比例、`CriticAudit` 决策分布），用于指导上下文预算调优。
  - **全流程 Cassette 回放**：基于 **T1.3** 的 `RecordingTransport` / `ReplayTransport`，支持将任意一次线上误报/超时 PR 录制成脱敏回放包加入回归测试。
  - **变质测试（Metamorphic Testing）**：对基准样本自动做语义等价变换（局部变量重命名、注释增删、无关函数调序），断言静态发现与结构化输出稳定一致。
  - **对抗红队套件（Red-Team Suite）**：固化恶意样本测试集（注释/字符串内的 Prompt Injection 劫持 `decision: REJECT`、Unicode 双向欺骗字符、超长单行预算耗尽攻击、恶意 `conftest.py` / `pyproject.toml` 构建钩子），纳入 CI 长期回归。

---

## 5. Phase 3 — 轻量确定性编排与有界微循环（Orchestration 策略）

> **显式非目标（Non-Goal）**：**不引入开放式自由规划型 LLM Orchestrator**。开放式总控会破坏行为基准的可对比性、降低精确代码缓存命中率，并把恶意 PR 源码的 Prompt Injection 风险从“影响单点建议”放大到“跳过安全审查或篡改全局流程”。仅当项目未来定位转向“多语言、可自主修改代码并反复跑通测试的修复 Agent”时，才重新评估重型 Planner。

### T3.1 单次 AST 索引与统一参数化审查图

- **涉及文件**：[graph.py](../src/sentinel/graph.py)、[triage.py](../src/sentinel/agents/triage.py)、[repository.py](../src/sentinel/repository.py)、[logic.py](../src/sentinel/agents/logic.py)、[security.py](../src/sentinel/agents/security.py)、[anti_bloat.py](../src/sentinel/agents/anti_bloat.py)、[risk.py](../src/sentinel/agents/risk.py)、[critic.py](../src/sentinel/agents/critic.py)、[project.py](../src/sentinel/agents/project.py)、[index.py](../src/sentinel/quality/index.py)、[pipeline.py](../src/sentinel/quality/pipeline.py)。
- **设计方案**：
  - 将 PR 图与仓库图合并为统一的 `create_review_graph(mode="pr" | "repository")`，删除 1 行透传函数 `repository_critic_node`。
  - 在 Triage 阶段一次性构建 `RepositoryIndex` 与共享 AST，消除 `triage` / 4 个专家节点 / `critic` / `quality` 对同一批 Python 文件的 5–6 次重复 `ast.parse()`。
  - 合并重复的 `scoped_nodes` 与圈复杂度计算；`quality/pipeline.py` 直接复用 `state["hunks"]`；将 `synthetic_secret_fixture()` 迁回 [security.py](../src/sentinel/agents/security.py) 与 `SECRET_PATTERNS` 同处维护。

### T3.2 确定性条件路由与优先级预算调度器

- **设计方案**：
  - 在 [graph.py](../src/sentinel/graph.py) 启用基于规则的 `add_conditional_edges`：
    - 当无有效 Python 逻辑变更时直接短路跳过分析与模型阶段；
    - 落实 [AGENTS.md](../AGENTS.md) 规范：当变更完全属于 `INTERNAL_CORE` 且无边界/敏感模式命中时，跳过昂贵的深度安全与复现分支以节省预算。
  - 为 `ReviewBudget` 增加**阶段优先级配额**：优先保证 `test_synthesizer`（高风险 `LOGIC`/`SECURITY`）与 `critic` 的时间和 Token 额度，再将剩余预算分配给 `quality_context` 与 `project`。

### T3.3 单阶段有界取证微循环（Bounded Evidence Loop）

- **设计方案**：
  - 允许 `critic` 与 `quality_context` 在初判为 `inconclusive` 且预算充足时，最多发起 **1–2 轮**白名单只读补读请求（`fetch_symbol_def`、`fetch_callers`、`fetch_related_test`），由 `RepositoryIndex` 按预算切片返回源码后再做最终结构化裁决。
  - 全程由确定性状态机硬限制轮次与动作白名单，不暴露任意文件读写或工具调用自由度。

---

## 6. Phase 4 — MCP 生态接入（Server 优先，只读 Client 跟进）

### T4.1 `[P0]` 将 SentinelPR 暴露为本地 `stdio` MCP Server（[sentinel/mcp_server.py](../src/sentinel/mcp_server.py)）

- **定位**：直接将现有 [delegate.py](../src/sentinel/delegate.py) 的“手工导出 JSON 包 → 外部 Agent 审完 → 手工导回校验”升级为原生工具协议，让 Claude Code / Cursor / Codex / Antigravity 免配置第二套 API Key 即可把 SentinelPR 作为确定性质量门禁。
- **建议暴露工具集**：
  1. `sentinel_review_diff` / `sentinel_review_repo`：执行确定性静态规则与信任区标注，返回结构化候选与覆盖缺口。
  2. `sentinel_prepare_packet` & `sentinel_validate_findings`：复用 `delegate.py` 哈希防篡改与行号引用验证，确保宿主 Agent 的建议可溯源。
  3. `sentinel_run_checks`：调用 **T1.4** 硬化容器运行 `ruff`/`mypy`/`pytest`/`build` 与密文扫描，返回脱敏诊断（不把宿主机执行权交给 Agent）。
  4. `sentinel_compare_baseline`：复用 [baseline.py](../src/sentinel/quality/baseline.py) 对比新增/遗留/已修复发现。
  5. `sentinel_query_symbol_context`：复用 `RepositoryIndex` 按预算查询符号定义、调用方与关联测试。

### T4.2 `[P1–P2]` 只读外部 MCP Client Adapter（[sentinel/mcp_client.py](../src/sentinel/mcp_client.py)）

按实际收益从高到低接入**只读上下文/扫描**类 MCP：

1. **`[P0]` 本地只读代码语义 / LSP MCP**（如 Serena、Pyright-LSP MCP）：补齐 [quality/index.py](../src/sentinel/quality/index.py) 当前无法解析类方法、继承链、重导出、条件导入和跨文件类型的短板，降低 `critic` / `quality_context` 的 `inconclusive` 比例。
2. **`[P1]` 专业 SAST / SCA 扫描 MCP**（如 Semgrep MCP、OSV / Trivy MCP）：补强 [security.py](../src/sentinel/agents/security.py) 的跨函数污点覆盖，以及多语言与非精确 pin 依赖的 CVE 审计。
3. **`[P2]` 需求与规范上下文 MCP**（如 GitHub Issues / PR、Linear / Jira / 本地 ADR 知识库）：在 `critic` 与 `project` 节点按预算拉取关联需求验收标准或架构 ADR，识别偏离设计意图的变更。

- **MCP Client 接入红线**：
  - **严禁接入任何具备宿主机 Shell、文件写入、任意网络请求或自动修改仓库能力的 MCP Server**；Client 仅允许调用显式白名单内的只读工具。
  - 外部 MCP 返回的任何文本或扫描线索均视为**不可信数据**且**受证据天花板约束**，纳入统一的超时、字符预算与 `INCOMPLETE_REVIEW` 降级机制。

---

## 7. 里程碑验收与本地验证清单

| 里程碑 | 退出门槛（Exit Criteria） | 标准验证命令 |
| :--- | :--- | :--- |
| **M1（Phase 1 完成）** | 6 项重构完成；无全局 `default_config` 写入；`sandbox` 与 `checks` 共用硬化容器 | `python -m pytest -q && python -m ruff check . && python -m mypy src` |
| **M2（Phase 2 完成）** | PR Eval-Gated CI 上线；架构自检、动态复现闭环与红队/变质测试通过 | `python -m sentinel.harness.eval_suite && python -m sentinel.harness.behavior_eval --compare benchmarks/behavior-baseline.json --output sentinel-artifacts/behavior-next.json` |
| **M3（Phase 3 完成）** | 单次 AST 解析上线；条件路由与有界取证不引发行为基准 Precision/Recall 退化 | `python -m sentinel.cli --repo . --provider heuristics --checks all --markdown review.md --sarif review.sarif` |
| **M4（Phase 4 完成）** | [sentinel/mcp_server.py](../src/sentinel/mcp_server.py) 可被本地宿主 Agent 调用；只读 LSP/SAST MCP 可预算降级 | 集成端到端 MCP stdio 会话测试 + `python -m pytest -q` |

> **文档同步约定**：每合并一个里程碑任务，同步更新对应的 [architecture.md](architecture.md)、[configuration.md](configuration.md)、[development.md](development.md) 与 [delegation.md](delegation.md)，保持文档与实际代码行为一致。
