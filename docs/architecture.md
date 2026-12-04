# Architecture and scope

[Back to README](../README.md) · [Configuration](configuration.md) · [Reports](reports.md)

[graph.py](../src/sentinel/graph.py) defines the unified parameterized LangGraph workflow (`create_review_graph("pr" | "repository")`) with deterministic conditional routing after triage. Source detection and metrics are deterministic; optional model stages evaluate supplied evidence and provide advisory judgments within a frozen `SentinelConfig` and per-review `ReviewRuntime`.

## PR flow

```mermaid
flowchart TD
    Input[Diff and base/head source] --> Triage[Filter, slice polyglot AST/Tree-sitter scopes, resolve profile & conventions]
    Triage --> Logic[Logic rules]
    Triage --> Security[Security rules]
    Triage --> Bloat[Anti-bloat rules]
    Triage --> Risk[Review-effort metrics]
    Triage -. opt-in non-quick .-> Discovery[Semantic discovery over coupled file bundles]
    Logic --> Repro[Supported reproduction templates and sandbox]
    Security --> Repro
    Bloat --> Repro
    Risk --> Repro
    Discovery --> Repro
    Repro --> Critic[Evidence gate and batched/concurrent model critic]
    Critic --> Quality[Shared index and six static specialists]
    Quality --> Context[Optional contextual quality advice]
    Context --> Report[Diff anchors and consolidated report]
    Report --> Checks[GitHub entry point attaches requested validation]
```

Triage uses changed line ranges and available full head files to extract enclosing scopes across 26 supported languages and IaC/DSL formats (Python via `ast`, 25 non-Python grammars via Tree-sitter adapters in `src/sentinel/languages/`), resolves the automatic `quick` / `standard` / `deep` depth profile, and loads bounded untrusted repository conventions (`AGENTS.md`, `CLAUDE.md`, `.sentinel/instructions.md`, `.sentinel/path_rules.json`) from [conventions.py](../src/sentinel/conventions.py). Unsupported source languages modified in a PR are explicitly recorded in `uninspected_files` / `uninspected_reasons` (`INCOMPLETE_REVIEW`). When enabled on `standard` or `deep` PRs, [discovery.py](../src/sentinel/agents/discovery.py) clusters changed files into coupled semantic bundles and emits untested defect hypotheses (`hypothesis=True`) gated by downstream synthesis and the critic. The shared critic batches findings across semantic bundles, uses prefix-cached system prompts + language checklists, and records retained and discarded candidates. PR specialist observations must intersect changed locations; matching fingerprints in supplied base source are suppressed.

Reproduction uses deterministic templates first (principally for Python mutable-default candidates) and optional bounded LLM synthesis (validated with Python `ast` or Tree-sitter syntax parsers for non-Python targets) with sanitized-traceback repair up to `max_test_repair_attempts`. Reproduction executes through the unified hardened [container runner](../src/sentinel/container.py) (`--network=none`, tar-over-stdin, zero host mounts) across runnable language sandboxes via [sandbox.py](../src/sentinel/harness/sandbox.py) and [sandbox_extended.py](../src/sentinel/harness/sandbox_extended.py); declarative/EVM formats (`sql`, `hcl`, `dockerfile`, `solidity`), Apple/Flutter UI framework targets, missing infrastructure, or unavailable Docker images fail closed as `UNTESTED` or `SANDBOX_UNAVAILABLE`.

## Repository flow

```mermaid
flowchart LR
    Collect[Bounded working-directory collection] --> Triage[Polyglot scopes]
    Triage --> Rules[Logic / security / anti-bloat rules]
    Rules --> Critic[Shared critic and decision audit]
    Critic --> Quality[Static specialists]
    Quality --> Context[Contextual quality advice]
    Context --> Project[Project assessment]
    Project --> Report[Repository report]
    Report --> Checks[CLI attaches requested validation]
```

The three code-rule nodes fan out in parallel. Repository mode includes unchanged eligible files and skips the PR reproduction stage. Project assessment combines deterministic inventory advice with one optional model call; that call receives a bounded summary of earlier contextual decisions.

## Static specialists

| Specialist | Implemented observations |
| --- | --- |
| Architecture | Witnessed module-import cycles and configured forbidden dependencies |
| Redundancy | Substantial matching function ASTs; unreachable statements after unconditional transfer |
| Performance | Constant regex compilation and query-like calls inside loops, as workload-dependent hypotheses |
| Readability | Function length and nesting thresholds |
| Maintainability | Branch-complexity estimates; related tests as context |
| Security | Direct local parameter-to-dynamic-execution hypotheses |

These are deterministic functions in [analyzers.py](../src/sentinel/quality/analyzers.py), not six independent model agents. Metric overlap is grouped for presentation; all source observations remain available.

## Context and trust boundaries

The [repository index](../src/sentinel/quality/index.py) supports repository-root and `src` module layouts, unconditional imports, direct calls to local/imported top-level functions, source retrieval, and related test modules. Methods, closures, re-exports, conditional imports, and dynamic dispatch can remain unresolved. It never imports the target to resolve relationships.

The contextual quality stage requires complete observed source to fit its budget, then adds available callers, callees, related tests, and dependencies. It validates structured responses and cited locations. Model failure or missing context leaves static observations available and does not change the blocking verdict.

The [project constitution](../AGENTS.md) defines three trust zones: perimeter validation is required; internal code should honor validated contracts and fail visibly; inter-module boundaries can validate contracts without hiding misconfiguration. Existing classification/rules approximate these policies rather than proving every function's trust boundary.

## Practical limits

Code analysis natively supports 26 registered languages and DSLs (`python`, `javascript`, `typescript`, `tsx`, `vue`, `svelte`, `go`, `rust`, `java`, `kotlin`, `swift`, `scala`, `dart`, `elixir`, `zig`, `c`, `cpp`, `csharp`, `ruby`, `php`, `lua`, `bash`, `sql`, `hcl`, `dockerfile`, `solidity`). Note that `*.sql` remains excluded from default repository scans unless configured in `SentinelConfig.ignored_file_patterns` or supplied via explicit PR diffs. Both PR triage and repository collection explicitly disclose recognized unsupported source files (`uninspected_files` + `uninspected_reasons`), marking the review incomplete rather than passing silently. PR context is limited to supplied files; the GitHub loader supplies changed files, not the whole project for model reasoning.

General dead-code analysis, whole-program taint/authorization analysis, runtime profiling, measured test coverage, and exhaustive system-design review are not implemented. Adding more model agents would not by itself supply missing contracts or runtime evidence. Precision must be evaluated through [tests and labeled cases](development.md).
