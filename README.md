# SentinelPR

Polyglot code review for pull requests and whole repositories across **26 programming languages and IaC/DSL formats**, with optional LLM advice and hardened offline executable validation.

SentinelPR combines deterministic AST / Tree-sitter code rules, an adversarial evidence gate, isolated container reproduction, contextual model review, and Markdown/JSON/SARIF/HTML reports. It distinguishes blocking code findings from advisory design suggestions and records why candidates were retained or rejected.

## What it does

- Reviews changed code or whole projects across **26 languages & DSLs**: Python, JavaScript, TypeScript, TSX, Vue, Svelte, Go, Rust, Java, Kotlin, Swift, Scala, Dart, Elixir, Zig, C, C++, C#, Ruby, PHP, Lua, Bash/Shell, SQL, HCL/Terraform, Dockerfile, and Solidity.
- Runs **69 declarative Tree-sitter `.scm` rules** (including embedded `<script>` TypeScript rules inside Vue/Svelte SFCs) plus Python AST checks, trust-zone classification (`PERIMETER`, `INTERNAL_CORE`, `INTER_MODULE`), security/secret checks, and architectural/structural specialists.
- Uses optional LLM review to evaluate candidates and recommend a change, keep an implementation, or explain missing context.
- Supports offline containerized linting, type checking, tests, builds, pure-static lockfile CVE auditing, and secret scanning across **19 toolchains** (`python`, `node`, `go`, `rust`, `java`, `kotlin`, `swift`, `scala`, `dart`, `elixir`, `zig`, `ruby`, `php`, `csharp`, `cpp`, `lua`, `shell`, `solidity`, `iac`), plus isolated reproduction sandboxes across all runnable imperative/SFC targets.
- Explicitly discloses unsupported languages, platform/SDK restrictions (Apple UIKit/SwiftUI/AppKit, uncached Gradle/SBT, declarative `sql`/`hcl`/`dockerfile` dynamic execution, Flutter without `Dockerfile.checks.flutter`), unsupported build systems (e.g. Bazel, Autotools), and missing offline dependencies as `INCOMPLETE_REVIEW` / `incomplete` rather than failing silently.
- Exports offline HTML reports, JSONL execution traces, and review packets for your existing coding agent.
- Exposes a zero-dependency local `stdio` MCP server (`python -m sentinel.mcp_server`) plus optional polyglot LSP/MCP context injection (`PolyglotLSPBridge`).
- Includes labelled offline Python, 8-language polyglot, and 14-language extended polyglot AACR-Bench benchmarks enforced in CI.
- Supports automatic PR reviews, manual repository audits, and eval-gated CI through GitHub Actions.

Checks have limited scope; a clean result means no blocking issues were found within supported rules and validation toolchains, not that a project is defect-free or ready for production. See [report interpretation](docs/reports.md).

## Quick start

Requires Python 3.11 or newer. Git is needed for PR review and to honor repository ignore rules. Docker is needed for lint/type/test/build validation and sandboxed PR reproductions.

```sh
git clone https://github.com/PeiyaoTao/SentinelPR.git
cd SentinelPR
python -m venv .venv
```

Activate the environment with `.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` in Bash, then install and review:

```sh
python -m pip install -e .
python -m sentinel.cli --repo . --provider heuristics --markdown review.md
```

This repository command performs static review without model calls or project execution. Read `review.md` for findings, advice, and inspection limitations.

## Common commands

```sh
# Whole-project review across all 26 supported languages & DSLs
python -m sentinel.cli --repo /path/to/project --provider heuristics --markdown review.md --sarif review.sarif

# Tracked working-tree changes against HEAD
python -m sentinel.cli --git --provider heuristics --markdown review.md

# Committed branch changes against main
python -m sentinel.cli --branch main --provider heuristics --markdown review.md
```

To use a model, configure a provider and model as described in [configuration](docs/configuration.md). Model review sends selected source excerpts to that provider. Cost depends on the configured model, context, and number of calls.

To validate SentinelPR's own checkout as well as review it:

```sh
python -m pip install -e ".[dev,checks]"
docker build -f Dockerfile.checks -t sentinel-checks:local .
python -m sentinel.cli --repo . --provider heuristics --checks all --markdown review.md --sarif review.sarif
```

`--checks all` includes an online dependency audit. Other projects need an image prepared with their dependencies; see [validation](docs/validation.md).

## GitHub Actions

Use the maintained workflow files:

- [Eval-gated CI](.github/workflows/ci.yml)
- [Automatic PR review](.github/workflows/sentinel_review.yml)
- [Manual repository audit](.github/workflows/sentinel_repo_audit.yml)

[GitHub setup](docs/github-actions.md) explains credentials, permissions, artifacts, and the current bootstrap fallback that can execute PR checkout code during environment preparation. Review that rollout constraint before enabling the workflow for untrusted contributions.

## Documentation

| Task | Guide |
| --- | --- |
| Run local reviews, use the Python API, manage baselines | [Usage](docs/usage.md) |
| Choose providers, control calls, adjust review limits | [Configuration](docs/configuration.md) |
| Run tests/builds and interpret tool failures | [Validation](docs/validation.md) |
| Configure automation and publication | [GitHub Actions](docs/github-actions.md) |
| Understand findings, decisions, coverage, and exit codes | [Reports](docs/reports.md) |
| Understand the pipeline and implemented rules | [Architecture](docs/architecture.md) |
| Measure current detection behavior | [Benchmarking](docs/benchmarking.md) |
| Review with an existing coding agent | [Delegation](docs/delegation.md) |
| Develop, test, and compare advice models | [Development](docs/development.md) |
| Architecture, harness, orchestration, and MCP roadmap (Phases 1–4 implemented) | [Roadmap](docs/roadmap.md) |
| 26-language polyglot adaptation architecture and milestone status | [Multi-language Plan](docs/multi-language-plan.md) |
| Domain glossary and architecture decision records | [Glossary](GLOSSARY.md) · [ADRs](docs/adr/0001-subprocess-llm-transport.md) |

The workflow files are the source of truth for YAML configuration. The guides explain their behavior rather than duplicating their contents.

## License

[MIT](LICENSE).
