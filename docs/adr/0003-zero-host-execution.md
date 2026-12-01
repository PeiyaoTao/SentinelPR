# ADR-0003: Zero Host Execution for Untrusted Target Code

- **Status**: Accepted
- **Date**: 2026-11-30

## Context
Target PRs and repositories can execute arbitrary code via `pytest` `conftest.py`, `pyproject.toml` build hooks, symlinks, or crafted reproduction scripts.

## Decision
Both executable project checks (`sentinel.checks.runner`) and dynamic PR reproductions (`sentinel.harness.sandbox`) execute exclusively through `sentinel.container.ContainerRunner` using tar-over-stdin streaming into disposable `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --user=65534:65534` containers with zero host bind mounts.

## Consequences
- Host fallback is strictly prohibited: missing Docker yields `incomplete` / `SANDBOX_UNAVAILABLE`.
- Symlink escapes and over-budget files are rejected by `sentinel.snapshot` before any container execution.
