# ADR-0002: Enforce an Evidence Ceiling on Model & External Advice

- **Status**: Accepted
- **Date**: 2026-11-30

## Context
LLM critics, contextual quality reviewers, and external MCP sources operate on bounded excerpts and incomplete call graphs. Untrusted repository text may also attempt prompt injection.

## Decision
1. All model and external MCP inputs/outputs are treated as untrusted advisory opinion.
2. Only deterministic AST/pattern rules (`STATIC_VERIFIED`) or hardened sandbox assertion failures (`REPRODUCED_DYNAMICALLY`) can establish proof.
3. Model JSON responses must pass length, strict Pydantic `extra="forbid"`, and excerpt-line citation checks *before* cache commit.

## Consequences
- Hallucinated line numbers or ungrounded advice are rejected cleanly and degrade to `INCOMPLETE_REVIEW` / limitations rather than corrupting results.
- Model rejections cannot silently discard proven `HIGH`/`CRITICAL` findings.
