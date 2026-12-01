# SentinelPR Domain & Architecture Glossary

## Domain Vocabulary
- **Candidate Finding**: An unverified static observation emitted by an analyzer (`logic`, `security`, `anti_bloat`) before dynamic reproduction or critic gating.
- **Evidence Ceiling**: Hard rule that neither contextual LLM reviewers nor external read-only MCP providers can synthesize `ProofStatus`, promote a hypothesis to proven, or overturn a verified blocking finding.
- **ProofStatus**: Explicit verification state (`UNTESTED`, `STATIC_VERIFIED`, `REPRODUCED_DYNAMICALLY`, `NOT_REPRODUCED`, `EXECUTION_FAILED`, `TIMEOUT`, `SANDBOX_UNAVAILABLE`).
- **Trust Zone**: Classification of a symbol under the Trust Boundary Matrix (`PERIMETER`, `INTERNAL_CORE`, `INTER_MODULE`).
- **ReviewOutcome**: Explicit final verdict (`CLEAN`, `CHANGES_REQUIRED`, `INCOMPLETE_REVIEW`, `INFRASTRUCTURE_FAILURE`), ordered by strict precedence (`INFRASTRUCTURE_FAILURE > CHANGES_REQUIRED > INCOMPLETE_REVIEW > CLEAN`).
- **QualityReview**: Advisory specialist output (`architecture`, `redundancy`, `performance`, `readability`, `maintainability`, `security`) kept strictly separate from blocking defects.
- **Delegation Packet**: Tamper-evident offline JSON handoff (`ReviewPackage`) containing bounded source excerpts, policy/source hashes, and an explicit response schema.

## Architecture Vocabulary
- **Module**: Cohesive unit of code owning a clear responsibility (`report`, `runtime`, `container`, `snapshot`, `llm`).
- **Interface**: Public entry points and typed contracts exposed across a seam.
- **Depth / Deep Module**: Module whose small interface hides substantial complexity (e.g., `sentinel/report.py`, `sentinel/container.py`).
- **Seam**: Substitutable boundary backed by a `Protocol` (`LLMTransport`, `ContainerRunner`, `GitHubPRAdapter`, `MCPToolClient`).
- **Adapter**: Concrete implementation behind a seam (production vs. in-memory/replay test double).
- **Locality & Leverage**: Keeping one concept's rules in one module so fixes and invariants propagate everywhere at once.
