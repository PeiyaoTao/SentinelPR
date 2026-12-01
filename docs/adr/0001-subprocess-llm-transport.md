# ADR-0001: Isolate Live LLM HTTP Calls in a Subprocess Transport

- **Status**: Accepted
- **Date**: 2026-11-30

## Context
In-process HTTP requests with keepalive connections or stalled provider streams can hang past socket timeouts in Python threads, preventing deterministic enforcement of shared review deadlines.

## Decision
All live HTTP requests to LLM providers execute inside an isolated worker process (`sentinel.llm_transport`) invoked via `SubprocessHTTPTransport` behind the `LLMTransport` seam in `sentinel.llm`.

## Consequences
- Parent review processes can hard-terminate hung requests at exact wall-clock deadlines.
- Direct `requests` calls outside `llm_transport.py` and `github.py` are forbidden and enforced by architecture fitness tests.
- Tests and replay harnesses inject `ReplayTransport` / `RecordingTransport` without spawning subprocesses or touching the network.
