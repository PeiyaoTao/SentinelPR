"""Per-review immutable runtime context, shared via ContextVar without global config mutation."""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import json
from pathlib import Path
import time
from typing import Any, Iterator, Optional

from sentinel.config import SentinelConfig, default_config
from sentinel.llm_budget import ReviewBudget, active_budget


@dataclass
class ReviewRuntime:
    config: SentinelConfig
    budget: ReviewBudget
    transport: Any = None
    mcp_provider: Any = None
    trace: list[dict[str, Any]] = field(default_factory=list)


active_runtime: ContextVar[ReviewRuntime | None] = ContextVar("review_runtime", default=None)


def get_active_config(override: Optional[SentinelConfig] = None) -> SentinelConfig:
    if override is not None:
        return override
    runtime = active_runtime.get()
    return runtime.config if runtime is not None else default_config


def get_active_transport(override: Any = None) -> Any:
    if override is not None:
        return override
    runtime = active_runtime.get()
    return runtime.transport if runtime is not None else None


def get_active_mcp_provider(override: Any = None) -> Any:
    if override is not None:
        return override
    runtime = active_runtime.get()
    return runtime.mcp_provider if runtime is not None else None


def record_trace_event(node: str, elapsed_seconds: float, **details: Any) -> None:
    runtime = active_runtime.get()
    if runtime is None:
        return
    runtime.trace.append({
        "timestamp": round(time.time(), 3),
        "node": node,
        "elapsed_seconds": round(elapsed_seconds, 4),
        **details,
    })


def export_trace_jsonl(trace: list[dict[str, Any]], path: str | Path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(entry, sort_keys=True) for entry in trace]
    target.write_text(("\n".join(lines) + "\n") if lines else "", encoding="utf-8")


@contextmanager
def review_runtime(
    config: Optional[SentinelConfig] = None,
    *,
    transport: Any = None,
    mcp_provider: Any = None,
    budget: Optional[ReviewBudget] = None,
) -> Iterator[ReviewRuntime]:
    resolved_config = config or get_active_config()
    resolved_budget = budget or ReviewBudget(review_seconds=resolved_config.llm_review_seconds)
    runtime = ReviewRuntime(
        config=resolved_config,
        budget=resolved_budget,
        transport=transport if transport is not None else get_active_transport(),
        mcp_provider=mcp_provider if mcp_provider is not None else get_active_mcp_provider(),
    )
    rt_token = active_runtime.set(runtime)
    bg_token = active_budget.set(resolved_budget)
    try:
        yield runtime
    finally:
        active_budget.reset(bg_token)
        active_runtime.reset(rt_token)
