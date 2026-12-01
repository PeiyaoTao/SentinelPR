"""Per-review model accounting, shared across graph tasks via ContextVar."""
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import wraps
import hashlib
import json
import time
from typing import Any

from sentinel.config import SentinelConfig, default_config


@dataclass
class ReviewBudget:
    started: float = field(default_factory=time.monotonic)
    calls: list[dict[str, Any]] = field(default_factory=list)
    reserved_tokens: int = 0
    incomplete: bool = False
    snapshot: str = ""
    review_seconds: float = field(default_factory=lambda: default_config.llm_review_seconds)

    def remaining_seconds(self) -> float:
        return self.review_seconds - (time.monotonic() - self.started)


active_budget: ContextVar[ReviewBudget | None] = ContextVar("review_budget", default=None)


def set_review_snapshot(files: dict[str, str]) -> None:
    budget = active_budget.get()
    if budget is not None:
        budget.snapshot = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def stage_output_token_cap(stage: str, config: SentinelConfig, remaining_tokens: int) -> int:
    """Allocate output tokens with priority for proof synthesis and critic stages."""
    if remaining_tokens <= 0:
        return 0
    cap = min(config.llm_max_output_tokens, remaining_tokens)
    if stage in {"quality", "project"} and config.llm_review_output_tokens >= 16384:
        # Preserve a small safety margin for earlier/higher-priority evidence stages if budget is tight.
        advisory_ceiling = max(1024, config.llm_max_output_tokens)
        return min(cap, advisory_ceiling)
    return cap


def bounded_review(function):
    @wraps(function)
    def run(*args, **kwargs):
        from sentinel.report import finalize_report
        from sentinel.runtime import active_runtime

        runtime = active_runtime.get()
        if runtime is not None:
            budget = runtime.budget
            created_budget = False
        else:
            existing = active_budget.get()
            if existing is not None:
                budget = existing
                created_budget = False
            else:
                budget = ReviewBudget(review_seconds=default_config.llm_review_seconds)
                created_budget = True
        token = active_budget.set(budget) if created_budget else None
        try:
            result = function(*args, **kwargs)
            report = result.get("consolidated_report") if isinstance(result, dict) else None
            if report is not None:
                report.llm_usage = list(budget.calls)
                if budget.incomplete:
                    report.llm_incomplete = True
                finalize_report(report)
                result["review_outcome"] = report.review_outcome
            return result
        finally:
            if token is not None:
                active_budget.reset(token)

    return run
