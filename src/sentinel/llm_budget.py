"""Per-review model accounting, shared across graph tasks via ContextVar."""
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import wraps
import hashlib
import json
import threading
import time
from typing import Any, Literal, Optional

from sentinel.config import SentinelConfig, default_config


@dataclass
class ReviewBudget:
    started: float = field(default_factory=time.monotonic)
    calls: list[dict[str, Any]] = field(default_factory=list)
    reserved_tokens: int = 0
    incomplete: bool = False
    snapshot: str = ""
    review_seconds: float = field(default_factory=lambda: default_config.llm_review_seconds)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def remaining_seconds(self) -> float:
        return self.review_seconds - (time.monotonic() - self.started)


active_budget: ContextVar[ReviewBudget | None] = ContextVar("review_budget", default=None)


def set_review_snapshot(files: dict[str, str]) -> None:
    budget = active_budget.get()
    if budget is not None:
        with budget._lock:
            budget.snapshot = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def stage_time_limit(stage: str, config: SentinelConfig, budget: ReviewBudget) -> float:
    """Compute bounded per-request deadline, reserving a 30% wall-clock floor for advisory quality stages."""
    remaining = budget.remaining_seconds()
    if stage in {"critic", "test_synthesizer"} and config.llm_quality_enabled and budget.review_seconds >= 60.0:
        remaining -= 0.30 * budget.review_seconds
    return max(0.0, min(float(config.llm_timeout_seconds), remaining))


def stage_output_token_cap(stage: str, config: SentinelConfig, remaining_tokens: int) -> int:
    """Allocate output tokens with a 30% protected floor for quality/project stages when budget permits."""
    if remaining_tokens <= 0:
        return 0
    if (
        stage in {"critic", "test_synthesizer"}
        and config.llm_quality_enabled
        and config.llm_review_output_tokens >= 2 * config.llm_max_output_tokens
    ):
        protected_floor = int(0.30 * config.llm_review_output_tokens)
        available = remaining_tokens - protected_floor
        if available <= 0:
            return 0
        return min(config.llm_max_output_tokens, available)
    cap = min(config.llm_max_output_tokens, remaining_tokens)
    if stage in {"quality", "project"} and config.llm_review_output_tokens >= 16384:
        advisory_ceiling = max(1024, config.llm_max_output_tokens)
        return min(cap, advisory_ceiling)
    return cap


def adaptive_stage_limits(config: SentinelConfig, changed_py_files: int) -> tuple[int, int]:
    """Scale critic/quality call caps smoothly within hard safety ceilings for large PRs."""
    critic_base = config.llm_critic_max_findings
    quality_base = config.llm_quality_max_groups
    if not config.llm_adaptive_budget or changed_py_files <= 10:
        return critic_base, quality_base
    extra_files = changed_py_files - 10
    critic_cap = 0 if critic_base == 0 else min(critic_base + extra_files // 5, max(critic_base, 16))
    quality_cap = 0 if quality_base == 0 else min(quality_base + extra_files // 8, max(quality_base, 10))
    return critic_cap, quality_cap


def resolve_review_profile(
    config: SentinelConfig,
    *,
    total_churn_lines: int,
    changed_py_files: int,
    has_perimeter: bool,
) -> Literal["quick", "standard", "deep"]:
    """Resolve effective review depth tier (quick/standard/deep) from config and PR scope."""
    if config.review_profile != "auto":
        return config.review_profile
    if total_churn_lines < 50 and changed_py_files <= 2 and not has_perimeter:
        return "quick"
    if total_churn_lines >= 500 or changed_py_files >= 12:
        return "deep"
    return "standard"


def profile_evidence_rounds(config: SentinelConfig, profile: Optional[str]) -> int:
    """Bound follow-up evidence-gathering rounds by active review profile."""
    if profile == "quick":
        return 0
    if profile == "deep":
        return min(2, max(config.llm_max_evidence_rounds, 2)) if config.llm_max_evidence_rounds > 0 else 0
    return config.llm_max_evidence_rounds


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
