"""
Configuration and settings for SentinelPR.
"""

import os
from typing import Any, List, Literal, Optional, Tuple
from pydantic import BaseModel, ConfigDict, Field


PROVIDER_ENDPOINTS = {
    "deepseek": "https://api.deepseek.com/v1",
    "openai": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "ollama": "http://localhost:11434/v1",
}


class SentinelConfig(BaseModel):
    """Immutable system-wide configuration for LLMs, sandboxing, and token control."""

    model_config = ConfigDict(frozen=True)

    # Model & Provider Configuration
    provider: str = Field(
        default="heuristics",
        description="LLM provider: 'heuristics' (offline AST rules), 'ollama' (local), 'openai', 'gemini', 'deepseek'.",
    )
    base_url: str = Field(
        default="http://localhost:11434/v1",
        description="API base URL (defaults to Ollama's OpenAI-compatible endpoint).",
    )
    api_key: str = Field(
        default="",
        description="API key for cloud providers (or set OPENAI_API_KEY, GEMINI_API_KEY, DEEPSEEK_API_KEY).",
    )
    fast_model: str = Field(
        default="qwen2.5-coder:7b",
        description="Fast/cost-effective model for triage, anti-bloat, and consolidator.",
    )
    frontier_model: str = Field(
        default="qwen2.5-coder:7b",
        description="High-reasoning model for logic, security, and the critic gate.",
    )
    temperature: float = Field(
        default=0.1,
        description="Sampling temperature for LLM review consistency.",
    )
    llm_timeout_seconds: float = Field(
        default=180.0, gt=0,
        description="Timeout in seconds for LLM generation requests (useful for large local models).",
    )

    llm_review_seconds: float = Field(default=600.0, gt=0)
    llm_max_output_tokens: int = Field(default=8192, gt=0)
    llm_review_output_tokens: int = Field(default=65536, gt=0)
    llm_cache_dir: str = ""
    llm_max_evidence_rounds: int = Field(default=1, ge=0, le=2)
    llm_max_concurrency: int = Field(default=4, ge=1, le=8)
    llm_adaptive_budget: bool = True
    review_profile: Literal["auto", "quick", "standard", "deep"] = "auto"
    llm_discovery_enabled: bool = False
    llm_discovery_max_bundles: int = Field(default=4, ge=0, le=16)
    llm_discovery_context_chars: int = Field(default=16000, ge=2000)

    # Optional contextual criticism; model decisions never establish proof.
    llm_critic_enabled: bool = True
    llm_critic_max_findings: int = Field(default=8, ge=0)
    llm_critic_context_chars: int = Field(default=12000, ge=1000)

    # Contextual advice has a separate budget and never changes code verdicts.
    llm_quality_enabled: bool = True
    llm_quality_max_groups: int = Field(default=5, ge=0)
    llm_quality_context_chars: int = Field(default=18000, ge=1000)

    # Token & PR Budgets
    max_pr_churn_lines: int = Field(
        default=1500,
        description="Maximum total lines of diff to process before applying symbol prioritization.",
    )
    max_symbols_per_file: int = Field(
        default=25,
        description="Limit on AST symbol scopes analyzed per changed file.",
    )

    # Repository review budgets (skipped files are disclosed in the report).
    repository_max_files: int = Field(default=500, gt=0)
    repository_max_file_bytes: int = Field(default=256_000, gt=0)
    repository_max_total_bytes: int = Field(default=4_000_000, gt=0)
    repository_llm_context_chars: int = Field(default=48_000, ge=1000)

    # Advisory specialist policies. No target code/configuration is executed.
    quality_include_tests: bool = False
    quality_max_function_lines: int = Field(default=80, ge=1)
    quality_max_nesting: int = Field(default=4, ge=1)
    quality_max_complexity: int = Field(default=15, ge=1)
    quality_duplicate_min_statements: int = Field(default=6, ge=2)
    quality_max_findings: int = Field(default=200, ge=1)
    quality_forbidden_dependencies: dict[str, list[str]] = Field(default_factory=dict)

    # Sandboxing & Test Verification
    sandbox_timeout_seconds: int = Field(
        default=5, gt=0,
        description="Execution timeout for dynamic reproduction test scripts.",
    )
    max_test_repair_attempts: int = Field(
        default=1, ge=0, le=2,
        description="Number of reflection retries if test runner encounters setup/execution error.",
    )
    sandbox_image: str = Field(
        default="sentinel-checks:local",
        description="Prepared offline container image used for sandboxed reproductions.",
    )

    # Noise Pre-Filter Patterns (Files to ignore from LLM review)
    ignored_file_patterns: List[str] = Field(
        default=[
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "poetry.lock",
            "Pipfile.lock",
            "Cargo.lock",
            "composer.lock",
            "*.min.js",
            "*.min.css",
            "*.map",
            "*.svg",
            "*.png",
            "*.jpg",
            "*.jpeg",
            "*.gif",
            "*.ico",
            "*.pdf",
            "*.pb.go",
            "*_pb2.py",
            "*.proto",
            "*.sql",  # DB auto-dumps/migrations often handled by dedicated linters
        ]
    )

    @classmethod
    def from_env(cls) -> "SentinelConfig":
        return load_config_from_env()

    def offline(self) -> "SentinelConfig":
        """Return an explicit offline heuristics copy without mutating shared state."""
        return self.model_copy(update={"provider": "heuristics"})

    def with_overrides(self, **updates: Any) -> "SentinelConfig":
        """Return a validated copy with updated configuration fields."""
        values = self.model_dump()
        values.update({k: v for k, v in updates.items() if v is not None})
        return SentinelConfig.model_validate(values)


def load_config_from_env() -> SentinelConfig:
    values: dict[str, Any] = SentinelConfig().model_dump()
    provider = os.getenv("SENTINEL_LLM_PROVIDER")
    deepseek_key = os.getenv("DEEPSEEK_API_KEY")
    openai_key = os.getenv("OPENAI_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY")

    resolved_provider = values["provider"]
    if provider:
        resolved_provider = provider.lower()
    elif deepseek_key:
        resolved_provider = "deepseek"
    elif openai_key:
        resolved_provider = "openai"
    elif gemini_key:
        resolved_provider = "gemini"
    values["provider"] = resolved_provider

    # Set provider-specific defaults
    if resolved_provider == "deepseek":
        values["api_key"] = deepseek_key or (os.getenv("SENTINEL_API_KEY") or "")
        values["base_url"] = PROVIDER_ENDPOINTS["deepseek"]
        values["fast_model"] = "deepseek-chat"
        values["frontier_model"] = "deepseek-chat"
    elif resolved_provider == "openai":
        values["api_key"] = openai_key or (os.getenv("SENTINEL_API_KEY") or "")
        values["base_url"] = PROVIDER_ENDPOINTS["openai"]
        values["fast_model"] = "gpt-4o-mini"
        values["frontier_model"] = "gpt-4o"
    elif resolved_provider == "gemini":
        values["api_key"] = gemini_key or (os.getenv("SENTINEL_API_KEY") or "")
        values["base_url"] = PROVIDER_ENDPOINTS["gemini"]
        values["fast_model"] = "gemini-2.0-flash"
        values["frontier_model"] = "gemini-2.0-flash"

    critic_setting = os.getenv("SENTINEL_LLM_CRITIC")
    if critic_setting is not None:
        if critic_setting.lower() not in {"true", "false"}:
            raise ValueError("SENTINEL_LLM_CRITIC must be true or false")
        values["llm_critic_enabled"] = critic_setting.lower() == "true"

    quality_setting = os.getenv("SENTINEL_LLM_QUALITY")
    if quality_setting is not None:
        if quality_setting.lower() not in {"true", "false"}:
            raise ValueError("SENTINEL_LLM_QUALITY must be true or false")
        values["llm_quality_enabled"] = quality_setting.lower() == "true"

    adaptive_setting = os.getenv("SENTINEL_LLM_ADAPTIVE_BUDGET")
    if adaptive_setting is not None:
        if adaptive_setting.lower() not in {"true", "false"}:
            raise ValueError("SENTINEL_LLM_ADAPTIVE_BUDGET must be true or false")
        values["llm_adaptive_budget"] = adaptive_setting.lower() == "true"

    discovery_setting = os.getenv("SENTINEL_LLM_DISCOVERY")
    if discovery_setting is not None:
        if discovery_setting.lower() not in {"true", "false"}:
            raise ValueError("SENTINEL_LLM_DISCOVERY must be true or false")
        values["llm_discovery_enabled"] = discovery_setting.lower() == "true"

    profile_setting = os.getenv("SENTINEL_REVIEW_PROFILE")
    if profile_setting is not None:
        normalized_profile = profile_setting.strip().lower()
        if normalized_profile not in {"auto", "quick", "standard", "deep"}:
            raise ValueError("SENTINEL_REVIEW_PROFILE must be auto, quick, standard, or deep")
        values["review_profile"] = normalized_profile

    for env, field in (
        ("SENTINEL_QUALITY_MAX_GROUPS", "llm_quality_max_groups"),
        ("SENTINEL_QUALITY_CONTEXT_CHARS", "llm_quality_context_chars"),
        ("SENTINEL_LLM_MAX_OUTPUT_TOKENS", "llm_max_output_tokens"),
        ("SENTINEL_LLM_REVIEW_OUTPUT_TOKENS", "llm_review_output_tokens"),
        ("SENTINEL_LLM_MAX_EVIDENCE_ROUNDS", "llm_max_evidence_rounds"),
        ("SENTINEL_LLM_MAX_CONCURRENCY", "llm_max_concurrency"),
        ("SENTINEL_DISCOVERY_MAX_BUNDLES", "llm_discovery_max_bundles"),
        ("SENTINEL_DISCOVERY_CONTEXT_CHARS", "llm_discovery_context_chars"),
    ):
        if env in os.environ:
            values[field] = int(os.environ[env])

    for env, field in (
        ("SENTINEL_LLM_TIMEOUT_SECONDS", "llm_timeout_seconds"),
        ("SENTINEL_LLM_REVIEW_SECONDS", "llm_review_seconds"),
    ):
        if env in os.environ:
            values[field] = float(os.environ[env])

    values["llm_cache_dir"] = os.getenv("SENTINEL_LLM_CACHE_DIR", "")
    if os.getenv("SENTINEL_SANDBOX_IMAGE"):
        values["sandbox_image"] = os.environ["SENTINEL_SANDBOX_IMAGE"]

    # Explicit environment overrides always take precedence
    if os.getenv("SENTINEL_API_KEY"):
        values["api_key"] = os.environ["SENTINEL_API_KEY"]
    if os.getenv("SENTINEL_BASE_URL"):
        values["base_url"] = os.environ["SENTINEL_BASE_URL"]
    if os.getenv("FAST_MODEL"):
        values["fast_model"] = os.environ["FAST_MODEL"]
    if os.getenv("FRONTIER_MODEL"):
        values["frontier_model"] = os.environ["FRONTIER_MODEL"]

    return SentinelConfig.model_validate(values)


def resolve_llm_credentials(
    provider: Optional[str] = None,
    base_url: Optional[str] = None,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    config: Optional[SentinelConfig] = None,
) -> Tuple[str, str, str, str]:
    """
    Consolidates provider, endpoint, model, and credentials atomically.
    Prevents cross-provider credential contamination (e.g. Gemini selecting OpenAI key).
    """
    active = config or default_config
    if config is not None:
        resolved_provider = (provider or config.provider).lower()
    else:
        resolved_provider = (provider or os.getenv("SENTINEL_LLM_PROVIDER") or active.provider).lower()

    if api_key:
        resolved_key = api_key
    elif os.getenv("SENTINEL_API_KEY"):
        resolved_key = os.environ["SENTINEL_API_KEY"]
    elif resolved_provider == "deepseek":
        resolved_key = os.getenv("DEEPSEEK_API_KEY", active.api_key)
    elif resolved_provider == "openai":
        resolved_key = os.getenv("OPENAI_API_KEY", active.api_key)
    elif resolved_provider == "gemini":
        resolved_key = os.getenv("GEMINI_API_KEY", active.api_key)
    else:
        resolved_key = active.api_key

    if base_url:
        resolved_base_url = base_url
    elif os.getenv("SENTINEL_BASE_URL"):
        resolved_base_url = os.environ["SENTINEL_BASE_URL"]
    elif resolved_provider in PROVIDER_ENDPOINTS and (
        "localhost" in active.base_url or resolved_provider != active.provider
    ):
        resolved_base_url = PROVIDER_ENDPOINTS[resolved_provider]
    else:
        resolved_base_url = active.base_url

    resolved_model = model or active.fast_model
    return resolved_provider, resolved_base_url, resolved_key, resolved_model


# Frozen default config instance initialized from environment
default_config = load_config_from_env()
