# Configuration

[Back to README](../README.md) · [GitHub variables](github-actions.md) · [Model evaluation](development.md#comparing-advice-models)

Configuration, endpoint selection, and credential resolution live in [config.py](../src/sentinel/config.py) as an immutable (`frozen=True`) `SentinelConfig`. Environment settings are loaded when the process imports SentinelPR via `SentinelConfig.from_env()`. There is no user configuration YAML loader.

## Providers and model roles

The CLI accepts `heuristics`, `ollama`, `deepseek`, `openai`, and `gemini`. An explicit `SENTINEL_LLM_PROVIDER` selects the provider; otherwise provider-specific keys are detected in this order: DeepSeek, OpenAI, Gemini. Without a selection or provider key, the default is `heuristics`.

Optional contextual review routes by complexity: `FRONTIER_MODEL` handles deeper `logic`/concurrency hypotheses, `security` quality observations, and repository project assessment; `FAST_MODEL` handles lightweight `anti_bloat`, `LOW`/`SUGGESTION`, deterministic `STATIC_PATTERN` findings, and routine quality advice. Scanning, risk metrics, reproduction templates, and PR executive summaries remain deterministic. Same-file critic findings sharing a tier are batched into one call, and independent critic/quality groups execute concurrently up to `SENTINEL_LLM_MAX_CONCURRENCY`.

Use a model identifier supported by your endpoint. Built-in names are implementation defaults, not a recommendation or guarantee of current provider availability. The adapter expects an OpenAI-compatible chat-completions endpoint and requests JSON output for structured model decisions.

| Environment variable | Purpose |
| --- | --- |
| `SENTINEL_LLM_PROVIDER` | Explicit provider selection; `heuristics` makes no model calls |
| `DEEPSEEK_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` | Provider-specific credentials |
| `SENTINEL_API_KEY` | Generic credential override for local processes; also set the provider explicitly |
| `SENTINEL_BASE_URL` | API base URL, including `/v1` where required by the endpoint |
| `FRONTIER_MODEL` | High-reasoning model for deep hypotheses, security quality, and project assessment |
| `FAST_MODEL` | Fast/cost-effective model for anti-bloat, pattern findings, and routine quality advice |

Keep credentials in your shell environment or CI secret store. SentinelPR does not automatically load a `.env` file. Selected source excerpts are sent to the configured model endpoint.

For PowerShell, with the provider key already supplied securely:

```powershell
$env:SENTINEL_LLM_PROVIDER = 'deepseek'
$env:FRONTIER_MODEL = 'YOUR_SUPPORTED_MODEL'
python -m sentinel.cli --repo . --markdown review.md
```

Replace the model placeholder before running. In Bash, set the same variables with `export`. CLI `--model` sets both configured model names. Use one consistent provider/base-URL selection: environment values are also consulted by the client, so clear conflicting overrides when changing CLI settings.

## Model-call controls

| Stage | Default maximum calls | Context budget | Disable |
| --- | --- | --- | --- |
| Code-finding critic | 8 | 12,000 characters of serialized excerpts; instructions/candidate metadata are additional | `--no-llm-critic` or `SENTINEL_LLM_CRITIC=false` |
| Contextual quality advice | 5 | 18,000 characters of serialized observations/excerpts; system instructions are additional | `--no-llm-quality` or `SENTINEL_LLM_QUALITY=false` |
| Repository project assessment | 1 | 48,000 characters of serialized project context; system instructions are additional | Select `heuristics` to disable all model stages |

Stage budgets start at 8 critic findings and 5 quality groups and scale smoothly up to hard ceilings (16 / 10) for PRs modifying more than 10 supported source files when `SENTINEL_LLM_ADAPTIVE_BUDGET=true`. When both stages are enabled with sufficient budget, `ReviewBudget` protects 30% of the shared time/output allowance so earlier stages cannot starve `quality`, while allowing unused critic budget to roll over. Static analysis and executable validation continue regardless of model budgets. Security/correctness candidates are prioritized before lower-severity advice.

| Environment variable | Default | Scope |
| --- | --- | --- |
| `SENTINEL_LLM_TIMEOUT_SECONDS` | `180` | Hard deadline for each request worker, including provider keepalives |
| `SENTINEL_LLM_REVIEW_SECONDS` | `600` | Wall-clock window from review start for model requests; excludes subsequent executable validation |
| `SENTINEL_LLM_MAX_OUTPUT_TOKENS` | `8192` | Provider `max_tokens` per response |
| `SENTINEL_LLM_REVIEW_OUTPUT_TOKENS` | `65536` | Shared output allowance; each attempted call reserves its full cap, including failed requests |
| `SENTINEL_LLM_CACHE_DIR` | Empty (disabled) | Optional persistent directory for exact-context response reuse |
| `SENTINEL_LLM_MAX_EVIDENCE_ROUNDS` | `1` (max `2`) | Bounded follow-up evidence rounds for critic and contextual quality stages |
| `SENTINEL_LLM_MAX_CONCURRENCY` | `4` (range `1..8`) | Bounded worker concurrency across independent discovery/critic/quality bundles |
| `SENTINEL_LLM_ADAPTIVE_BUDGET` | `true` | Scale critic/quality call caps smoothly for PRs > 10 supported source files (hard cap 16/10) |
| `SENTINEL_REVIEW_PROFILE` | `auto` | PR depth tier (`auto`, `quick`, `standard`, `deep`); `quick` skips discovery and follow-up loops |
| `SENTINEL_LLM_DISCOVERY` | `false` (`true` in PR workflow) | Enable bounded LLM semantic bug discovery (candidates remain untested hypotheses until verified) |
| `SENTINEL_DISCOVERY_MAX_BUNDLES` | `4` (range `0..16`) | Maximum semantic file bundles examined by discovery (`deep` allows up to `2x`, capped at `16`) |
| `SENTINEL_DISCOVERY_CONTEXT_CHARS` | `16000` (min `2000`) | Character budget for each semantic discovery bundle payload |
| `SENTINEL_SANDBOX_IMAGE` | `sentinel-checks:local` | Prepared offline container image used by Python PR reproduction tests (non-Python languages route to `sentinel-checks-<lang>:local`) |
| `SENTINEL_OSV_DB_PATH` | Empty (disabled) | Optional local offline OSV JSON database path for pure-static lockfile CVE auditing |
| `SENTINEL_OSV_ONLINE` | `false` | Opt-in online OSV.dev batch advisory lookup for statically parsed lockfiles (no target code executed) |

Deadlines terminate the local HTTP worker. They cannot guarantee the provider immediately stops remote generation or billing. Output limits do not cover input tokens or guarantee a monetary cost; reasoning-token accounting depends on the endpoint. Use reported usage to tune these limits, especially for reasoning models. A deeper review can increase these values and `SENTINEL_QUALITY_MAX_GROUPS` explicitly.

Each request logs its stage, deadline, completion status, duration and numeric provider-reported usage. JSON/SARIF retain the accounting; missing usage remains unavailable. Timeout, shared-budget exhaustion, truncation or invalid model output prevents an otherwise CLEAN review from being reported complete. Existing blocking findings retain precedence. Per-stage selection budgets still disclose unassessed observations separately.

Cache entries expire after 24 hours. Reuse requires matching endpoint, model, parameters, exact prompt/excerpts, reviewer implementation, configuration, and supplied context scope (per-excerpt file hashes for critic/quality calls, or supplied snapshot hash for whole-snapshot calls). Updating an unrelated file in a multi-file PR therefore preserves cache hits on unchanged files. Cached responses still undergo normal schema/citation validation. Use a trusted cache directory: entries contain model responses and may contain source excerpts or sensitive findings. Do not let target code or untrusted contributors write it. Failed/incomplete transports are not cached, and `complete_json()` validates schemas and source citations before writing an entry to the cache.

`SENTINEL_QUALITY_MAX_GROUPS` changes the quality call budget; `0` prevents calls. `SENTINEL_QUALITY_CONTEXT_CHARS` changes its context budget and must be at least `1000`. Boolean switches accept `true` or `false` case-insensitively. Invalid values fail configuration loading.

Other limits can be set by constructing an immutable `SentinelConfig` (or calling `with_overrides()`) and passing it to `review_repository(..., config=cfg)` or `review_pr(..., config=cfg)`:

```python
from sentinel.config import SentinelConfig, default_config
from sentinel.graph import review_repository

cfg = default_config.with_overrides(
    # Critic budget and timeout
    llm_critic_max_findings=8,
    llm_critic_context_chars=12000,
    llm_timeout_seconds=180.0,
    # Static specialist policy
    quality_max_function_lines=80,
    quality_max_nesting=4,
    quality_max_complexity=15,
    quality_duplicate_min_statements=6,
    quality_max_findings=200,
    quality_include_tests=False,
    quality_forbidden_dependencies={"app.domain": ["app.api"]},
)

# Or construct SentinelConfig(...) directly for isolated per-review settings.
result = review_repository(".", config=cfg)
```

Tests are indexed for relationships but excluded from specialist advice by default. Hitting the static finding limit makes static review incomplete. Changing the static specialist policy requires an explicitly refreshed [baseline](usage.md#repository-quality-baselines).

## Repository collection limits

| Python configuration field | Default |
| --- | --- |
| `repository_max_files` | 500 source/context files |
| `repository_max_file_bytes` | 256,000 bytes per file |
| `repository_max_total_bytes` | 4,000,000 bytes total |
| `repository_llm_context_chars` | 48,000 characters |

These limits apply to repository analysis. Executable validation and Git blob collection have separate snapshot limits; see [validation](validation.md). Not every legacy field in `SentinelConfig` is enforced by every entry point; the controls above describe the active collection and review paths.
