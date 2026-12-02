"""
Universal LLM gateway with pluggable transport, shared budget accounting,
and post-validation atomic response caching.
"""

from functools import lru_cache
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Protocol, TypeVar

from pydantic import BaseModel

from sentinel.config import SentinelConfig, resolve_llm_credentials
from sentinel.llm_budget import active_budget, stage_output_token_cap, stage_time_limit
from sentinel.runtime import get_active_config, get_active_transport

T = TypeVar("T", bound=BaseModel)


@lru_cache(maxsize=1)
def reviewer_implementation_hash() -> str:
    """Process-cached digest of all SentinelPR reviewer Python and Tree-sitter query files."""
    root = Path(__file__).parent
    source_files = sorted([*root.rglob("*.py"), *root.rglob("*.scm")])
    implementation = [
        (p.relative_to(root).as_posix(), p.read_text(encoding="utf-8"))
        for p in source_files
    ]
    return hashlib.sha256(json.dumps(implementation, sort_keys=True).encode()).hexdigest()


class LLMResponseError(ValueError):
    """A safe diagnostic code, never provider bodies or exception messages."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class LLMTransport(Protocol):
    """Narrow transport seam for live HTTP, recording, and offline replay."""

    def send(
        self,
        endpoint: str,
        headers: Dict[str, str],
        payload: Dict[str, Any],
        timeout: float,
    ) -> Any:
        ...


class SubprocessHTTPTransport:
    """Isolated HTTP transport worker so provider keepalives cannot stall the parent."""

    def send(
        self,
        endpoint: str,
        headers: Dict[str, str],
        payload: Dict[str, Any],
        timeout: float,
    ) -> Any:
        request = {
            "endpoint": endpoint,
            "headers": headers,
            "payload": payload,
            "timeout": timeout,
        }
        process = subprocess.run(
            [sys.executable, "-m", "sentinel.llm_transport"],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
            check=True,
        )
        return json.loads(process.stdout)


class RecordingTransport:
    """Wraps an inner transport and records sanitized request/response cassettes."""

    def __init__(self, inner: Optional[LLMTransport] = None):
        self.inner: LLMTransport = inner or SubprocessHTTPTransport()
        self.records: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def send(
        self,
        endpoint: str,
        headers: Dict[str, str],
        payload: Dict[str, Any],
        timeout: float,
    ) -> Any:
        data = self.inner.send(endpoint, headers, payload, timeout)
        safe_payload = {k: v for k, v in payload.items() if k != "api_key"}
        with self._lock:
            self.records.append({"endpoint": endpoint, "payload": safe_payload, "response": data})
        return data

    def save_cassette(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.records, indent=2), encoding="utf-8")


class ReplayTransport:
    """Deterministic offline transport adapter replaying recorded responses."""

    def __init__(self, responses: list[Any]):
        self._responses = list(responses)
        self._index = 0
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    @classmethod
    def from_cassette(cls, path: str | Path) -> "ReplayTransport":
        records = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls([r["response"] if isinstance(r, dict) and "response" in r else r for r in records])

    def send(
        self,
        endpoint: str,
        headers: Dict[str, str],
        payload: Dict[str, Any],
        timeout: float,
    ) -> Any:
        with self._lock:
            self.requests.append({"endpoint": endpoint, "payload": payload, "timeout": timeout})
            if self._index >= len(self._responses):
                raise LLMResponseError("replay_exhausted")
            item = self._responses[self._index]
            self._index += 1
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(endpoint, headers, payload, timeout)
        return item


class LLMClient:
    """Universal LLM gateway supporting local Ollama endpoints, cloud APIs, and replay adapters."""

    def __init__(
        self,
        provider: Optional[str] = None,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        temperature: Optional[float] = None,
        stage: str = "model",
        config: Optional[SentinelConfig] = None,
        transport: Optional[LLMTransport] = None,
    ):
        active_config = get_active_config(config)
        p, u, k, m = resolve_llm_credentials(provider, base_url, api_key, model, config=active_config)
        self.config = active_config
        self.transport: LLMTransport = transport or get_active_transport() or SubprocessHTTPTransport()
        self.stage = stage
        self.provider = p
        self.base_url = u
        self.api_key = k
        self.model = m
        self.temperature = temperature if temperature is not None else active_config.temperature

    def complete(
        self,
        messages: List[Dict[str, str]],
        json_mode: bool = False,
        validator: Optional[Callable[[str], Any]] = None,
        cache_scope: Optional[dict[str, str]] = None,
    ) -> str:
        """
        Sends chat completion request to the configured LLM endpoint.
        Validates response (including optional caller validator) before committing cache.
        """
        if self.provider == "heuristics":
            return ""

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.config.llm_max_output_tokens,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        endpoint = f"{self.base_url.rstrip('/')}/chat/completions"
        budget = active_budget.get()
        record: dict[str, Any] = {
            "stage": self.stage,
            "model": self.model,
            "status": "started",
            "elapsed_seconds": 0,
            "usage": None,
        }
        if budget:
            with budget._lock:
                budget.calls.append(record)
        started = time.monotonic()
        try:
            cached = self._cache_path(endpoint, payload, cache_scope=cache_scope)
            if cached and cached.exists() and time.time() - cached.stat().st_mtime < 86400:
                data = json.loads(cached.read_text(encoding="utf-8"))
                content = self._content(data)
                if validator is not None:
                    try:
                        validator(content)
                    except (ValueError, KeyError, TypeError, IndexError) as error:
                        cached.unlink(missing_ok=True)
                        record["status"] = "invalid_response"
                        raise LLMResponseError("invalid_response") from error
                record["status"] = "cached"
                print(f"SentinelPR LLM [{self.stage}]: reused cached response ({self.model})", flush=True)
                return content

            timeout = float(self.config.llm_timeout_seconds)
            if budget:
                with budget._lock:
                    timeout = stage_time_limit(self.stage, self.config, budget)
                    remaining = self.config.llm_review_output_tokens - budget.reserved_tokens
                    stage_cap = stage_output_token_cap(self.stage, self.config, remaining)
                    if timeout <= 0 or stage_cap <= 0:
                        record["status"] = "budget_exhausted"
                        raise RuntimeError("Shared LLM review budget exhausted")
                    payload["max_tokens"] = min(payload["max_tokens"], stage_cap)
                    budget.reserved_tokens += payload["max_tokens"]
            record["output_token_cap"] = payload["max_tokens"]
            print(
                f"SentinelPR LLM [{self.stage}]: starting {self.model}; deadline {timeout:.0f}s, output cap {payload['max_tokens']}",
                flush=True,
            )
            data = self.transport.send(endpoint, headers, payload, timeout)
            if not isinstance(data, dict):
                raise LLMResponseError("invalid_response_shape")
            usage = data.get("usage")
            if isinstance(usage, dict):
                record["usage"] = {
                    key: usage[key]
                    for key in ("prompt_tokens", "completion_tokens", "total_tokens")
                    if isinstance(usage.get(key), int) and usage[key] >= 0
                }
            # Settle the reservation even if content validation later rejects the answer.
            completion_tokens = usage.get("completion_tokens") if isinstance(usage, dict) else None
            if budget and type(completion_tokens) is int and completion_tokens >= 0:
                with budget._lock:
                    budget.reserved_tokens += completion_tokens - payload["max_tokens"]
                record["charged_output_tokens"] = completion_tokens
            else:
                record["charged_output_tokens"] = payload["max_tokens"]
            content = self._content(data)
            if validator is not None:
                try:
                    validator(content)
                except (ValueError, KeyError, TypeError, IndexError) as error:
                    record["status"] = "invalid_response"
                    if budget:
                        with budget._lock:
                            budget.incomplete = True
                    raise LLMResponseError("invalid_response") from error

            record["status"] = "completed"
            if cached and payload["max_tokens"] == self.config.llm_max_output_tokens:
                cached.parent.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=cached.parent, delete=False) as temp:
                    json.dump(data, temp)
                    temporary = Path(temp.name)
                temporary.replace(cached)
            return content
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, IndexError, RuntimeError) as error:
            if record["status"] not in {"budget_exhausted", "invalid_response"}:
                record["status"] = "timeout" if isinstance(error, subprocess.TimeoutExpired) else "failed"
            record["error_code"] = error.code if isinstance(error, LLMResponseError) else type(error).__name__
            if budget:
                with budget._lock:
                    budget.incomplete = True
            raise RuntimeError(f"LLM request {record['status']} ({record['error_code']}); no complete response available") from error
        finally:
            record["elapsed_seconds"] = round(time.monotonic() - started, 3)
            print(
                f"SentinelPR LLM [{self.stage}]: {record['status']} after {record['elapsed_seconds']}s; usage={record['usage']}; error={record.get('error_code', 'none')}",
                flush=True,
            )

    def complete_json(
        self,
        messages: List[Dict[str, str]],
        schema: type[T],
        *,
        max_chars: int = 16000,
        validator: Optional[Callable[[T], None]] = None,
        cache_scope: Optional[dict[str, str]] = None,
    ) -> T:
        """Complete a JSON-mode request, validate Pydantic schema and domain citations before caching."""
        parsed: dict[str, T] = {}

        def _validate(raw: str) -> None:
            if len(raw) > max_chars:
                raise ValueError("LLM response exceeds character budget")
            model_obj = schema.model_validate_json(raw)
            if validator is not None:
                validator(model_obj)
            parsed["result"] = model_obj

        raw = self.complete(messages, json_mode=True, validator=_validate, cache_scope=cache_scope)
        if "result" in parsed:
            return parsed["result"]
        model_obj = schema.model_validate_json(raw)
        if validator is not None:
            validator(model_obj)
        return model_obj

    @staticmethod
    def _content(data: Any) -> str:
        if not isinstance(data, dict):
            raise LLMResponseError("invalid_response_shape")
        if "transport_error" in data:
            status = data.get("http_status")
            if isinstance(status, int) and 400 <= status <= 599:
                raise LLMResponseError(f"http_{status}")
            error = data["transport_error"]
            safe_errors = {
                "Timeout", "ConnectTimeout", "ReadTimeout",
                "ConnectionError", "SSLError", "HTTPError", "JSONDecodeError",
            }
            raise LLMResponseError(error if isinstance(error, str) and error in safe_errors else "transport_error")
        choice = data["choices"][0]
        if not isinstance(choice, dict):
            raise LLMResponseError("invalid_response_shape")
        reason = choice.get("finish_reason")
        if reason != "stop":
            code = (
                f"finish_{reason}"
                if reason in ("length", "content_filter", "tool_calls", "function_call")
                else "unsupported_finish_reason"
            )
            raise LLMResponseError(code)
        content = choice["message"]["content"]
        if not isinstance(content, str) or not content.strip():
            raise LLMResponseError("empty_response")
        return content

    def _cache_path(
        self,
        endpoint: str,
        payload: Dict[str, Any],
        cache_scope: Optional[dict[str, str]] = None,
    ) -> Optional[Path]:
        if not self.config.llm_cache_dir:
            return None
        budget = active_budget.get()
        policy = self.config.model_dump(exclude={"api_key", "llm_cache_dir"})
        scope_value: Any = {"excerpt_hashes": cache_scope} if cache_scope is not None else (budget.snapshot if budget else "")
        key = hashlib.sha256(
            json.dumps(
                [endpoint, payload, reviewer_implementation_hash(), policy, scope_value],
                sort_keys=True,
            ).encode()
        ).hexdigest()
        return Path(self.config.llm_cache_dir) / (key + ".json")


LLMGateway = LLMClient


def get_llm_client(
    tier: str = "fast",
    stage: str = "model",
    config: Optional[SentinelConfig] = None,
    transport: Optional[LLMTransport] = None,
) -> LLMClient:
    """Helper to get either fast or frontier model gateway."""
    active_config = get_active_config(config)
    model = active_config.frontier_model if tier == "frontier" else active_config.fast_model
    return LLMClient(model=model, stage=stage, config=active_config, transport=transport)
