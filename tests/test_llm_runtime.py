"""Transport limits, conservative accounting, exact-response reuse and disclosure."""
import json
import subprocess
import sys
import time
from pydantic import BaseModel, ConfigDict
import pytest
from sentinel.config import SentinelConfig, load_config_from_env
from sentinel.llm import LLMClient, RecordingTransport, ReplayTransport, SubprocessHTTPTransport
from sentinel.llm_budget import ReviewBudget, active_budget, bounded_review, set_review_snapshot
from sentinel.runtime import review_runtime
from sentinel.state import ConsolidatedReport, ReviewOutcome


def response(content='{"ok": true}', reason="stop"):
    return {
        "choices": [{"finish_reason": reason, "message": {"content": content}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
    }


def make_config(**overrides) -> SentinelConfig:
    base = {
        "provider": "ollama",
        "base_url": "http://localhost:11434/v1",
        "llm_cache_dir": "",
        "llm_review_seconds": 10.0,
        "llm_max_output_tokens": 100,
        "llm_review_output_tokens": 100,
    }
    base.update(overrides)
    return SentinelConfig(**base)


@pytest.fixture
def runtime_budget():
    cfg = make_config()
    with review_runtime(cfg) as rt:
        yield rt


def client(transport=None, config=None, stage="critic"):
    return LLMClient(
        provider="ollama",
        base_url="http://localhost:11434/v1",
        stage=stage,
        config=config,
        transport=transport,
    )


def test_shared_output_budget_prevents_additional_transport(runtime_budget):
    no_usage = response()
    no_usage.pop("usage")
    transport = ReplayTransport([no_usage])
    gw = client(transport=transport)
    assert gw.complete([]) == '{"ok": true}'
    with pytest.raises(RuntimeError, match="budget_exhausted"):
        gw.complete([])
    assert len(transport.requests) == 1
    assert transport.requests[0]["payload"]["max_tokens"] == 100
    assert runtime_budget.budget.incomplete
    assert runtime_budget.budget.calls[0]["usage"] is None
    assert runtime_budget.budget.calls[0]["stage"] == "critic"


def test_real_process_keepalive_cannot_extend_deadline(monkeypatch):
    cfg = make_config(llm_timeout_seconds=0.2)
    real_run = subprocess.run

    def keepalive(*args, **kwargs):
        return real_run(
            [sys.executable, "-c", "import time; [(print(' ', flush=True), time.sleep(.02)) for _ in range(500)]"],
            capture_output=True,
            text=True,
            timeout=kwargs["timeout"],
        )

    monkeypatch.setattr("sentinel.llm.subprocess.run", keepalive)
    started = time.monotonic()
    with review_runtime(cfg) as rt:
        with pytest.raises(RuntimeError, match="timeout"):
            client(config=cfg, transport=SubprocessHTTPTransport()).complete([])
        assert time.monotonic() - started < 5
        assert rt.budget.calls[0]["status"] == "timeout"
        assert rt.budget.incomplete


@pytest.mark.parametrize("reason", ["length", "content_filter", None])
def test_truncated_or_filtered_output_not_accepted(runtime_budget, reason):
    transport = ReplayTransport([response(reason=reason)])
    with pytest.raises(RuntimeError):
        client(transport=transport).complete([])
    assert runtime_budget.budget.incomplete


def test_cache_reuses_exact_prompt_but_changed_context_calls_provider(tmp_path):
    cfg = make_config(llm_cache_dir=str(tmp_path), llm_review_output_tokens=1000)
    transport = ReplayTransport([response(), response(), response()])
    with review_runtime(cfg, transport=transport) as rt:
        model = client(config=cfg, transport=transport)
        prompt = [{"role": "user", "content": "def old(): pass"}]
        model.complete(prompt)
        model.complete(prompt)
        model.complete([{"role": "user", "content": "def new(): pass"}])
        assert len(transport.requests) == 2
        assert [c["status"] for c in rt.budget.calls] == ["completed", "cached", "completed"]
        model.model = "different-model"
        model.complete(prompt)
        assert len(transport.requests) == 3
        assert "Authorization" not in "".join(p.read_text() for p in tmp_path.iterdir())


def test_expired_review_stops_before_transport(runtime_budget):
    runtime_budget.budget.started -= 20
    transport = ReplayTransport([])
    with pytest.raises(RuntimeError, match="budget_exhausted"):
        client(transport=transport).complete([])
    assert transport.requests == []


def test_partial_model_work_never_becomes_clean_and_budget_resets():
    @bounded_review
    def review():
        budget = active_budget.get()
        assert budget.calls == []
        budget.incomplete = True
        budget.calls.append({"status": "timeout"})
        return {"consolidated_report": ConsolidatedReport(summary_markdown="# Review", sarif_json={"runs": [{}]})}

    for _ in range(2):
        result = review()
        assert result["review_outcome"] == ReviewOutcome.INCOMPLETE_REVIEW
        assert "contextual coverage is incomplete" in result["consolidated_report"].summary_markdown
    assert active_budget.get() is None


def test_invalid_environment_budget_fails_fast(monkeypatch):
    monkeypatch.setenv("SENTINEL_LLM_REVIEW_SECONDS", "0")
    with pytest.raises(ValueError):
        load_config_from_env()


def test_invalid_contextual_answer_never_writes_cache(tmp_path):
    class _Schema(BaseModel):
        model_config = ConfigDict(extra="forbid")
        ok: bool

    cfg = make_config(llm_cache_dir=str(tmp_path))
    transport = ReplayTransport([response(content='{"bad": 1}')])
    with review_runtime(cfg, transport=transport) as rt:
        with pytest.raises(RuntimeError, match="invalid_response"):
            client(config=cfg, transport=transport).complete_json([], _Schema)
        assert list(tmp_path.iterdir()) == []
        assert rt.budget.incomplete and rt.budget.calls[0]["status"] == "invalid_response"


def test_supplied_snapshot_change_invalidates_cache(tmp_path):
    cfg = make_config(llm_cache_dir=str(tmp_path), llm_review_output_tokens=1000)
    transport = ReplayTransport([response(), response()])
    with review_runtime(cfg, transport=transport):
        set_review_snapshot({"caller.py": "old"})
        client(config=cfg, transport=transport).complete([])
        set_review_snapshot({"caller.py": "new"})
        client(config=cfg, transport=transport).complete([])
        assert len(transport.requests) == 2


def test_truncated_response_keeps_usage_and_safe_reason(runtime_budget, capsys):
    transport = ReplayTransport([response(content="private source", reason="length")])
    with pytest.raises(RuntimeError, match="finish_length"):
        client(transport=transport).complete([])
    assert runtime_budget.budget.calls[0]["usage"]["total_tokens"] == 120
    assert runtime_budget.budget.calls[0]["error_code"] == "finish_length"
    output = capsys.readouterr().out
    assert "finish_length" in output
    assert "private source" not in output


@pytest.mark.parametrize("data,code", [
    ({"transport_error": "HTTPError", "http_status": 429}, "http_429"),
    ({"transport_error": "ReadTimeout"}, "ReadTimeout"),
    ({"transport_error": "private provider body"}, "transport_error"),
    ([], "invalid_response_shape"),
])
def test_safe_transport_failure_codes(runtime_budget, capsys, data, code):
    transport = ReplayTransport([data])
    with pytest.raises(RuntimeError, match=code):
        client(transport=transport).complete([])
    assert runtime_budget.budget.calls[0]["error_code"] == code
    assert "private provider body" not in capsys.readouterr().out


def test_worker_preserves_http_status_without_body(monkeypatch, capsys):
    import io
    import requests
    from sentinel import llm_transport
    resp = requests.Response()
    resp.status_code = 429
    resp._content = b"private provider body"

    def post(*args, **kwargs):
        raise requests.HTTPError("sensitive URL", response=resp)

    monkeypatch.setattr(llm_transport.requests, "post", post)
    monkeypatch.setattr(llm_transport.sys, "stdin", io.StringIO(json.dumps({"endpoint": "unused", "payload": {}, "headers": {}, "timeout": 1})))
    llm_transport.main()
    assert json.loads(capsys.readouterr().out) == {"transport_error": "HTTPError", "http_status": 429}


def test_unused_output_reservation_available_to_quality(runtime_budget):
    transport = ReplayTransport([response(), response()])
    client(transport=transport).complete([])
    assert runtime_budget.budget.reserved_tokens == 20
    quality = client(transport=transport, stage="quality")
    quality.complete([])
    assert [r["payload"]["max_tokens"] for r in transport.requests] == [100, 80]
    assert runtime_budget.budget.reserved_tokens == 40
    assert not runtime_budget.budget.incomplete


@pytest.mark.parametrize("usage,charged", [
    ({"completion_tokens": 20}, 20),
    ({"completion_tokens": 150}, 150),
    ({"completion_tokens": -1}, 100),
    ({"completion_tokens": True}, 100),
    ({"completion_tokens": "20"}, 100),
    ({}, 100),
])
def test_failed_content_settles_only_reliable_usage(runtime_budget, usage, charged):
    data = response(reason="length")
    data["usage"] = usage
    transport = ReplayTransport([data])
    with pytest.raises(RuntimeError, match="finish_length"):
        client(transport=transport).complete([])
    assert runtime_budget.budget.reserved_tokens == charged
    assert runtime_budget.budget.incomplete


def test_recording_and_cassette_replay_roundtrip(tmp_path):
    inner = ReplayTransport([response('{"summary":"ok","advice":[]}')])
    recorder = RecordingTransport(inner)
    cassette = tmp_path / "cassette.json"
    cfg = make_config()
    with review_runtime(cfg, transport=recorder):
        assert client(config=cfg).complete([]) == '{"summary":"ok","advice":[]}'
    recorder.save_cassette(cassette)
    replayer = ReplayTransport.from_cassette(cassette)
    with review_runtime(cfg, transport=replayer):
        assert client(config=cfg).complete([]) == '{"summary":"ok","advice":[]}'
