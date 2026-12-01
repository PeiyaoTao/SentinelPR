"""Tests for LLM batching, bounded concurrency, model tier routing, stage budget isolation, and excerpt caching."""
import json
import threading
import time

from sentinel.agents.critic import critic_agent_node
from sentinel.config import SentinelConfig
from sentinel.llm import LLMClient, ReplayTransport
from sentinel.llm_budget import ReviewBudget, adaptive_stage_limits, set_review_snapshot, stage_output_token_cap, stage_time_limit
from sentinel.quality.contextual import assess_group
from sentinel.quality.index import RepositoryIndex
from sentinel.quality.models import Evidence, QualityFinding, SourceLocation
from sentinel.runtime import review_runtime
from sentinel.state import EvidenceSource, Finding, FindingCategory, ProofStatus, Severity, TrustZone


def _finding(fid: str, file_path: str = "core.py", line: int = 2, **updates) -> Finding:
    data = dict(
        id=fid,
        rule_id=f"rule.{fid}",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.SUGGESTION,
        file_path=file_path,
        start_line=line,
        end_line=line,
        title=f"Finding {fid}",
        explanation="Explanation",
        trust_zone=TrustZone.INTERNAL_CORE,
        evidence_source=EvidenceSource.STATIC_AST,
        proof_status=ProofStatus.STATIC_VERIFIED,
    )
    data.update(updates)
    return Finding(**data)


def test_same_file_critic_batching():
    src = "def fn():\n    a = 1\n    b = 2\n    c = 3\n    return a + b + c\n"
    findings = [
        _finding("f1", line=2),
        _finding("f2", line=3),
        _finding("f3", line=4),
    ]
    batch_reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "content": json.dumps({
                    "decisions": [
                        {"finding_id": "f1", "decision": "ACCEPT", "reason": "Keep f1", "evidence": [{"file_path": "core.py", "line": 2}]},
                        {"finding_id": "f2", "decision": "REJECT", "reason": "Drop f2", "evidence": [{"file_path": "core.py", "line": 3}]},
                        {"finding_id": "f3", "decision": "DOWNGRADE", "reason": "Note f3", "evidence": [{"file_path": "core.py", "line": 4}]},
                    ]
                })
            },
        }],
        "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
    }
    cfg = SentinelConfig(provider="ollama", fast_model="fast-m", frontier_model="frontier-m")
    transport = ReplayTransport([batch_reply])
    with review_runtime(cfg, transport=transport):
        res = critic_agent_node({"candidate_findings": findings, "head_files": {"core.py": src}})

    assert len(transport.requests) == 1
    assert [f.id for f in res["verified_findings"]] == ["f1", "f3"]
    assert [a.model_decision for a in res["critic_audit"]] == ["ACCEPT", "REJECT", "DOWNGRADE"]


def test_bounded_concurrency_preserves_order_and_budget():
    files = {f"mod_{i}.py": f"def fn_{i}():\n    return {i}\n" for i in range(4)}
    findings = [_finding(f"id{i}", file_path=f"mod_{i}.py", line=2) for i in range(4)]

    class BarrierTransport:
        def __init__(self):
            self.barrier = threading.Barrier(2)
            self.lock = threading.Lock()
            self.models: list[str] = []

        def send(self, endpoint, headers, payload, timeout):
            with self.lock:
                self.models.append(payload["model"])
            # Proves parallel execution across groups; sequential runs would raise BrokenBarrierError.
            self.barrier.wait(timeout=2.0)
            req = json.loads(payload["messages"][1]["content"])
            fp = req["finding"]["file_path"]
            return {
                "choices": [{
                    "finish_reason": "stop",
                    "message": {"content": json.dumps({"decision": "ACCEPT", "reason": "ok", "evidence": [{"file_path": fp, "line": 2}]})},
                }],
                "usage": {"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
            }

    cfg = SentinelConfig(provider="ollama", llm_max_concurrency=4, fast_model="fast-m", frontier_model="frontier-m")
    transport = BarrierTransport()
    with review_runtime(cfg, transport=transport) as rt:
        res = critic_agent_node({"candidate_findings": findings, "head_files": files})

    assert [f.id for f in res["verified_findings"]] == ["id0", "id1", "id2", "id3"]
    assert len(rt.budget.calls) == 4
    assert rt.budget.reserved_tokens == 100


def test_model_tier_routing_critic_and_quality():
    files = {
        "bloat.py": "def fn():\n    return 1\n",
        "logic.py": "counter = 0\ndef tick():\n    global counter\n    counter += 1\n",
        "sec.py": "def run(cmd):\n    eval(cmd)\n",
    }
    critic_findings = [
        _finding("bloat1", file_path="bloat.py", line=2, category=FindingCategory.ANTI_BLOAT),
        _finding(
            "logic1",
            file_path="logic.py",
            line=4,
            rule_id="logic.global-mutation",
            category=FindingCategory.LOGIC,
            severity=Severity.HIGH,
            proof_status=ProofStatus.UNTESTED,
            hypothesis=True,
        ),
    ]
    cfg = SentinelConfig(provider="ollama", fast_model="fast-model", frontier_model="frontier-model", llm_max_concurrency=1)
    transport = ReplayTransport([
        {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps({"decision": "ACCEPT", "reason": "ok", "evidence": [{"file_path": "logic.py", "line": 4}]})}}]},
        {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps({"decision": "ACCEPT", "reason": "ok", "evidence": [{"file_path": "bloat.py", "line": 2}]})}}]},
    ])
    with review_runtime(cfg, transport=transport):
        critic_res = critic_agent_node({"candidate_findings": critic_findings, "head_files": files})

    assert [r["payload"]["model"] for r in transport.requests] == ["frontier-model", "fast-model"]
    assert all(a.model_status == "reviewed" for a in critic_res["critic_audit"])

    index = RepositoryIndex(files)
    read_qf = QualityFinding(
        rule_id="readability.function-length",
        category="readability",
        priority="low",
        title="Long fn",
        explanation="Function is long.",
        trigger_conditions="lines",
        recommendation="Split.",
        subject="bloat.py::fn",
        fingerprint="fp-read",
        evidence=[Evidence(kind="metric", description="lines", location=SourceLocation(file_path="bloat.py", start_line=1, end_line=2), source_hash=index.hashes["bloat.py"])],
        verification_status="observed",
        confidence="medium",
    )
    sec_qf = QualityFinding(
        rule_id="security.dynamic-eval",
        category="security",
        priority="high",
        title="Dynamic eval",
        explanation="Uses eval.",
        trigger_conditions="eval",
        recommendation="Avoid eval.",
        subject="sec.py::run",
        fingerprint="fp-sec",
        evidence=[Evidence(kind="pattern", description="eval", location=SourceLocation(file_path="sec.py", start_line=1, end_line=2), source_hash=index.hashes["sec.py"])],
        verification_status="hypothesis",
        confidence="high",
    )
    q_transport = ReplayTransport([
        {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps({"disposition": "keep", "rationale": "short", "recommendation": "", "impact": "low", "impact_reason": "none", "benefit": "low", "benefit_reason": "none", "confidence": "high", "evidence": [{"file_path": "bloat.py", "line": 1}]})}}]},
        {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps({"disposition": "keep", "rationale": "ok", "recommendation": "", "impact": "low", "impact_reason": "none", "benefit": "low", "benefit_reason": "none", "confidence": "high", "evidence": [{"file_path": "sec.py", "line": 2}]})}}]},
    ])
    with review_runtime(cfg, transport=q_transport):
        assess_group([read_qf], index, cfg)
        assess_group([sec_qf], index, cfg)

    assert [r["payload"]["model"] for r in q_transport.requests] == ["fast-model", "frontier-model"]


def test_stage_isolated_budget_protects_quality():
    cfg = SentinelConfig(
        provider="ollama",
        llm_review_seconds=120.0,
        llm_timeout_seconds=120.0,
        llm_max_output_tokens=1000,
        llm_review_output_tokens=2500,
        llm_quality_enabled=True,
    )
    # 30% of 2500 = 750 protected floor -> critic sees remaining=700 <= 750 -> 0 cap, quality gets full 700
    assert stage_output_token_cap("critic", cfg, 1000) == 250
    assert stage_output_token_cap("critic", cfg, 700) == 0
    assert stage_output_token_cap("quality", cfg, 700) == 700

    # 30% of 120s = 36s protected floor -> when 90s elapsed (30s left), critic stops, quality still has 30s
    budget = ReviewBudget(started=time.monotonic() - 90.0, review_seconds=120.0)
    assert stage_time_limit("critic", cfg, budget) == 0.0
    assert stage_time_limit("quality", cfg, budget) > 25.0


def test_adaptive_stage_limits_within_hard_ceilings():
    cfg = SentinelConfig(llm_critic_max_findings=8, llm_quality_max_groups=5)
    assert adaptive_stage_limits(cfg, 5) == (8, 5)
    assert adaptive_stage_limits(cfg, 25) == (11, 6)
    assert adaptive_stage_limits(cfg, 200) == (16, 10)

    disabled = cfg.with_overrides(llm_adaptive_budget=False)
    assert adaptive_stage_limits(disabled, 200) == (8, 5)

    zeroed = cfg.with_overrides(llm_critic_max_findings=0, llm_quality_max_groups=0)
    assert adaptive_stage_limits(zeroed, 200) == (0, 0)


def test_excerpt_scoped_incremental_cache(tmp_path):
    cfg = SentinelConfig(
        provider="ollama",
        fast_model="fast-m",
        llm_cache_dir=str(tmp_path),
        llm_review_output_tokens=10000,
        llm_max_output_tokens=1000,
    )
    core_v1 = "def fn():\n    return 1\n"
    core_v2 = "def fn():\n    return 2\n"
    reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps({"decision": "ACCEPT", "reason": "ok", "evidence": [{"file_path": "core.py", "line": 2}]})},
        }]
    }
    transport = ReplayTransport([reply, reply])

    with review_runtime(cfg, transport=transport) as rt:
        set_review_snapshot({"core.py": core_v1, "unrelated.py": "a = 1\n"})
        critic_agent_node({"candidate_findings": [_finding("c1", line=2)], "head_files": {"core.py": core_v1, "unrelated.py": "a = 1\n"}})
        # Modify an unrelated file: core.py excerpt hash is unchanged -> hits cache!
        set_review_snapshot({"core.py": core_v1, "unrelated.py": "a = 2\n"})
        critic_agent_node({"candidate_findings": [_finding("c1", line=2)], "head_files": {"core.py": core_v1, "unrelated.py": "a = 2\n"}})
        assert len(transport.requests) == 1
        assert [c["status"] for c in rt.budget.calls] == ["completed", "cached"]

        # Modify core.py itself -> excerpt hash changes -> cache miss!
        set_review_snapshot({"core.py": core_v2, "unrelated.py": "a = 2\n"})
        critic_agent_node({"candidate_findings": [_finding("c1", line=2)], "head_files": {"core.py": core_v2, "unrelated.py": "a = 2\n"}})
        assert len(transport.requests) == 2
        assert isinstance(LLMClient(stage="critic", config=cfg, transport=transport), LLMClient)
