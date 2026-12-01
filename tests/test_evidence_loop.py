"""Single-stage bounded evidence-gathering micro-loop tests for critic and contextual quality."""
import json

from sentinel.agents.critic import critic_agent_node
from sentinel.config import SentinelConfig
from sentinel.llm import ReplayTransport
from sentinel.quality.contextual import assess_group
from sentinel.quality.index import RepositoryIndex
from sentinel.quality.models import Evidence, QualityFinding, SourceLocation
from sentinel.runtime import review_runtime
from sentinel.state import Finding, FindingCategory, Severity


def test_critic_bounded_evidence_loop_fetches_caller_within_cap():
    files = {
        "core.py": "counter = 0\ndef tick():\n    global counter\n    counter += 1\n",
        "lock_guard.py": "def run_under_lock():\n    return True\n",
    }
    finding = Finding(
        id="LOGIC-1",
        rule_id="logic.global-mutation",
        category=FindingCategory.LOGIC,
        severity=Severity.HIGH,
        file_path="core.py",
        start_line=4,
        end_line=4,
        title="Global mutation needs concurrency context",
        explanation="Global counter mutation.",
        hypothesis=True,
    )
    first_reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps({
                "decision": "ACCEPT",
                "reason": "Need lock_guard definition to confirm synchronization.",
                "evidence": [{"file_path": "core.py", "line": 4}],
                "evidence_requests": [{"action": "fetch_symbol_def", "target": "run_under_lock"}],
            })},
        }]
    }
    second_reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps({
                "decision": "REJECT",
                "reason": "Caller runs sequentially under guard.",
                "evidence": [{"file_path": "core.py", "line": 4}, {"file_path": "lock_guard.py", "line": 1}],
            })},
        }]
    }
    cfg = SentinelConfig(provider="ollama", llm_max_evidence_rounds=1)
    transport = ReplayTransport([first_reply, second_reply])
    with review_runtime(cfg, transport=transport):
        res = critic_agent_node({"candidate_findings": [finding], "head_files": files})
    assert len(transport.requests) == 2
    assert res["verified_findings"] == []
    assert res["critic_audit"][0].decision == "REJECT"


def test_contextual_quality_evidence_loop_respects_hard_round_cap():
    files = {
        "subject.py": "def deliver(client, items):\n    for item in items:\n        client.send(item)\n",
        "client.py": "class Client:\n    def send(self, item):\n        return item\n",
    }
    index = RepositoryIndex(files)
    loc = SourceLocation(file_path="subject.py", start_line=1, end_line=3)
    qf = QualityFinding(
        rule_id="performance.repeated-call",
        category="performance",
        priority="medium",
        title="Repeated call",
        explanation="Loop calls client.send.",
        trigger_conditions="Loop",
        recommendation="Check batching.",
        subject="subject.py::deliver",
        fingerprint="fp-1",
        evidence=[Evidence(kind="pattern", description="Loop call", location=loc, source_hash=index.hashes["subject.py"])],
        verification_status="hypothesis",
        confidence="medium",
    )
    looping_reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps({
                "disposition": "inconclusive",
                "rationale": "Need client.py definition.",
                "recommendation": "",
                "impact": "medium",
                "impact_reason": "Unknown batch contract.",
                "benefit": "low",
                "benefit_reason": "Uncertain.",
                "confidence": "low",
                "evidence": [{"file_path": "subject.py", "line": 1}],
                "evidence_requests": [{"action": "fetch_symbol_def", "target": "Client.send"}],
            })},
        }]
    }
    final_reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps({
                "disposition": "keep",
                "rationale": "Client.send handles single items directly.",
                "recommendation": "",
                "impact": "low",
                "impact_reason": "No batch API exists.",
                "benefit": "low",
                "benefit_reason": "Keep current loop.",
                "confidence": "high",
                "evidence": [{"file_path": "subject.py", "line": 1}, {"file_path": "client.py", "line": 2}],
                "evidence_requests": [{"action": "fetch_symbol_def", "target": "Client"}],
            })},
        }]
    }
    cfg = SentinelConfig(provider="ollama", llm_max_evidence_rounds=1)
    transport = ReplayTransport([looping_reply, final_reply])
    with review_runtime(cfg, transport=transport):
        item, called = assess_group([qf], index, cfg)
    assert called and item.status == "reviewed"
    assert len(transport.requests) == 2
    assert item.decision is not None and item.decision.disposition == "keep"
