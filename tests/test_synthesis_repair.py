"""Bounded LLM test synthesis and sanitized traceback repair verification."""
import json

import sentinel.agents.test_synthesizer as test_synthesizer_mod
from sentinel.config import SentinelConfig
from sentinel.container import ContainerResult, FakeContainerRunner
from sentinel.llm import ReplayTransport
from sentinel.runtime import review_runtime
from sentinel.state import EvidenceSource, Finding, FindingCategory, ProofStatus, Severity


def _logic_finding() -> Finding:
    return Finding(
        id="LOGIC-1",
        category=FindingCategory.LOGIC,
        severity=Severity.CRITICAL,
        file_path="loop.py",
        start_line=1,
        end_line=3,
        title="Unbounded Infinite Loop",
        explanation="While loop lacks termination.",
    )


def _wrap(script: str, rationale: str = "Reproduce bug") -> dict:
    return {
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps({"script": script, "rationale": rationale})},
        }]
    }


def test_bounded_llm_synthesis_repairs_setup_error_and_reproduces():
    cfg = SentinelConfig(provider="ollama", max_test_repair_attempts=2)
    bad_script = "def test_repro():\n    assert missing_fn() == 1\n"
    fixed_script = "def test_repro():\n    assert False, 'reproduced'\n"
    transport = ReplayTransport([_wrap(bad_script), _wrap(fixed_script)])
    runner = FakeContainerRunner(
        lambda **kw: (
            ContainerResult(returncode=1, stdout=b"NameError: name 'missing_fn' is not defined\n")
            if "missing_fn" in kw["files"]["test_repro.py"].decode()
            else ContainerResult(returncode=1, stdout=b"FAILED test_repro.py::test_repro - AssertionError: reproduced\n")
        )
    )
    finding = _logic_finding()
    state = {
        "candidate_findings": [finding],
        "head_files": {"loop.py": "def run():\n    while True:\n        pass\n"},
        "sandbox_runner": runner,
    }
    with review_runtime(cfg, transport=transport):
        out = test_synthesizer_mod.test_synthesis_node(state)

    assert len(transport.requests) == 2
    assert len(runner.calls) == 2
    assert finding.proof_status == ProofStatus.REPRODUCED_DYNAMICALLY
    assert finding.evidence_source == EvidenceSource.DYNAMIC_SANDBOX
    assert out["repro_tests"][finding.id] == fixed_script


def test_repair_exhaustion_stays_execution_failed():
    cfg = SentinelConfig(provider="ollama", max_test_repair_attempts=1)
    bad_script = "def test_repro():\n    import missing_pkg\n"
    transport = ReplayTransport([_wrap(bad_script), _wrap(bad_script)])
    runner = FakeContainerRunner(
        lambda **kw: ContainerResult(returncode=2, stdout=b"ModuleNotFoundError: No module named 'missing_pkg'\n")
    )
    finding = _logic_finding()
    state = {
        "candidate_findings": [finding],
        "head_files": {"loop.py": "def run():\n    while True:\n        pass\n"},
        "sandbox_runner": runner,
    }
    with review_runtime(cfg, transport=transport):
        test_synthesizer_mod.test_synthesis_node(state)

    assert len(runner.calls) == 2  # 1 initial + 1 repair attempt
    assert finding.proof_status == ProofStatus.EXECUTION_FAILED


def test_polyglot_llm_synthesis_and_treesitter_validation_go():
    cfg = SentinelConfig(provider="ollama", max_test_repair_attempts=1)
    go_script = 'package repro\nimport "testing"\nfunc TestBug(t *testing.T) { t.Fatal("bug") }\n'
    transport = ReplayTransport([_wrap(go_script, "Reproduce Go bug")])
    runner = FakeContainerRunner(
        lambda **kw: ContainerResult(returncode=1, stdout=b"--- FAIL: TestBug (0.00s)\nFAIL\n")
    )
    finding = Finding(
        id="LOGIC-GO-SYN",
        category=FindingCategory.LOGIC,
        severity=Severity.HIGH,
        file_path="pkg/calc.go",
        start_line=1,
        end_line=3,
        title="Integer Overflow",
        explanation="Overflow on sum.",
    )
    state = {
        "candidate_findings": [finding],
        "head_files": {"pkg/calc.go": "package calc\nfunc Sum(a, b int) int { return a + b }\n"},
        "sandbox_runner": runner,
    }
    with review_runtime(cfg, transport=transport):
        out = test_synthesizer_mod.test_synthesis_node(state)

    assert len(transport.requests) == 1
    assert runner.calls[0]["image"] == "sentinel-checks-go:local"
    assert finding.proof_status == ProofStatus.REPRODUCED_DYNAMICALLY
    assert finding.evidence_source == EvidenceSource.DYNAMIC_SANDBOX
    assert out["repro_tests"][finding.id] == go_script
