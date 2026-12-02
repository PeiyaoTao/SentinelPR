"""Tests for semantic file bundling, prefix caching & repo conventions, semantic discovery, depth profiles, and delta scope."""
import json
import subprocess

import pytest

from sentinel.agents.critic import critic_agent_node
from sentinel.agents.discovery import (
    DiscoveryBatch,
    DiscoveryCandidate,
    DiscoveryCitation,
    _map_discovered_findings,
    _validate_discovery_batch,
)
from sentinel.config import SentinelConfig
from sentinel.conventions import (
    RepoConventions,
    _parse_path_rules,
    build_prefix_cached_system,
    load_repo_conventions,
    select_rule_templates,
)
from sentinel.graph import review_pr
from sentinel.llm import ReplayTransport
from sentinel.llm_budget import resolve_review_profile
from sentinel.quality.index import RepositoryIndex
from sentinel.runtime import review_runtime
from sentinel.snapshot import load_delta_files
from sentinel.state import EvidenceSource, Finding, FindingCategory, ProofStatus, Severity, TrustZone


def test_semantic_bundles_cluster_coupled_files_and_chunk_oversized_components():
    files = {
        "api.py": "from service import process\ndef endpoint(): return process()\n",
        "service.py": "def process(): return 1\n",
        "tests/test_service.py": "from service import process\ndef test_p(): assert process() == 1\n",
        "standalone.py": "def helper(): return 2\n",
    }
    index = RepositoryIndex(files)
    bundles = index.build_semantic_bundles(list(files), max_bundle_files=4)
    assert bundles == [["api.py", "service.py", "tests/test_service.py"], ["standalone.py"]]

    chunked = index.build_semantic_bundles(list(files), max_bundle_files=2)
    assert all(len(b) <= 2 for b in chunked)
    assert sorted(p for b in chunked for p in b) == sorted(files)


def test_cross_file_critic_batching_merges_coupled_findings():
    files = {
        "api.py": "from service import process\ndef endpoint():\n    x = 1\n    return process()\n",
        "service.py": "def process():\n    y = 2\n    return y\n",
        "unrelated.py": "def other():\n    z = 3\n    return z\n",
    }
    findings = [
        Finding(
            id="f-api",
            rule_id="anti_bloat.x",
            category=FindingCategory.ANTI_BLOAT,
            severity=Severity.SUGGESTION,
            file_path="api.py",
            start_line=3,
            end_line=3,
            title="A",
            explanation="A",
            evidence_source=EvidenceSource.STATIC_AST,
            proof_status=ProofStatus.STATIC_VERIFIED,
        ),
        Finding(
            id="f-svc",
            rule_id="anti_bloat.y",
            category=FindingCategory.ANTI_BLOAT,
            severity=Severity.SUGGESTION,
            file_path="service.py",
            start_line=2,
            end_line=2,
            title="B",
            explanation="B",
            evidence_source=EvidenceSource.STATIC_AST,
            proof_status=ProofStatus.STATIC_VERIFIED,
        ),
        Finding(
            id="f-unrel",
            rule_id="anti_bloat.z",
            category=FindingCategory.ANTI_BLOAT,
            severity=Severity.SUGGESTION,
            file_path="unrelated.py",
            start_line=2,
            end_line=2,
            title="C",
            explanation="C",
            evidence_source=EvidenceSource.STATIC_AST,
            proof_status=ProofStatus.STATIC_VERIFIED,
        ),
    ]
    bundled_reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "content": json.dumps({
                    "decisions": [
                        {"finding_id": "f-api", "decision": "ACCEPT", "reason": "ok", "evidence": [{"file_path": "api.py", "line": 3}]},
                        {"finding_id": "f-svc", "decision": "REJECT", "reason": "ok", "evidence": [{"file_path": "service.py", "line": 2}]},
                    ]
                })
            },
        }]
    }
    single_reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "content": json.dumps({"decision": "ACCEPT", "reason": "ok", "evidence": [{"file_path": "unrelated.py", "line": 2}]})
            },
        }]
    }
    cfg = SentinelConfig(provider="ollama", llm_max_concurrency=1)
    transport = ReplayTransport([bundled_reply, single_reply])
    with review_runtime(cfg, transport=transport):
        res = critic_agent_node({"candidate_findings": findings, "head_files": files})

    assert len(transport.requests) == 2
    assert [f.id for f in res["verified_findings"]] == ["f-api", "f-unrel"]


def test_repo_conventions_and_prefix_system_keep_user_json_clean():
    head_files = {
        "AGENTS.md": "Always validate tenant_id in billing endpoints.",
        ".sentinel/path_rules.json": json.dumps([{"glob": "billing/*", "guidance": "Require integer cents, never floats."}]),
    }
    conventions = load_repo_conventions(head_files)
    assert isinstance(conventions, RepoConventions)
    assert "tenant_id" in conventions.instructions_text
    rules = select_rule_templates(["billing/charge.py"], {TrustZone.PERIMETER}, conventions)
    assert "PERIMETER" in rules
    assert "integer cents" in rules

    prompt = build_prefix_cached_system("BASE SYSTEM PROMPT", conventions, rules)
    assert prompt.startswith("BASE SYSTEM PROMPT")
    assert prompt.index("BASE SYSTEM PROMPT") < prompt.index("AGENTS.md") < prompt.index("Scoped rule focus")


def test_semantic_discovery_respects_evidence_ceiling_and_filters_low_confidence():
    diff = (
        "diff --git a/domain/paginator.py b/domain/paginator.py\n"
        "--- a/domain/paginator.py\n"
        "+++ b/domain/paginator.py\n"
        "@@ -1,4 +1,4 @@\n"
        " def last_item(items: list[str]) -> str:\n"
        "     if not items:\n"
        "         return ''\n"
        "+    return items[len(items)]\n"
    )
    head_files = {
        "domain/paginator.py": "def last_item(items: list[str]) -> str:\n    if not items:\n        return ''\n    return items[len(items)]\n",
        "AGENTS.md": "Never index items[len(items)].",
    }
    discovery_reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "content": json.dumps({
                    "findings": [
                        {
                            "file_path": "domain/paginator.py",
                            "start_line": 4,
                            "end_line": 4,
                            "category": "LOGIC",
                            "severity": "CRITICAL",
                            "title": "Off-by-one IndexError",
                            "explanation": "items[len(items)] raises IndexError.",
                            "suggested_fix": "Use items[-1].",
                            "confidence": "high",
                            "evidence": [{"file_path": "domain/paginator.py", "line": 4}],
                        },
                        {
                            "file_path": "domain/paginator.py",
                            "start_line": 2,
                            "end_line": 2,
                            "category": "LOGIC",
                            "severity": "LOW",
                            "title": "Low-confidence nit",
                            "explanation": "Should be ignored.",
                            "suggested_fix": "None",
                            "confidence": "low",
                            "evidence": [{"file_path": "domain/paginator.py", "line": 2}],
                        },
                    ]
                })
            },
        }]
    }
    critic_reply = {
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps({"decision": "ACCEPT", "reason": "Guaranteed IndexError.", "evidence": [{"file_path": "domain/paginator.py", "line": 4}]})},
        }]
    }
    cfg = SentinelConfig(
        provider="ollama",
        review_profile="standard",
        llm_discovery_enabled=True,
        llm_quality_enabled=False,
        llm_max_concurrency=1,
    )
    transport = ReplayTransport([discovery_reply, critic_reply])
    res = review_pr(diff=diff, head_files=head_files, config=cfg, transport=transport)

    assert len(transport.requests) == 2
    assert "Never index items[len(items)]" in transport.requests[0]["payload"]["messages"][0]["content"]
    assert len(res["verified_findings"]) == 1
    finding = res["verified_findings"][0]
    assert finding.rule_id == "semantic.logic"
    # Evidence Ceiling: untested semantic discovery hypotheses are downgraded from CRITICAL to MEDIUM
    assert finding.hypothesis is True
    assert finding.proof_status == ProofStatus.UNTESTED
    assert finding.severity == Severity.MEDIUM
    assert "discovery" in [e["node"] for e in res["trace"]]


def test_review_profile_resolution_and_quick_skips_discovery():
    cfg = SentinelConfig(provider="ollama", review_profile="auto", llm_discovery_enabled=True, llm_quality_enabled=False)
    assert resolve_review_profile(cfg, total_churn_lines=10, changed_py_files=1, has_perimeter=False) == "quick"
    assert resolve_review_profile(cfg, total_churn_lines=10, changed_py_files=1, has_perimeter=True) == "standard"
    assert resolve_review_profile(cfg, total_churn_lines=600, changed_py_files=4, has_perimeter=False) == "deep"

    tiny_diff = (
        "diff --git a/domain/math_ops.py b/domain/math_ops.py\n"
        "--- a/domain/math_ops.py\n"
        "+++ b/domain/math_ops.py\n"
        "@@ -1,2 +1,3 @@\n def add(a: int, b: int) -> int:\n+    val = a + b\n     return val\n"
    )
    transport = ReplayTransport([])
    res = review_pr(diff=tiny_diff, head_files={"domain/math_ops.py": "def add(a: int, b: int) -> int:\n    val = a + b\n    return val\n"}, config=cfg, transport=transport)
    assert res["review_profile"] == "quick"
    assert transport.requests == []
    assert "discovery" not in [e["node"] for e in res["trace"]]


def test_delta_files_and_expand_delta_scope(tmp_path):
    def git(*args):
        return subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True, text=True).stdout.strip()

    git("init")
    git("config", "user.email", "t@example.invalid")
    git("config", "user.name", "Test")
    (tmp_path / "svc.py").write_text("def work(): return 1\n")
    (tmp_path / "other.py").write_text("def other(): return 2\n")
    git("add", ".")
    git("commit", "-m", "c1")
    c1 = git("rev-parse", "HEAD")
    (tmp_path / "svc.py").write_text("def work(): return 2\n")
    git("commit", "-am", "c2")
    c2 = git("rev-parse", "HEAD")

    assert load_delta_files(tmp_path, c1, c2) == ["svc.py"]
    assert load_delta_files(tmp_path, "0" * 40, c2) == []

    idx = RepositoryIndex({
        "api.py": "from svc import work\ndef h(): return work()\n",
        "svc.py": "def work(): return 2\n",
        "unrelated.py": "def u(): return 3\n",
    })
    scoped = idx.expand_delta_scope(["svc.py"], ["api.py", "svc.py", "unrelated.py"])
    assert scoped == ["api.py", "svc.py"]


def test_parse_path_rules_handles_malformed_and_partial_entries():
    assert _parse_path_rules(None) == ()
    assert _parse_path_rules("{bad json") == ()
    assert _parse_path_rules('{"glob": "a/*"}') == ()
    raw = json.dumps([
        "not-a-dict",
        {"glob": "", "guidance": "missing glob"},
        {"glob": "api/*", "guidance": "   "},
        {"glob": " billing/* ", "guidance": " Check integer cents "},
    ])
    parsed = _parse_path_rules(raw)
    assert len(parsed) == 1
    assert parsed[0].pattern == "billing/*"
    assert parsed[0].guidance == "Check integer cents"


def test_discovery_validation_and_mapping_fail_closed():
    excerpts = [{"file_path": "a.py", "start_line": 1, "end_line": 4, "source": "x = 1\ny = 2\n"}]
    bad_range = DiscoveryBatch(
        findings=[
            DiscoveryCandidate(
                file_path="a.py",
                start_line=3,
                end_line=2,
                category="LOGIC",
                severity="HIGH",
                title="Bad range",
                explanation="Inverted lines",
                suggested_fix="Fix",
                confidence="high",
                evidence=[DiscoveryCitation(file_path="a.py", line=2)],
            )
        ]
    )
    with pytest.raises(ValueError, match="line range"):
        _validate_discovery_batch(bad_range, excerpts)

    bad_citation = DiscoveryBatch(
        findings=[
            DiscoveryCandidate(
                file_path="a.py",
                start_line=1,
                end_line=2,
                category="LOGIC",
                severity="HIGH",
                title="Missing line",
                explanation="Out of bounds citation",
                suggested_fix="Fix",
                confidence="high",
                evidence=[DiscoveryCitation(file_path="a.py", line=99)],
            )
        ]
    )
    with pytest.raises(ValueError, match="unavailable source"):
        _validate_discovery_batch(bad_citation, excerpts)

    mixed = DiscoveryBatch(
        findings=[
            DiscoveryCandidate(
                file_path="outside.py",
                start_line=1,
                end_line=1,
                category="LOGIC",
                severity="HIGH",
                title="Out of bundle",
                explanation="Ignored",
                suggested_fix="Fix",
                confidence="high",
                evidence=[DiscoveryCitation(file_path="a.py", line=1)],
            ),
            DiscoveryCandidate(
                file_path="a.py",
                start_line=2,
                end_line=2,
                category="SECURITY",
                severity="CRITICAL",
                title="Valid item",
                explanation="Kept",
                suggested_fix="Fix",
                confidence="medium",
                evidence=[DiscoveryCitation(file_path="a.py", line=2)],
            ),
        ]
    )
    mapped = _map_discovered_findings(mixed, {"a.py"}, [], {TrustZone.PERIMETER}, excerpts)
    assert len(mapped) == 1
    assert mapped[0].title == "Valid item"
    assert mapped[0].hypothesis is True


def test_semantic_bundles_cover_test_suffix_and_dependency_only_edges():
    files = {
        "models.py": "VALUE = 1\n",
        "handler.py": "import models\nX = models.VALUE\n",
        "handler_test.py": "def test_handler(): assert True\n",
        "lonely.py": "Y = 2\n",
    }
    index = RepositoryIndex(files)
    bundles = index.build_semantic_bundles(["handler.py", "models.py", "handler_test.py", "lonely.py"], max_bundle_files=4)
    assert bundles == [["handler.py", "models.py", "handler_test.py"], ["lonely.py"]]


def test_discovery_bounds_oversized_hunks_and_surfaces_timeout_limitation():
    huge_line = "+" + "x = 1; " * 200
    huge_hunk = "\n".join(huge_line for _ in range(40))
    huge_diff = (
        "diff --git a/big.py b/big.py\n"
        "--- /dev/null\n"
        "+++ b/big.py\n"
        f"@@ -0,0 +1,40 @@\n{huge_hunk}\n"
    )
    head = {"big.py": "\n".join("def f(): return 1" for _ in range(40)) + "\n"}

    transport = ReplayTransport([])
    cfg = SentinelConfig(
        provider="ollama",
        review_profile="standard",
        llm_discovery_enabled=True,
        llm_critic_enabled=True,
        llm_quality_enabled=False,
        llm_discovery_context_chars=4000,
    )
    res = review_pr(diff=huge_diff, head_files=head, config=cfg, transport=transport)
    assert len(transport.requests) == 1
    user_msg = json.loads(transport.requests[0]["payload"]["messages"][1]["content"])
    hunk_text = user_msg["diff_hunks"][0]["content"]
    assert len(hunk_text) <= 2020 and "[truncated]" in hunk_text
    assert any("Semantic discovery could not inspect 1/1 bundle(s)" in note for note in res["critic_limitations"])
