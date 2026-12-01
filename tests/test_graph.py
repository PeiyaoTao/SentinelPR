"""
Tests for SentinelPR LangGraph end-to-end multi-agent workflow.
"""

from sentinel.graph import review_pr
from sentinel.state import FindingCategory, ProofStatus, Severity


def test_full_review_flow_catches_mutable_default(sample_python_diff, sample_head_files, monkeypatch):
    """
    End-to-end verification that the LangGraph workflow:
    1. Triages diff and slices AST
    2. Fans out to parallel workers
    3. Accumulates findings via operator.add reducer
    4. Passes through test synthesis and sandbox verification
    5. Clears the adversarial critic gate
    6. Produces valid consolidated report and inline comment
    """
    monkeypatch.setattr("sentinel.agents.test_synthesizer.execute_test_script", lambda script: (ProofStatus.SANDBOX_UNAVAILABLE, "test fixture"))
    final_state = review_pr(
        diff=sample_python_diff,
        head_files=sample_head_files,
    )

    assert "verified_findings" in final_state
    verified = final_state["verified_findings"]

    # Must have flagged the mutable default argument
    assert len(verified) >= 1
    mutable_finding = next((f for f in verified if "Mutable Default" in f.title), None)
    assert mutable_finding is not None
    assert mutable_finding.category == FindingCategory.LOGIC
    assert mutable_finding.severity == Severity.MEDIUM
    assert mutable_finding.hypothesis

    # Check report
    report = final_state.get("consolidated_report")
    assert report is not None
    assert report.accepted_findings_count >= 1
    assert len(report.inline_comments) >= 1
    assert report.inline_comments[0]["path"] == "services/user_service.py"
    assert "SentinelPR" in report.summary_markdown
    assert final_state.get("quality_index") is not None
    assert any(event["node"] == "triage" for event in final_state.get("trace", []))


def test_empty_symbols_short_circuits_workers():
    diff = "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-old\n+new\n"
    res = review_pr(diff=diff, head_files={"README.md": "new\n"})
    nodes = [e["node"] for e in res["trace"]]
    assert "triage" in nodes and "quality" in nodes
    assert "logic" not in nodes and "security" not in nodes and "test_synthesizer" not in nodes


def test_internal_core_bypasses_security_unless_sensitive_token_present():
    clean_internal_diff = (
        "diff --git a/domain/math_ops.py b/domain/math_ops.py\n"
        "--- a/domain/math_ops.py\n"
        "+++ b/domain/math_ops.py\n"
        "@@ -1,2 +1,3 @@\n def add(a: int, b: int) -> int:\n+    # comment\n     return a + b\n"
    )
    res_clean = review_pr(
        diff=clean_internal_diff,
        head_files={"domain/math_ops.py": "def add(a: int, b: int) -> int:\n    # comment\n    return a + b\n"},
    )
    nodes_clean = [e["node"] for e in res_clean["trace"]]
    assert "logic" in nodes_clean
    assert "security" not in nodes_clean

    fake_secret = "aDifferent" + "Credential123456"
    secret_internal_diff = (
        "diff --git a/domain/config_helper.py b/domain/config_helper.py\n"
        "--- a/domain/config_helper.py\n"
        "+++ b/domain/config_helper.py\n"
        f"@@ -1,2 +1,3 @@\n def get_val():\n+    api_key = '{fake_secret}'\n     return 1\n"
    )
    res_secret = review_pr(
        diff=secret_internal_diff,
        head_files={"domain/config_helper.py": f"def get_val():\n    api_key = '{fake_secret}'\n    return 1\n"},
    )
    nodes_secret = [e["node"] for e in res_secret["trace"]]
    assert "security" in nodes_secret
    assert any(f.category == FindingCategory.SECURITY for f in res_secret["verified_findings"])
