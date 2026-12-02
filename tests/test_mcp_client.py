"""Tests for read-only external MCP client allowlist, degradation, and critic integration."""
import json
import pytest

from sentinel.agents.critic import critic_agent_node
from sentinel.config import SentinelConfig
from sentinel.llm import ReplayTransport
from sentinel.mcp_client import LSP_SERVER_PRESETS, FakeMCPClient, PolyglotLSPBridge, ReadOnlyMCPContextProvider
from sentinel.runtime import review_runtime
from sentinel.state import Finding, FindingCategory, ProofStatus, Severity


def test_allowlist_rejects_write_or_shell_tools():
    client = FakeMCPClient(
        responses={"lsp_definition_and_references": {"symbol": "tick"}},
        allowed_tools={"lsp_definition_and_references"},
    )
    assert client.call_tool("lsp_definition_and_references", {"file_path": "a.py", "line": 1}) == {"symbol": "tick"}
    with pytest.raises(PermissionError, match="allowlist"):
        client.call_tool("run_shell_command", {"cmd": "rm -rf /"})


def test_oversized_or_failing_mcp_degrades_gracefully_without_blocking_critic():
    lsp = FakeMCPClient(
        responses={"lsp_definition_and_references": {"definition": "caller.py:tick"}},
        allowed_tools={"lsp_definition_and_references"},
    )
    sast = FakeMCPClient(
        responses={"sast_scan_location": TimeoutError("LSP timed out")},
        allowed_tools={"sast_scan_location"},
    )
    provider = ReadOnlyMCPContextProvider(lsp_client=lsp, sast_client=sast)

    finding = Finding(
        id="LOGIC-1",
        rule_id="logic.global-mutation",
        category=FindingCategory.LOGIC,
        severity=Severity.HIGH,
        file_path="core.py",
        start_line=4,
        end_line=4,
        title="Global mutation",
        explanation="Mutates global counter.",
        hypothesis=True,
    )
    transport = ReplayTransport([
        {
            "choices": [{
                "finish_reason": "stop",
                "message": {"content": json.dumps({
                    "decision": "ACCEPT",
                    "reason": "Confirmed hypothesis.",
                    "evidence": [{"file_path": "core.py", "line": 4}],
                })},
            }]
        }
    ])
    cfg = SentinelConfig(provider="ollama")
    src = "counter = 0\ndef tick():\n    global counter\n    counter += 1\n"
    with review_runtime(cfg, transport=transport, mcp_provider=provider):
        res = critic_agent_node({"candidate_findings": [finding], "head_files": {"core.py": src}})

    assert len(res["verified_findings"]) == 1
    assert res["verified_findings"][0].hypothesis is True
    assert res["verified_findings"][0].proof_status == ProofStatus.UNTESTED
    assert any("SAST MCP degraded" in lim for lim in res["critic_limitations"])
    user_payload = json.loads(transport.requests[0]["payload"]["messages"][1]["content"])
    assert user_payload["external_untrusted_context"][0]["untrusted"] is True
    assert user_payload["external_untrusted_context"][0]["proof_status"] == "UNTESTED"


def test_polyglot_lsp_bridge_routes_by_language_and_keeps_allowlist():
    assert {"python", "typescript", "go", "rust", "java"} <= set(LSP_SERVER_PRESETS)
    ts_lsp = FakeMCPClient(
        responses={"lsp_definition_and_references": {"definition": "src/auth.ts:verify"}},
        allowed_tools={"lsp_definition_and_references"},
    )
    go_lsp = FakeMCPClient(
        responses={"lsp_definition_and_references": {"definition": "pkg/svc.go:Serve"}},
        allowed_tools={"lsp_definition_and_references"},
    )
    provider = ReadOnlyMCPContextProvider(
        lsp_clients_by_language={"typescript": ts_lsp, "go": go_lsp},
    )
    assert isinstance(provider.lsp_client, PolyglotLSPBridge)

    ts_ctx = provider.fetch_symbol_context("src/handler.ts", 10)
    go_ctx = provider.fetch_symbol_context("pkg/main.go", 4)
    rb_ctx = provider.fetch_symbol_context("app/job.rb", 2)

    assert ts_ctx is not None and "src/auth.ts:verify" in ts_ctx["excerpt"] and ts_ctx["untrusted"] is True
    assert go_ctx is not None and "pkg/svc.go:Serve" in go_ctx["excerpt"] and go_ctx["hypothesis"] is True
    assert rb_ctx is not None and '"available": false' in rb_ctx["excerpt"]

    with pytest.raises(PermissionError, match="allowlist"):
        provider.lsp_client.call_tool("write_file", {"file_path": "src/handler.ts"})
