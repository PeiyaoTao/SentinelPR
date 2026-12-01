"""End-to-end tests for the local stdio MCP server and all 7 exposed tools."""
import io
import json

from sentinel.container import ContainerResult, FakeContainerRunner
from sentinel.mcp_server import SentinelMCPServer
from sentinel.quality.baseline import save_baseline
from sentinel.graph import review_repository
from sentinel.config import SentinelConfig


def _call_tool(server: SentinelMCPServer, name: str, arguments: dict) -> dict:
    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    assert resp is not None and not resp["result"]["isError"]
    return json.loads(resp["result"]["content"][0]["text"])


def test_mcp_stdio_handshake_and_tool_listing():
    server = SentinelMCPServer()
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n"
    )
    stdout = io.StringIO()
    server.serve_stdio(stdin=stdin, stdout=stdout)
    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[0]["result"]["serverInfo"]["name"] == "sentinel-pr"
    tool_names = {t["name"] for t in lines[1]["result"]["tools"]}
    assert tool_names == {
        "sentinel_review_diff",
        "sentinel_review_repo",
        "sentinel_prepare_packet",
        "sentinel_validate_findings",
        "sentinel_run_checks",
        "sentinel_compare_baseline",
        "sentinel_query_symbol_context",
    }


def test_mcp_all_seven_tools_end_to_end(tmp_path):
    (tmp_path / "core.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (tmp_path / "caller.py").write_text("from core import add\ndef run():\n    return add(1, 2)\n", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"
    save_baseline(review_repository(tmp_path, config=SentinelConfig(provider="heuristics"))["consolidated_report"], str(baseline_file))

    runner = FakeContainerRunner(lambda **kw: ContainerResult(returncode=0, stdout=b""))
    server = SentinelMCPServer(container_runner=runner)

    # 1. sentinel_review_diff
    diff_res = _call_tool(server, "sentinel_review_diff", {
        "diff": "diff --git a/core.py b/core.py\n--- a/core.py\n+++ b/core.py\n@@ -1 +1,2 @@\n-def f(): pass\n+def f(x=[]): return x\n",
        "head_files": {"core.py": "def f(x=[]): return x\n"},
    })
    assert diff_res["outcome"] == "CLEAN"
    assert any("Mutable Default" in f["title"] for f in diff_res["verified_findings"])

    # 2. sentinel_review_repo
    repo_res = _call_tool(server, "sentinel_review_repo", {"repo_path": str(tmp_path)})
    assert repo_res["outcome"] == "CLEAN"

    # 3. sentinel_prepare_packet & 4. sentinel_validate_findings
    pkg = _call_tool(server, "sentinel_prepare_packet", {"repo_path": str(tmp_path)})
    excerpt_id = pkg["excerpts"][0]["id"]
    line = pkg["excerpts"][0]["start_line"]
    val_res = _call_tool(server, "sentinel_validate_findings", {
        "repo_path": str(tmp_path),
        "package": pkg,
        "response": {
            "package_id": pkg["package_id"],
            "reviewer": "host-agent",
            "reviewed_excerpts": [excerpt_id],
            "findings": [{
                "title": "Verify contract",
                "category": "logic",
                "priority": "low",
                "claim": "Input types unannotated.",
                "recommendation": "Add type annotations.",
                "evidence": [{"excerpt_id": excerpt_id, "line": line}],
            }],
            "limitations": ["Static excerpt only."],
        },
    })
    assert val_res["delegated_findings_count"] == 1
    assert val_res["outcome"] == "CLEAN"

    # 5. sentinel_run_checks
    chk_res = _call_tool(server, "sentinel_run_checks", {"repo_path": str(tmp_path), "checks": ["lint"]})
    assert chk_res["results"][0]["status"] == "passed"
    assert len(runner.calls) == 1

    # 6. sentinel_compare_baseline
    base_res = _call_tool(server, "sentinel_compare_baseline", {"repo_path": str(tmp_path), "baseline_path": str(baseline_file)})
    assert base_res["complete"] is True
    assert base_res["baseline"]["new"] == 0

    # 7. sentinel_query_symbol_context
    ctx_res = _call_tool(server, "sentinel_query_symbol_context", {"repo_path": str(tmp_path), "symbol_name": "add"})
    assert ctx_res["complete"] is True
    assert {e["file_path"] for e in ctx_res["excerpts"]} == {"core.py", "caller.py"}
