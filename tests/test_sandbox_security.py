from unittest.mock import patch

from sentinel.container import ContainerResult, FakeContainerRunner
from sentinel.harness.sandbox import (
    classify_go_test_output,
    classify_node_test_output,
    classify_pytest_output,
    execute_test_script,
)
from sentinel.state import ProofStatus


def test_docker_unavailable_refuses_host_execution():
    with patch("sentinel.harness.sandbox.is_docker_available", return_value=False):
        status, log = execute_test_script('import os; os.system("echo compromised")')
        assert status == ProofStatus.SANDBOX_UNAVAILABLE
        assert "Host execution of untrusted code is blocked" in log


def test_sandbox_uses_tar_streaming_without_host_mounts():
    runner = FakeContainerRunner(
        lambda **kw: ContainerResult(
            returncode=1,
            stdout=b"FAILED test_repro.py::test_reproduce - AssertionError: leak\n",
        )
    )
    status, _ = execute_test_script("def test_reproduce(): assert False\n", runner=runner)
    assert status == ProofStatus.REPRODUCED_DYNAMICALLY
    assert runner.calls[0]["entrypoint"] == "python"
    assert "test_repro.py" in runner.calls[0]["files"]


def test_classify_pytest_output_states():
    assert classify_pytest_output(0, "1 passed in 0.05s") == ProofStatus.NOT_REPRODUCED

    assert classify_pytest_output(1, "SyntaxError: invalid syntax") == ProofStatus.EXECUTION_FAILED
    assert classify_pytest_output(2, "ModuleNotFoundError: No module named foo") == ProofStatus.EXECUTION_FAILED
    assert classify_pytest_output(1, "fixture user_client not found") == ProofStatus.EXECUTION_FAILED

    valid_repro = """
    FAILED test_repro.py::test_reproduce - AssertionError: assert ['item'] == []
    1 failed in 0.10s
    """
    assert classify_pytest_output(1, valid_repro) == ProofStatus.REPRODUCED_DYNAMICALLY
    assert classify_pytest_output(1, "Target function not located") == ProofStatus.EXECUTION_FAILED


def test_polyglot_sandbox_go_and_node_execution_and_classification():
    go_runner = FakeContainerRunner(
        lambda **kw: ContainerResult(returncode=1, stdout=b"--- FAIL: TestBug (0.00s)\n    repro_test.go:5: boom\nFAIL\n")
    )
    status, _ = execute_test_script("package repro\nimport \"testing\"\nfunc TestBug(t *testing.T) { t.Fatal(\"boom\") }\n", runner=go_runner, language="go")
    assert status == ProofStatus.REPRODUCED_DYNAMICALLY
    assert go_runner.calls[0]["image"] == "sentinel-checks-go:local"
    assert "repro_test.go" in go_runner.calls[0]["files"]
    assert classify_go_test_output(0, "PASS\nok repro\n") == ProofStatus.NOT_REPRODUCED
    assert classify_go_test_output(2, "syntax error: unexpected }\nFAIL [build failed]\n") == ProofStatus.EXECUTION_FAILED

    node_runner = FakeContainerRunner(
        lambda **kw: ContainerResult(returncode=1, stdout=b"not ok 1 - fails\nAssertionError [ERR_ASSERTION]: bad\n")
    )
    status_ts, _ = execute_test_script("import test from 'node:test';\n", runner=node_runner, language="typescript")
    assert status_ts == ProofStatus.REPRODUCED_DYNAMICALLY
    assert node_runner.calls[0]["image"] == "sentinel-checks-node:local"
    assert "repro.test.mjs" in node_runner.calls[0]["files"]

    cjs_runner = FakeContainerRunner(
        lambda **kw: ContainerResult(returncode=1, stdout=b"not ok 1 - fails\nAssertionError [ERR_ASSERTION]: bad\n")
    )
    status_js, _ = execute_test_script("const assert = require('node:assert/strict');\nassert.equal(1, 2);\n", runner=cjs_runner, language="javascript")
    assert status_js == ProofStatus.REPRODUCED_DYNAMICALLY
    assert "repro.test.cjs" in cjs_runner.calls[0]["files"]

    assert classify_node_test_output(0, "ok 1 - passes\n") == ProofStatus.NOT_REPRODUCED
    assert classify_node_test_output(1, "SyntaxError: Unexpected token\n") == ProofStatus.EXECUTION_FAILED

    unsup_status, _ = execute_test_script("fn test() {}", runner=go_runner, language="rust")
    assert unsup_status == ProofStatus.SANDBOX_UNAVAILABLE
