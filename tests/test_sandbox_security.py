from unittest.mock import patch

from sentinel.container import ContainerResult, FakeContainerRunner
from sentinel.harness.sandbox import classify_pytest_output, execute_test_script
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
