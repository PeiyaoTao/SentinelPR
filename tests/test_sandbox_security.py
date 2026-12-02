from unittest.mock import patch

from sentinel.container import ContainerResult, FakeContainerRunner
from sentinel.harness.sandbox import (
    classify_c_cpp_test_output,
    classify_csharp_test_output,
    classify_go_test_output,
    classify_java_test_output,
    classify_node_test_output,
    classify_php_test_output,
    classify_pytest_output,
    classify_ruby_test_output,
    classify_rust_test_output,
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

    unsup_status, _ = execute_test_script("IDENTIFICATION DIVISION.", runner=go_runner, language="cobol")
    assert unsup_status == ProofStatus.SANDBOX_UNAVAILABLE


def test_polyglot_sandbox_tier_b_rust_java_c_cpp_csharp_ruby_php():
    cases = [
        ("rust", "sentinel-checks-rust:local", "repro_test.rs", "#[test]\nfn bug() { panic!(\"boom\"); }\n", b"test bug ... FAILED\nthread 'bug' panicked at repro_test.rs:2\n"),
        ("java", "sentinel-checks-java:local", "ReproTest.java", "public class ReproTest { public static void main(String[] a){ assert false; } }\n", b"Exception in thread \"main\" java.lang.AssertionError\n"),
        ("c", "sentinel-checks-cpp:local", "repro.c", "int main(void){ return 0; }\n", b"==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"),
        ("cpp", "sentinel-checks-cpp:local", "repro.cpp", "int main(){ return 0; }\n", b"repro.cpp:2:5: runtime error: signed integer overflow\n"),
        ("csharp", "sentinel-checks-csharp:local", "Program.cs", "throw new System.Exception(\"boom\");\n", b"Unhandled exception. System.Exception: boom\n"),
        ("ruby", "sentinel-checks-ruby:local", "repro_test.rb", "raise 'reproduced'\n", b"repro_test.rb:1:in `<main>': reproduced (RuntimeError)\n"),
        ("php", "sentinel-checks-php:local", "repro_test.php", "<?php assert(false);\n", b"Fatal error: Uncaught AssertionError in /tmp/project/repro_test.php:1\n"),
        ("tsx", "sentinel-checks-node:local", "repro.test.mjs", "import assert from 'node:assert/strict'; assert.equal(1, 2);\n", b"not ok 1 - bad\nAssertionError [ERR_ASSERTION]: bad\n"),
    ]
    for lang, expected_image, expected_file, code, fail_out in cases:
        fail_runner = FakeContainerRunner(lambda **kw: ContainerResult(returncode=1, stdout=fail_out))
        status_fail, _ = execute_test_script(code, runner=fail_runner, language=lang)
        assert status_fail == ProofStatus.REPRODUCED_DYNAMICALLY, lang
        assert fail_runner.calls[0]["image"] == expected_image
        assert expected_file in fail_runner.calls[0]["files"]

        pass_runner = FakeContainerRunner(lambda **kw: ContainerResult(returncode=0, stdout=b"ok\n"))
        status_pass, _ = execute_test_script(code, runner=pass_runner, language=lang)
        assert status_pass == ProofStatus.NOT_REPRODUCED, lang

    assert classify_rust_test_output(1, "error[E0425]: cannot find value `x`\n") == ProofStatus.EXECUTION_FAILED
    assert classify_java_test_output(1, "ReproTest.java:1: error: ';' expected\n") == ProofStatus.EXECUTION_FAILED
    assert classify_c_cpp_test_output(1, "repro.c:1:5: error: use of undeclared identifier\n") == ProofStatus.EXECUTION_FAILED
    assert classify_csharp_test_output(1, "Program.cs(1,1): error CS0103: missing\nBuild FAILED.\n") == ProofStatus.EXECUTION_FAILED
    assert classify_ruby_test_output(1, "repro_test.rb:1: syntax error (SyntaxError)\n") == ProofStatus.EXECUTION_FAILED
    assert classify_php_test_output(255, "Parse error: syntax error in repro_test.php on line 1\n") == ProofStatus.EXECUTION_FAILED
