"""
Sandbox Harness: Hardened container-isolated test runner with strict outcome classification.
Untrusted PR code is never executed directly on the host machine.
"""

import re
from typing import Optional, Tuple

from sentinel.container import ContainerRunner, DockerContainerRunner, is_docker_available as _container_docker_available
from sentinel.runtime import get_active_config
from sentinel.state import ProofStatus

SANDBOX_BOOTSTRAP = """import os, subprocess, sys, tarfile
os.mkdir('/tmp/project')
with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as archive:
    archive.extractall('/tmp/project', filter='data')
os.chdir('/tmp/project')
os.environ.update(HOME='/tmp', PYTHONDONTWRITEBYTECODE='1', SENTINEL_LLM_PROVIDER='heuristics')
code = subprocess.call(['python', '-m', 'pytest', 'test_repro.py', '-v', '--tb=short'])
sys.exit(code)
"""


def is_docker_available() -> bool:
    """Checks whether the Docker daemon is available and accessible."""
    return _container_docker_available()


def classify_pytest_output(returncode: int, output: str) -> ProofStatus:
    """
    Classifies raw pytest output into strict ProofStatus states.
    Guarantees that environment, import, syntax, and fixture failures cannot be classified as dynamic proof.
    """
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED

    setup_error_patterns = [
        r"SyntaxError:",
        r"ImportError:",
        r"ModuleNotFoundError:",
        r"NameError:",
        r"fixture\s+.*?\s+not found",
        r"pytest:\s+error",
        r"UsageError:",
        r"INTERNALERROR",
        r"ERROR\s+collecting",
        r"failed on setup",
        r"Target function not located",
    ]
    for pattern in setup_error_patterns:
        if re.search(pattern, output, re.IGNORECASE):
            return ProofStatus.EXECUTION_FAILED

    if returncode in [2, 3, 4, 5]:
        return ProofStatus.EXECUTION_FAILED

    if returncode == 1:
        has_failed_test = bool(re.search(r"FAILED\s+test_repro\.py::", output))
        has_assertion = "AssertionError" in output or "assert " in output
        if has_failed_test and has_assertion:
            return ProofStatus.REPRODUCED_DYNAMICALLY

    return ProofStatus.EXECUTION_FAILED


def execute_test_script(
    script_code: str,
    timeout: Optional[int] = None,
    docker_image: Optional[str] = None,
    runner: Optional[ContainerRunner] = None,
) -> Tuple[ProofStatus, str]:
    """
    Executes a synthesized reproduction test script strictly inside an isolated container sandbox.
    Uses tar-over-stdin with no host mounts. Refuses execution on host when Docker is unavailable.
    """
    if not script_code.strip():
        return ProofStatus.UNTESTED, "Empty test script provided."

    config = get_active_config()
    resolved_timeout = timeout if timeout is not None else config.sandbox_timeout_seconds
    resolved_image = docker_image or config.sandbox_image

    if runner is None:
        if not is_docker_available():
            return (
                ProofStatus.SANDBOX_UNAVAILABLE,
                "Container isolation (Docker) is unavailable or daemon is offline. "
                "Host execution of untrusted code is blocked for security.",
            )
        active_runner: ContainerRunner = DockerContainerRunner()
    else:
        active_runner = runner

    res = active_runner.run(
        image=resolved_image,
        files={"test_repro.py": script_code.encode("utf-8")},
        command=["-I", "-c", SANDBOX_BOOTSTRAP],
        timeout=resolved_timeout,
        entrypoint="python",
        memory="512m",
        cpus="1.0",
        max_output_bytes=256_000,
    )
    if res.unavailable:
        return (
            ProofStatus.SANDBOX_UNAVAILABLE,
            "Container isolation (Docker) is unavailable or daemon is offline. "
            "Host execution of untrusted code is blocked for security.",
        )
    if res.timed_out:
        return ProofStatus.TIMEOUT, f"Execution timed out after {resolved_timeout} seconds."
    output = res.stdout.decode("utf-8", errors="replace")
    return classify_pytest_output(res.returncode, output), output
