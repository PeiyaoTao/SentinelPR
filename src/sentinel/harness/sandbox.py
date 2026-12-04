"""
Sandbox Harness: Hardened container-isolated test runner with strict outcome classification.
Untrusted PR code is never executed directly on the host machine.
"""

import re
from typing import Callable, Optional, Tuple

from sentinel.container import ContainerRunner, DockerContainerRunner, is_docker_available as _container_docker_available
from sentinel.harness.sandbox_extended import get_extended_sandbox_spec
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

_SH_SANDBOX_BOOTSTRAP = (
    "mkdir -p /tmp/project && "
    "tar -xf - -C /tmp/project && "
    "cd /tmp/project && "
    'exec "$@"'
)
_GO_SANDBOX_BOOTSTRAP = (
    "mkdir -p /tmp/project && "
    "tar -xf - -C /tmp/project && "
    "(test -d /opt/gocache && cp -r /opt/gocache /tmp/gocache || true) && "
    "cd /tmp/project && "
    'exec "$@"'
)
_CSHARP_SANDBOX_BOOTSTRAP = (
    "mkdir -p /tmp/project /tmp/.local/share/NuGet/Migrations && "
    "touch /tmp/.local/share/NuGet/Migrations/1 && "
    "tar -xf - -C /tmp/project && "
    "cd /tmp/project && "
    'exec "$@"'
)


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


def classify_go_test_output(returncode: int, output: str) -> ProofStatus:
    """Classify Go `go test -v` output strictly, separating build/setup errors from test failures."""
    if returncode == 0:
        if "[no test files]" in output or "testing: warning: no tests to run" in output:
            return ProofStatus.EXECUTION_FAILED
        return ProofStatus.NOT_REPRODUCED
    setup_patterns = (
        r"\[build failed\]",
        r"\[setup failed\]",
        r"cannot find package",
        r"syntax error:",
        r"undefined:",
        r"command not found",
        r"not found",
    )
    if any(re.search(pat, output, re.IGNORECASE) for pat in setup_patterns):
        return ProofStatus.EXECUTION_FAILED
    if returncode == 1 and "--- FAIL:" in output:
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def classify_node_test_output(returncode: int, output: str) -> ProofStatus:
    """Classify Node `node --test` output strictly, separating syntax/module errors from test assertions."""
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    setup_patterns = (
        r"SyntaxError:",
        r"ERR_MODULE_NOT_FOUND",
        r"Cannot find module",
        r"ReferenceError:",
        r"command not found",
        r"not found",
    )
    if any(re.search(pat, output, re.IGNORECASE) for pat in setup_patterns):
        return ProofStatus.EXECUTION_FAILED
    if returncode == 1 and ("not ok " in output or "AssertionError" in output or "✖" in output or "failing " in output):
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def classify_rust_test_output(returncode: int, output: str) -> ProofStatus:
    """Classify standalone `rustc --test` execution output strictly."""
    if returncode == 0:
        if "running 0 tests" in output:
            return ProofStatus.EXECUTION_FAILED
        return ProofStatus.NOT_REPRODUCED
    setup_patterns = (
        r"could not compile",
        r"error\[E\d+\]:",
        r"^\s*error:\s+",
        r"unresolved import",
        r"command not found",
        r"No such image",
    )
    if any(re.search(pat, output, re.MULTILINE) for pat in setup_patterns):
        return ProofStatus.EXECUTION_FAILED
    if "panicked at" in output or "test result: FAILED" in output or "assertion" in output.lower():
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def classify_java_test_output(returncode: int, output: str) -> ProofStatus:
    """Classify standalone `javac && java -ea` execution output strictly."""
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    setup_patterns = (
        r"\.java:\d+:\s+error:",
        r"ClassNotFoundException",
        r"NoSuchMethodError",
        r"Main method not found",
        r"Could not find or load main class",
        r"command not found",
        r"No such image",
    )
    if any(re.search(pat, output) for pat in setup_patterns):
        return ProofStatus.EXECUTION_FAILED
    if "AssertionError" in output or "Exception in thread" in output or "assert" in output.lower():
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def classify_c_cpp_test_output(returncode: int, output: str) -> ProofStatus:
    """Classify clang/gcc ASan+UBSan test execution output strictly."""
    setup_patterns = (
        r"\.(?:c|cpp|cc|cxx|h|hpp):\d+:\d+:\s+(?:fatal )?error:",
        r"undefined reference to",
        r"ld returned \d+ exit status",
        r"(?:clang|gcc|g\+\+)(?:\+\+)?:\s+error:",
        r"command not found",
        r"No such image",
    )
    if any(re.search(pat, output) for pat in setup_patterns):
        return ProofStatus.EXECUTION_FAILED
    repro_tokens = (
        "AddressSanitizer",
        "UndefinedBehaviorSanitizer",
        "LeakSanitizer",
        "runtime error:",
        "Assertion `",
        "Assertion failed",
        "Aborted",
        "Segmentation fault",
        "heap-buffer-overflow",
        "stack-buffer-overflow",
        "use-after-free",
    )
    if any(tok in output for tok in repro_tokens):
        return ProofStatus.REPRODUCED_DYNAMICALLY
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    if returncode in (134, 139):
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def classify_csharp_test_output(returncode: int, output: str) -> ProofStatus:
    """Classify `dotnet run` C# reproduction output strictly."""
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    setup_patterns = (
        r":\s+error\s+CS\d+:",
        r"Build FAILED",
        r"NETSDK\d+",
        r"NU1\d{3}",
        r"command not found",
        r"No such image",
    )
    if any(re.search(pat, output) for pat in setup_patterns):
        return ProofStatus.EXECUTION_FAILED
    if "Exception" in output or "Assert" in output or "fail" in output.lower():
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def classify_ruby_test_output(returncode: int, output: str) -> ProofStatus:
    """Classify standalone `ruby` reproduction script output strictly."""
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    setup_patterns = (
        r"SyntaxError",
        r"LoadError",
        r"NameError",
        r"command not found",
        r"No such image",
    )
    if any(re.search(pat, output) for pat in setup_patterns):
        return ProofStatus.EXECUTION_FAILED
    if "Assertion" in output or "RuntimeError" in output or "FAIL" in output or "reproduced" in output.lower():
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def classify_php_test_output(returncode: int, output: str) -> ProofStatus:
    """Classify standalone `php -d zend.assertions=1 -d assert.exception=1` output strictly."""
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    setup_patterns = (
        r"Parse error:",
        r"syntax error",
        r"Compile error:",
        r"Failed opening required",
        r"Call to undefined function",
        r"command not found",
        r"No such image",
    )
    if any(re.search(pat, output, re.IGNORECASE) for pat in setup_patterns):
        return ProofStatus.EXECUTION_FAILED
    if "AssertionError" in output or "Failed asserting" in output or "Fatal error: Uncaught" in output:
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def execute_test_script(
    script_code: str,
    timeout: Optional[int] = None,
    docker_image: Optional[str] = None,
    runner: Optional[ContainerRunner] = None,
    *,
    language: str = "python",
) -> Tuple[ProofStatus, str]:
    """
    Executes a synthesized reproduction test script strictly inside an isolated container sandbox.
    Uses tar-over-stdin with no host mounts. Refuses execution on host when Docker is unavailable.
    """
    if not script_code.strip():
        return ProofStatus.UNTESTED, "Empty test script provided."

    lang = language.lower()
    config = get_active_config()
    resolved_timeout = timeout if timeout is not None else config.sandbox_timeout_seconds

    tmp_exec = False
    memory = "512m"
    classifier: Callable[[int, str], ProofStatus]
    if lang == "python":
        resolved_image = docker_image or config.sandbox_image
        files = {"test_repro.py": script_code.encode("utf-8")}
        command = ["-I", "-c", SANDBOX_BOOTSTRAP]
        entrypoint = "python"
        classifier = classify_pytest_output
    elif lang == "go":
        resolved_image = docker_image or "sentinel-checks-go:local"
        files = {
            "go.mod": b"module repro\n\ngo 1.22\n",
            "repro_test.go": script_code.encode("utf-8"),
        }
        command = ["-c", _GO_SANDBOX_BOOTSTRAP, "sentinel-repro", "env", "HOME=/tmp", "GOCACHE=/tmp/gocache", "GOPROXY=off", "GOSUMDB=off", "go", "test", "-v", "./..."]
        entrypoint = "sh"
        classifier = classify_go_test_output
        tmp_exec = True
    elif lang in {"javascript", "typescript", "tsx", "vue", "svelte"}:
        resolved_image = docker_image or "sentinel-checks-node:local"
        use_cjs = "require(" in script_code and not re.search(r"^\s*import\s+", script_code, re.MULTILINE)
        filename = "repro.test.cjs" if use_cjs else "repro.test.mjs"
        files = {filename: script_code.encode("utf-8")}
        command = ["-c", _SH_SANDBOX_BOOTSTRAP, "sentinel-repro", "env", "HOME=/tmp", "node", "--test", filename]
        entrypoint = "sh"
        classifier = classify_node_test_output
    elif lang == "rust":
        resolved_image = docker_image or "sentinel-checks-rust:local"
        files = {"repro_test.rs": script_code.encode("utf-8")}
        command = [
            "-c",
            _SH_SANDBOX_BOOTSTRAP,
            "sentinel-repro",
            "sh",
            "-c",
            "HOME=/tmp rustc --test repro_test.rs -o /tmp/repro_bin && /tmp/repro_bin --nocapture",
        ]
        entrypoint = "sh"
        classifier = classify_rust_test_output
        tmp_exec = True
        memory = "1g"
    elif lang == "java":
        resolved_image = docker_image or "sentinel-checks-java:local"
        files = {"ReproTest.java": script_code.encode("utf-8")}
        command = [
            "-c",
            _SH_SANDBOX_BOOTSTRAP,
            "sentinel-repro",
            "sh",
            "-c",
            "mkdir -p /tmp/classes && javac -d /tmp/classes ReproTest.java && java -ea -cp /tmp/classes ReproTest",
        ]
        entrypoint = "sh"
        classifier = classify_java_test_output
        memory = "1g"
    elif lang in {"c", "cpp"}:
        resolved_image = docker_image or "sentinel-checks-cpp:local"
        src_name = "repro.c" if lang == "c" else "repro.cpp"
        compiler_cmd = (
            "gcc -g -O0 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer repro.c -o /tmp/repro_bin"
            if lang == "c"
            else "g++ -std=c++20 -g -O0 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer repro.cpp -o /tmp/repro_bin"
        )
        files = {src_name: script_code.encode("utf-8")}
        command = [
            "-c",
            _SH_SANDBOX_BOOTSTRAP,
            "sentinel-repro",
            "sh",
            "-c",
            f"HOME=/tmp ASAN_OPTIONS=detect_leaks=0 {compiler_cmd} && ASAN_OPTIONS=detect_leaks=0 /tmp/repro_bin",
        ]
        entrypoint = "sh"
        classifier = classify_c_cpp_test_output
        tmp_exec = True
        memory = "1g"
    elif lang == "csharp":
        resolved_image = docker_image or "sentinel-checks-csharp:local"
        files = {"Program.cs": script_code.encode("utf-8")}
        command = [
            "-c",
            _CSHARP_SANDBOX_BOOTSTRAP,
            "sentinel-repro",
            "sh",
            "-c",
            (
                "rm -rf /tmp/repro-app && cp -r /opt/sentinel-csharp-repro /tmp/repro-app && "
                "cp /tmp/project/Program.cs /tmp/repro-app/Program.cs && "
                "HOME=/tmp DOTNET_CLI_HOME=/tmp NUGET_PACKAGES=/opt/nuget "
                "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 "
                "dotnet run --no-restore --project /tmp/repro-app"
            ),
        ]
        entrypoint = "sh"
        classifier = classify_csharp_test_output
        tmp_exec = True
        memory = "1g"
    elif lang == "ruby":
        resolved_image = docker_image or "sentinel-checks-ruby:local"
        files = {"repro_test.rb": script_code.encode("utf-8")}
        command = ["-c", _SH_SANDBOX_BOOTSTRAP, "sentinel-repro", "env", "HOME=/tmp", "ruby", "repro_test.rb"]
        entrypoint = "sh"
        classifier = classify_ruby_test_output
    elif lang == "php":
        resolved_image = docker_image or "sentinel-checks-php:local"
        files = {"repro_test.php": script_code.encode("utf-8")}
        command = [
            "-c",
            _SH_SANDBOX_BOOTSTRAP,
            "sentinel-repro",
            "env",
            "HOME=/tmp",
            "php",
            "-d",
            "zend.assertions=1",
            "-d",
            "assert.exception=1",
            "repro_test.php",
        ]
        entrypoint = "sh"
        classifier = classify_php_test_output
    else:
        ext_spec, reason = get_extended_sandbox_spec(lang, script_code, docker_image)
        if ext_spec is None:
            return (
                ProofStatus.SANDBOX_UNAVAILABLE,
                reason or f"No isolated reproduction sandbox is configured for language '{language}'.",
            )
        resolved_image = ext_spec.image
        files = ext_spec.files
        command = ext_spec.command
        entrypoint = ext_spec.entrypoint
        classifier = ext_spec.classifier
        tmp_exec = ext_spec.tmp_exec
        memory = ext_spec.memory
        if timeout is None and ext_spec.min_timeout > 0:
            resolved_timeout = max(resolved_timeout, ext_spec.min_timeout)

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
        files=files,
        command=command,
        timeout=resolved_timeout,
        entrypoint=entrypoint,
        memory=memory,
        cpus="1.0",
        max_output_bytes=256_000,
        tmp_exec=tmp_exec,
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
    if res.returncode in (125, 126, 127) and ("No such image" in output or "not found" in output or "Unable to find image" in output):
        return (
            ProofStatus.SANDBOX_UNAVAILABLE,
            f"Prepared sandbox image '{resolved_image}' is unavailable locally.",
        )
    return classifier(res.returncode, output), output
