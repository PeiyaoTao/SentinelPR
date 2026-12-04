"""Extended isolated sandbox specs and output classifiers for polyglot languages."""

from dataclasses import dataclass
from typing import Callable, Optional

from sentinel.container import is_docker_image_present
from sentinel.state import ProofStatus

_SH_EXT_BOOTSTRAP = (
    "mkdir -p /tmp/project && "
    "tar -xf - -C /tmp/project && "
    "cd /tmp/project && "
    'exec "$@"'
)

DECLARATIVE_NO_SANDBOX_LANGUAGES = frozenset({"sql", "hcl", "dockerfile"})
_APPLE_UI_IMPORTS = (
    "import SwiftUI",
    "import UIKit",
    "import AppKit",
    "import Cocoa",
    "import WidgetKit",
    "import WatchKit",
)
_FLUTTER_IMPORTS = ("package:flutter/", "sdk: flutter")


@dataclass(frozen=True)
class ExtendedSandboxSpec:
    """Container sandbox command and classifier specification for an extended language."""

    image: str
    files: dict[str, bytes]
    command: list[str]
    entrypoint: str
    classifier: Callable[[int, str], ProofStatus]
    tmp_exec: bool = False
    memory: str = "1g"
    min_timeout: int = 0


def _classify_assert_or_nonzero(
    returncode: int,
    output: str,
    *,
    compile_fail_tokens: tuple[str, ...],
    repro_tokens: tuple[str, ...],
) -> ProofStatus:
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    if any(tok in output for tok in compile_fail_tokens):
        return ProofStatus.EXECUTION_FAILED
    if any(tok in output for tok in repro_tokens):
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def classify_kotlin_test_output(returncode: int, output: str) -> ProofStatus:
    if "kotlinc" in output and ": error:" in output:
        return ProofStatus.EXECUTION_FAILED
    return _classify_assert_or_nonzero(
        returncode,
        output,
        compile_fail_tokens=("Unresolved reference", "Expecting "),
        repro_tokens=("AssertionError", "Exception in thread", "IllegalArgumentException", "IllegalStateException"),
    )


def classify_swift_test_output(returncode: int, output: str) -> ProofStatus:
    if any(tok in output for tok in ("no such module 'UIKit'", "no such module 'SwiftUI'", "no such module 'AppKit'", "no such module 'Cocoa'")):
        return ProofStatus.SANDBOX_UNAVAILABLE
    if ": error:" in output and "Fatal error" not in output:
        return ProofStatus.EXECUTION_FAILED
    return _classify_assert_or_nonzero(
        returncode,
        output,
        compile_fail_tokens=("error: cannot find", "error: expected"),
        repro_tokens=("Fatal error:", "Assertion failed", "Precondition failed", "Thread 1:"),
    )


def classify_scala_test_output(returncode: int, output: str) -> ProofStatus:
    if "-- [E" in output or "-- Syntax Error:" in output:
        return ProofStatus.EXECUTION_FAILED
    return _classify_assert_or_nonzero(
        returncode,
        output,
        compile_fail_tokens=("not found:", "type mismatch"),
        repro_tokens=("AssertionError", "assertion failed", "Exception in thread", "MatchError"),
    )


def classify_dart_test_output(returncode: int, output: str) -> ProofStatus:
    if "package:flutter/" in output:
        return ProofStatus.SANDBOX_UNAVAILABLE
    if "Error: " in output and "Unhandled exception" not in output and "AssertionError" not in output:
        return ProofStatus.EXECUTION_FAILED
    return _classify_assert_or_nonzero(
        returncode,
        output,
        compile_fail_tokens=("Can't compile", "Undefined name"),
        repro_tokens=("AssertionError", "Failed assertion", "Unhandled exception:", "RangeError"),
    )


def classify_elixir_test_output(returncode: int, output: str) -> ProofStatus:
    if "** (SyntaxError)" in output or "** (CompileError)" in output or "** (TokenMissingError)" in output:
        return ProofStatus.EXECUTION_FAILED
    return _classify_assert_or_nonzero(
        returncode,
        output,
        compile_fail_tokens=("undefined function", "SyntaxError", "CompileError"),
        repro_tokens=("AssertionError", "MatchError", "RuntimeError", "CaseClauseError", "FunctionClauseError"),
    )


def classify_zig_test_output(returncode: int, output: str) -> ProofStatus:
    if ": error:" in output and "panic:" not in output and "Test [" not in output:
        return ProofStatus.EXECUTION_FAILED
    return _classify_assert_or_nonzero(
        returncode,
        output,
        compile_fail_tokens=("error: expected", "error: use of undeclared identifier"),
        repro_tokens=("panic:", "TestUnexpectedResult", "FAIL (", "reached unreachable code", "integer overflow"),
    )


def classify_lua_test_output(returncode: int, output: str) -> ProofStatus:
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    if "unexpected symbol near" in output or "'end' expected" in output or "syntax error" in output.lower():
        return ProofStatus.EXECUTION_FAILED
    if "assertion failed!" in output or "lua:" in output or "stack traceback:" in output:
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def classify_bash_test_output(returncode: int, output: str) -> ProofStatus:
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    if "syntax error" in output or "unexpected EOF" in output:
        return ProofStatus.EXECUTION_FAILED
    return ProofStatus.REPRODUCED_DYNAMICALLY


def classify_solidity_test_output(returncode: int, output: str) -> ProofStatus:
    if returncode == 0:
        return ProofStatus.NOT_REPRODUCED
    if "Compiler run failed" in output or "Error (" in output or "ParserError" in output:
        return ProofStatus.EXECUTION_FAILED
    if "[FAIL" in output or "Revert" in output or "Panic" in output or "assertion failed" in output.lower():
        return ProofStatus.REPRODUCED_DYNAMICALLY
    return ProofStatus.EXECUTION_FAILED


def get_extended_sandbox_spec(
    lang: str,
    script_code: str,
    docker_image: Optional[str],
) -> tuple[Optional[ExtendedSandboxSpec], Optional[str]]:
    """Return an isolated container sandbox spec for extended languages, or (None, explicit_reason)."""
    norm = lang.lower()
    if norm in DECLARATIVE_NO_SANDBOX_LANGUAGES:
        return (
            None,
            f"Dynamic code execution sandbox is intentionally disabled for declarative target '{lang}'; rely on Tree-sitter static rules.",
        )

    if norm == "swift":
        if any(tok in script_code for tok in _APPLE_UI_IMPORTS):
            return (
                None,
                "Swift reproduction requires Apple SDK frameworks (UIKit/SwiftUI/AppKit/Cocoa) unavailable in Linux offline sandboxes.",
            )
        return (
            ExtendedSandboxSpec(
                image=docker_image or "sentinel-checks-swift:local",
                files={"repro.swift": script_code.encode("utf-8")},
                command=["-c", _SH_EXT_BOOTSTRAP, "sentinel-repro", "sh", "-c", "swiftc repro.swift -o /tmp/repro_bin && /tmp/repro_bin"],
                entrypoint="sh",
                classifier=classify_swift_test_output,
                tmp_exec=True,
                memory="1g",
                min_timeout=20,
            ),
            None,
        )

    if norm == "dart":
        if any(tok in script_code for tok in _FLUTTER_IMPORTS):
            flutter_ready = (
                (docker_image and "flutter" in docker_image.lower())
                or is_docker_image_present("sentinel-checks-flutter:local")
            )
            if not flutter_ready:
                return (
                    None,
                    "Dart/Flutter reproduction importing package:flutter requires the Flutter SDK image (Dockerfile.checks.flutter).",
                )
            return (
                ExtendedSandboxSpec(
                    image=docker_image or "sentinel-checks-flutter:local",
                    files={
                        "pubspec.yaml": b"name: repro\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\ndependencies:\n  flutter:\n    sdk: flutter\n",
                        "test/repro_test.dart": script_code.encode("utf-8"),
                    },
                    command=["-c", _SH_EXT_BOOTSTRAP, "sentinel-repro", "flutter", "test", "--no-pub", "test/repro_test.dart"],
                    entrypoint="sh",
                    classifier=classify_dart_test_output,
                    tmp_exec=True,
                    memory="2g",
                    min_timeout=30,
                ),
                None,
            )
        return (
            ExtendedSandboxSpec(
                image=docker_image or "sentinel-checks-dart:local",
                files={"repro_test.dart": script_code.encode("utf-8")},
                command=["-c", _SH_EXT_BOOTSTRAP, "sentinel-repro", "dart", "--enable-asserts", "run", "repro_test.dart"],
                entrypoint="sh",
                classifier=classify_dart_test_output,
                tmp_exec=True,
                memory="1g",
                min_timeout=20,
            ),
            None,
        )

    specs: dict[str, ExtendedSandboxSpec] = {
        "kotlin": ExtendedSandboxSpec(
            image=docker_image or "sentinel-checks-kotlin:local",
            files={"ReproTest.kt": script_code.encode("utf-8")},
            command=["-c", _SH_EXT_BOOTSTRAP, "sentinel-repro", "sh", "-c", "kotlinc ReproTest.kt -include-runtime -d /tmp/repro.jar && java -ea -jar /tmp/repro.jar"],
            entrypoint="sh",
            classifier=classify_kotlin_test_output,
            tmp_exec=False,
            memory="2g",
            min_timeout=30,
        ),
        "scala": ExtendedSandboxSpec(
            image=docker_image or "sentinel-checks-scala:local",
            files={"ReproTest.scala": script_code.encode("utf-8")},
            command=[
                "-c",
                _SH_EXT_BOOTSTRAP,
                "sentinel-repro",
                "sh",
                "-c",
                (
                    "mkdir -p /tmp/classes && scalac -d /tmp/classes ReproTest.scala && "
                    'm=""; if [ -f /tmp/classes/ReproTest.class ]; then m=ReproTest; else '
                    'for c in /tmp/classes/*.class; do case "$c" in *\'$\'*) continue;; esac; m=${c##*/}; m=${m%.class}; break; done; fi && '
                    'java -ea -cp "/tmp/classes:/opt/scala3/lib/*" "$m"'
                ),
            ],
            entrypoint="sh",
            classifier=classify_scala_test_output,
            tmp_exec=False,
            memory="2g",
            min_timeout=30,
        ),
        "elixir": ExtendedSandboxSpec(
            image=docker_image or "sentinel-checks-elixir:local",
            files={"repro_test.exs": script_code.encode("utf-8")},
            command=["-c", _SH_EXT_BOOTSTRAP, "sentinel-repro", "env", "HOME=/tmp", "elixir", "repro_test.exs"],
            entrypoint="sh",
            classifier=classify_elixir_test_output,
            tmp_exec=False,
            memory="1g",
            min_timeout=20,
        ),
        "zig": ExtendedSandboxSpec(
            image=docker_image or "sentinel-checks-zig:local",
            files={"repro_test.zig": script_code.encode("utf-8")},
            command=["-c", _SH_EXT_BOOTSTRAP, "sentinel-repro", "env", "HOME=/tmp", "ZIG_GLOBAL_CACHE_DIR=/tmp/zig-cache", "zig", "test", "repro_test.zig"],
            entrypoint="sh",
            classifier=classify_zig_test_output,
            tmp_exec=True,
            memory="1g",
            min_timeout=20,
        ),
        "lua": ExtendedSandboxSpec(
            image=docker_image or "sentinel-checks-lua:local",
            files={"repro_test.lua": script_code.encode("utf-8")},
            command=["-c", _SH_EXT_BOOTSTRAP, "sentinel-repro", "env", "HOME=/tmp", "lua", "repro_test.lua"],
            entrypoint="sh",
            classifier=classify_lua_test_output,
            tmp_exec=False,
            memory="512m",
        ),
        "bash": ExtendedSandboxSpec(
            image=docker_image or "sentinel-checks-shell:local",
            files={"repro_test.sh": script_code.encode("utf-8")},
            command=["-c", _SH_EXT_BOOTSTRAP, "sentinel-repro", "bash", "-euo", "pipefail", "repro_test.sh"],
            entrypoint="sh",
            classifier=classify_bash_test_output,
            tmp_exec=False,
            memory="512m",
        ),
        "solidity": ExtendedSandboxSpec(
            image=docker_image or "sentinel-checks-solidity:local",
            files={
                "foundry.toml": (
                    b'[profile.default]\nsrc = "src"\ntest = "test"\noffline = true\n'
                    b'auto_detect_solc = false\nsolc = "/usr/local/bin/solc"\n'
                ),
                "test/Repro.t.sol": script_code.encode("utf-8"),
            },
            command=[
                "-c",
                _SH_EXT_BOOTSTRAP,
                "sentinel-repro",
                "forge",
                "test",
                "--offline",
                "--use",
                "/usr/local/bin/solc",
                "--no-auto-detect",
                "--color",
                "never",
                "-vv",
            ],
            entrypoint="sh",
            classifier=classify_solidity_test_output,
            tmp_exec=False,
            memory="1g",
            min_timeout=20,
        ),
    }
    spec = specs.get(norm)
    if spec is None:
        return None, f"No isolated reproduction sandbox is configured for language '{lang}'."
    return spec, None
