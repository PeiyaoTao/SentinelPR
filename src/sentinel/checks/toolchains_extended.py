"""Extended offline container toolchain adapters for polyglot languages and IaC."""

from pathlib import Path
import re
from typing import Optional

from sentinel.checks._common import (
    _SH_BOOTSTRAP,
    _common_container_guard,
    _offline_dep_incomplete,
    _safe_rel_path,
)
from sentinel.checks.lockfile_audit import VulnerabilityQuerier, audit_lockfile
from sentinel.checks.models import CheckIssue, CheckName, CheckResult
from sentinel.container import ContainerResult, ContainerRunner, DockerContainerRunner

_KOTLIN_DIAG_RE = re.compile(r"^(.+?\.kt):(\d+):\d+:\s+(?:error|warning):\s+", re.MULTILINE)
_SWIFT_DIAG_RE = re.compile(r"^(.+?\.swift):(\d+):\d+:\s+(?:error|warning):\s+", re.MULTILINE)
_SCALA_DIAG_RE = re.compile(r"([^\s:\[]+\.scala):(\d+)", re.MULTILINE)
_DART_DIAG_RE = re.compile(r"(?:error|warning|info)\s+-\s+(.+?\.dart):(\d+):\d+", re.MULTILINE)
_DART_FALLBACK_RE = re.compile(r"^([^\s:]+\.dart):(\d+):\d+:", re.MULTILINE)
_ELIXIR_DIAG_RE = re.compile(r"(?:^|\s)([^\s:]+\.exs?):(\d+)(?::\d+)?:", re.MULTILINE)
_ZIG_DIAG_RE = re.compile(r"^([^\s:]+\.zig):(\d+):\d+:\s+(?:error|warning|note):", re.MULTILINE)
_LUA_DIAG_RE = re.compile(r"^luac:\s+([^:]+):(\d+):", re.MULTILINE)
_SHELL_DIAG_RE = re.compile(r"^(.+?\.(?:sh|bash)):(\d+):\d+:\s+(?:error|warning|note):", re.MULTILINE)
_SOL_DIAG_RE = re.compile(r"-->\s+([^\s:]+):(\d+):\d+", re.MULTILINE)
_IAC_DIAG_RE = re.compile(r"^([^\s:]+\.(?:sql|tf|hcl)|Dockerfile[^\s:]*):(\d+):", re.MULTILINE)

_APPLE_SDK_MARKERS = (
    "import SwiftUI",
    "import UIKit",
    "import AppKit",
    "import Cocoa",
    "import WidgetKit",
    "import WatchKit",
    "no such module 'UIKit'",
    "no such module 'SwiftUI'",
    "no such module 'AppKit'",
    "no such module 'Cocoa'",
)
_FLUTTER_MARKERS = ("sdk: flutter", "package:flutter/", "Requires the Flutter SDK")


def _has_source(root: Path, suffixes: tuple[str, ...], extra_dirs: tuple[str, ...] = ("src",)) -> bool:
    for suffix in suffixes:
        if any(root.glob(f"*{suffix}")):
            return True
    for dirname in extra_dirs:
        sub = root / dirname
        if sub.is_dir():
            for suffix in suffixes:
                if any(sub.rglob(f"*{suffix}")):
                    return True
    return False


def _extract_issues(
    text: str,
    pattern: re.Pattern[str],
    *,
    rule: str,
    message: str,
) -> list[CheckIssue]:
    seen: set[tuple[str, int]] = set()
    issues: list[CheckIssue] = []
    for raw_path, raw_line in pattern.findall(text):
        path = _safe_rel_path(raw_path)
        line = int(raw_line)
        if path is None or (path, line) in seen:
            continue
        seen.add((path, line))
        issues.append(CheckIssue(rule=rule, message=message, path=path, line=line))
    return issues


def _read_text_limited(path: Path, limit: int = 128_000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _any_file_contains(root: Path, globs: tuple[str, ...], tokens: tuple[str, ...], max_files: int = 40) -> bool:
    checked = 0
    for pattern in globs:
        for file_path in root.rglob(pattern):
            if not file_path.is_file():
                continue
            text = _read_text_limited(file_path)
            if any(tok in text for tok in tokens):
                return True
            checked += 1
            if checked >= max_files:
                return False
    return False


class _BaseExtendedToolchain:
    """Shared container execution and result classification for extended language adapters."""

    name: str = ""
    _default_image: str = ""
    _diag_re: Optional[re.Pattern[str]] = None
    _diag_rule: str = "compiler-error"
    _diag_message: str = "Toolchain diagnostic reported; raw output withheld."
    _memory: str = "1g"
    _cpus: str = "1"
    _tmp_exec: bool = False
    _lockfile_ecosystem: Optional[str] = None

    def __init__(self, querier: Optional[VulnerabilityQuerier] = None):
        self._querier = querier

    def default_image(self) -> str:
        return self._default_image

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        if self._lockfile_ecosystem is None:
            return CheckResult(
                name="dependencies",
                status="incomplete",
                summary=f"No static dependency lockfile ecosystem is registered for {self.name}.",
            )
        return audit_lockfile(root, ecosystem=self._lockfile_ecosystem, querier=self._querier, timeout=timeout)

    def _run_cmd(
        self,
        root: Path,
        image: str,
        timeout: int,
        command: list[str],
        runner: Optional[ContainerRunner],
    ) -> ContainerResult:
        active_runner = runner or DockerContainerRunner()
        return active_runner.run(
            image=image,
            files=root,
            command=["-c", _SH_BOOTSTRAP, f"sentinel-{self.name}", *command],
            timeout=timeout,
            entrypoint="sh",
            memory=self._memory,
            cpus=self._cpus,
            max_output_bytes=1_000_000,
            tmp_exec=self._tmp_exec,
        )

    def _classify_result(
        self,
        name: CheckName,
        res: ContainerResult,
        *,
        missing_dep_tokens: tuple[str, ...] = (),
        missing_dep_summary: str = "",
        extra_platform_tokens: tuple[str, ...] = (),
        extra_platform_summary: str = "",
    ) -> CheckResult:
        if extra_platform_tokens:
            plat = _offline_dep_incomplete(name, res, extra_platform_tokens, extra_platform_summary)
            if plat is not None:
                return plat
        if missing_dep_tokens:
            dep_inc = _offline_dep_incomplete(name, res, missing_dep_tokens, missing_dep_summary)
            if dep_inc is not None:
                return dep_inc
        guarded = _common_container_guard(name, res)
        if guarded is not None:
            return guarded
        if res.returncode == 64:
            return CheckResult(
                name=name,
                status="incomplete",
                summary=f"No matching {self.name} source or test files found for '{name}'.",
            )
        if res.returncode == 0:
            return CheckResult(
                name=name,
                status="passed",
                summary=f"{self.name.capitalize()} {name} check passed in an offline container.",
            )
        text = res.stdout.decode("utf-8", errors="replace")
        issues = (
            _extract_issues(text, self._diag_re, rule=self._diag_rule, message=self._diag_message)
            if self._diag_re is not None and name in {"lint", "types", "build"}
            else []
        )
        if name == "tests":
            return CheckResult(
                name=name,
                status="failed",
                summary=f"The {self.name} test suite reported failures. Raw test output is withheld to protect credentials.",
            )
        return CheckResult(
            name=name,
            status="failed",
            summary=f"{self.name.capitalize()} {name} reported diagnostics. Run the toolchain locally for full details; raw output is withheld.",
            issues=issues,
        )


class KotlinToolchain(_BaseExtendedToolchain):
    """Offline container toolchain for Kotlin (kotlinc + Gradle lockfile audit)."""

    name = "kotlin"
    _default_image = "sentinel-checks-kotlin:local"
    _diag_re = _KOTLIN_DIAG_RE
    _diag_rule = "kotlinc-error"
    _diag_message = "Kotlin compiler diagnostic; run kotlinc/gradle locally for details."
    _memory = "2g"
    _lockfile_ecosystem = "gradle"

    def detect(self, root: Path) -> bool:
        return (root / "gradle.lockfile").is_file() or _has_source(root, (".kt",), ("src", "app"))

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        has_gradle = (root / "build.gradle.kts").is_file() or (root / "build.gradle").is_file()
        if name == "tests":
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Kotlin Gradle/JUnit test execution requires pre-cached Gradle dependencies in a custom image derived from Dockerfile.checks.kotlin.",
            )
        if has_gradle and not _has_source(root, (".kt",), ("src", "app")):
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Gradle Kotlin project requires pre-cached dependencies; no standalone .kt sources found.",
            )
        target = "/tmp/kotlin_out.jar" if name == "build" else "/tmp/kotlin_out"
        cmd = [
            "sh",
            "-c",
            f'files=$(find . -name "*.kt" | sort); test -n "$files" || exit 64; mkdir -p /tmp/kotlin_out && kotlinc $files -d {target}',
        ]
        res = self._run_cmd(root, image, timeout, cmd, runner)
        missing_tokens = ("Unresolved reference", "does not exist", "Cannot access") if has_gradle else ()
        return self._classify_result(
            name,
            res,
            missing_dep_tokens=missing_tokens,
            missing_dep_summary="Kotlin Gradle dependencies are not pre-cached in the offline container; derive an image from Dockerfile.checks.kotlin with cached jars.",
        )


class SwiftToolchain(_BaseExtendedToolchain):
    """Offline Linux Swift toolchain with fail-closed Apple SDK (UIKit/SwiftUI/AppKit) detection."""

    name = "swift"
    _default_image = "sentinel-checks-swift:local"
    _diag_re = _SWIFT_DIAG_RE
    _diag_rule = "swiftc-error"
    _diag_message = "Swift compiler diagnostic; run swift build locally for details."
    _memory = "2g"
    _tmp_exec = True
    _lockfile_ecosystem = "swift"

    def detect(self, root: Path) -> bool:
        return (root / "Package.swift").is_file() or _has_source(root, (".swift",), ("Sources", "Tests", "src"))

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        if _any_file_contains(root, ("*.swift",), _APPLE_SDK_MARKERS[:6]):
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Swift target imports Apple SDK frameworks (UIKit/SwiftUI/AppKit/Cocoa) unavailable in Linux offline containers.",
            )
        has_pkg = (root / "Package.swift").is_file()
        if has_pkg:
            cmd = (
                ["swift", "test", "--disable-automatic-resolution"]
                if name == "tests"
                else ["swift", "build", "--disable-automatic-resolution"]
            )
        else:
            if name == "tests":
                return CheckResult(
                    name=name,
                    status="incomplete",
                    summary="Swift standalone test execution requires a SwiftPM Package.swift manifest.",
                )
            subcmd = (
                'swiftc $files -o /tmp/swift_out'
                if name == "build"
                else 'swiftc -typecheck $files'
            )
            cmd = ["sh", "-c", f'files=$(find . -name "*.swift" | sort); test -n "$files" || exit 64; {subcmd}']
        res = self._run_cmd(root, image, timeout, cmd, runner)
        return self._classify_result(
            name,
            res,
            missing_dep_tokens=("Could not resolve", "cannot clone", "network", "no such module '"),
            missing_dep_summary="Swift Package Manager dependencies are not pre-cached in the offline container; derive an image from Dockerfile.checks.swift with pre-fetched packages.",
            extra_platform_tokens=_APPLE_SDK_MARKERS,
            extra_platform_summary="Swift target requires Apple SDK frameworks (UIKit/SwiftUI/AppKit/Cocoa) unavailable in Linux offline containers.",
        )


class ScalaToolchain(_BaseExtendedToolchain):
    """Offline Scala 3 compiler toolchain (scalac + explicit SBT offline boundary)."""

    name = "scala"
    _default_image = "sentinel-checks-scala:local"
    _diag_re = _SCALA_DIAG_RE
    _diag_rule = "scalac-error"
    _diag_message = "Scala compiler diagnostic; run scalac/sbt locally for details."
    _memory = "2g"
    _lockfile_ecosystem = "maven"

    def detect(self, root: Path) -> bool:
        return (root / "build.sbt").is_file() or _has_source(root, (".scala",), ("src",))

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        if (root / "build.sbt").is_file():
            return CheckResult(
                name=name,
                status="incomplete",
                summary="SBT (build.sbt) offline container validation requires pre-cached SBT/Coursier dependencies; compile standalone .scala sources or derive a custom image from Dockerfile.checks.scala.",
            )
        if name == "tests":
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Scala offline container validates compilation via scalac; test suites require an SBT/Coursier cache image.",
            )
        cmd = [
            "sh",
            "-c",
            'files=$(find . -name "*.scala" | sort); test -n "$files" || exit 64; mkdir -p /tmp/scala_out && scalac -d /tmp/scala_out $files',
        ]
        res = self._run_cmd(root, image, timeout, cmd, runner)
        return self._classify_result(name, res)


class DartToolchain(_BaseExtendedToolchain):
    """Offline Dart CLI toolchain with explicit Flutter SDK boundary."""

    name = "dart"
    _default_image = "sentinel-checks-dart:local"
    _diag_re = _DART_DIAG_RE
    _diag_rule = "dart-analyze"
    _diag_message = "Dart analyzer/compiler diagnostic; run dart analyze locally for details."
    _tmp_exec = True
    _lockfile_ecosystem = "pub"

    def detect(self, root: Path) -> bool:
        return (root / "pubspec.yaml").is_file() or _has_source(root, (".dart",), ("lib", "bin", "test", "src"))

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        if _any_file_contains(root, ("pubspec.yaml", "*.dart"), _FLUTTER_MARKERS[:2]):
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Flutter SDK projects require Android/iOS/Desktop Flutter toolchains outside the lightweight Dart CLI container.",
            )
        has_pubspec = (root / "pubspec.yaml").is_file()
        if has_pubspec and name == "tests":
            cmd = ["dart", "test"]
        elif has_pubspec or name in {"lint", "types"}:
            cmd = ["dart", "analyze"]
        else:
            cmd = ["sh", "-c", 'files=$(find . -name "*.dart" | sort); test -n "$files" || exit 64; dart analyze $files']
        res = self._run_cmd(root, image, timeout, cmd, runner)
        result = self._classify_result(
            name,
            res,
            missing_dep_tokens=("Target of URI doesn't exist: 'package:", "Could not resolve", "Failed host lookup", "No .dart_tool/package_config.json"),
            missing_dep_summary="Pub packages are not pre-cached in the offline container (.dart_tool/package_config.json missing); derive an image from Dockerfile.checks.dart.",
            extra_platform_tokens=_FLUTTER_MARKERS,
            extra_platform_summary="Flutter SDK projects require Flutter toolchains outside the lightweight Dart CLI container.",
        )
        if result.status == "failed" and not result.issues:
            raw = res.stdout.decode("utf-8", errors="replace")
            result.issues = _extract_issues(raw, _DART_FALLBACK_RE, rule=self._diag_rule, message=self._diag_message)
        return result


class ElixirToolchain(_BaseExtendedToolchain):
    """Offline Elixir/Mix toolchain (HEX_OFFLINE=true + elixirc/mix)."""

    name = "elixir"
    _default_image = "sentinel-checks-elixir:local"
    _diag_re = _ELIXIR_DIAG_RE
    _diag_rule = "elixirc-error"
    _diag_message = "Elixir compilation diagnostic; run mix compile locally for details."
    _lockfile_ecosystem = "hex"

    def detect(self, root: Path) -> bool:
        return (root / "mix.exs").is_file() or _has_source(root, (".ex", ".exs"), ("lib", "test", "src"))

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        has_mix = (root / "mix.exs").is_file()
        if has_mix:
            cmd = (
                ["mix", "test", "--no-deps-check"]
                if name == "tests"
                else ["mix", "compile", "--warnings-as-errors", "--no-deps-check"]
            )
        else:
            if name == "tests":
                return CheckResult(
                    name=name,
                    status="incomplete",
                    summary="Elixir standalone ExUnit test suites require a mix.exs project layout.",
                )
            cmd = ["sh", "-c", 'files=$(find . -name "*.ex" | sort); test -n "$files" || exit 64; mkdir -p /tmp/ebin && elixirc -o /tmp/ebin $files']
        res = self._run_cmd(root, image, timeout, cmd, runner)
        return self._classify_result(
            name,
            res,
            missing_dep_tokens=("Hex is running in offline mode", "Could not find Hex", "Unchecked dependencies", "not available"),
            missing_dep_summary="Elixir Hex dependencies or Hex archive are not pre-cached in the offline container; derive an image from Dockerfile.checks.elixir with pre-fetched deps.",
        )


class ZigToolchain(_BaseExtendedToolchain):
    """Offline Zig 0.13 compiler and test toolchain."""

    name = "zig"
    _default_image = "sentinel-checks-zig:local"
    _diag_re = _ZIG_DIAG_RE
    _diag_rule = "zig-error"
    _diag_message = "Zig compiler diagnostic; run zig build/ast-check locally for details."
    _tmp_exec = True

    def detect(self, root: Path) -> bool:
        return (root / "build.zig").is_file() or _has_source(root, (".zig",), ("src",))

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        has_build_zig = (root / "build.zig").is_file()
        if name == "lint":
            cmd = ["sh", "-c", 'files=$(find . -name "*.zig" | sort); test -n "$files" || exit 64; for f in $files; do zig ast-check "$f" || exit 1; done']
        elif has_build_zig:
            cmd = ["zig", "build", "test"] if name == "tests" else ["zig", "build"]
        elif name == "tests":
            cmd = ["sh", "-c", 'files=$(find . -name "*.zig" | sort); test -n "$files" || exit 64; for f in $files; do zig test "$f" || exit 1; done']
        else:
            cmd = ["sh", "-c", 'files=$(find . -name "*.zig" | sort); test -n "$files" || exit 64; mkdir -p /tmp/zig_out && cd /tmp/zig_out && for f in $files; do zig build-obj -fno-emit-bin "/tmp/project/$f" || exit 1; done']
        res = self._run_cmd(root, image, timeout, cmd, runner)
        return self._classify_result(
            name,
            res,
            missing_dep_tokens=("unable to connect", "unable to discover remote", "lazy dependency", "NetworkUnreachable"),
            missing_dep_summary="Zig package dependencies in build.zig.zon are not pre-cached in the offline container.",
        )


class LuaToolchain(_BaseExtendedToolchain):
    """Offline Lua 5.4 bytecode check and test runner toolchain."""

    name = "lua"
    _default_image = "sentinel-checks-lua:local"
    _diag_re = _LUA_DIAG_RE
    _diag_rule = "luac-syntax"
    _diag_message = "Lua syntax diagnostic; run luac -p locally for details."

    def detect(self, root: Path) -> bool:
        return any(root.glob("*.rockspec")) or _has_source(root, (".lua",), ("src", "lua"))

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        if name == "tests":
            cmd = ["sh", "-c", 'tests=$(find . \\( -name "test_*.lua" -o -name "*_test.lua" \\) | sort); test -n "$tests" || exit 64; for t in $tests; do lua "$t" || exit 1; done']
        else:
            cmd = ["sh", "-c", 'files=$(find . -name "*.lua" | sort); test -n "$files" || exit 64; for f in $files; do luac -p "$f" || exit 1; done']
        res = self._run_cmd(root, image, timeout, cmd, runner)
        return self._classify_result(name, res)


class ShellToolchain(_BaseExtendedToolchain):
    """Offline POSIX Shell / Bash toolchain powered by shellcheck and bash -n."""

    name = "shell"
    _default_image = "sentinel-checks-shell:local"
    _diag_re = _SHELL_DIAG_RE
    _diag_rule = "shellcheck"
    _diag_message = "ShellCheck or Bash syntax diagnostic; inspect locally for details."

    def detect(self, root: Path) -> bool:
        return _has_source(root, (".sh", ".bash"), ("scripts", "bin"))

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        if name == "tests":
            cmd = ["sh", "-c", 'tests=$(find . \\( -name "test_*.sh" -o -name "*_test.sh" \\) | sort); test -n "$tests" || exit 64; for t in $tests; do bash "$t" || exit 1; done']
        elif name == "lint":
            cmd = ["sh", "-c", 'files=$(find . \\( -name "*.sh" -o -name "*.bash" \\) | sort); test -n "$files" || exit 64; shellcheck -f gcc $files']
        else:
            cmd = ["sh", "-c", 'files=$(find . \\( -name "*.sh" -o -name "*.bash" \\) | sort); test -n "$files" || exit 64; for f in $files; do bash -n "$f" || exit 1; done']
        res = self._run_cmd(root, image, timeout, cmd, runner)
        return self._classify_result(name, res)


class SolidityToolchain(_BaseExtendedToolchain):
    """Offline Solidity compiler toolchain (solcjs + explicit EVM test boundary)."""

    name = "solidity"
    _default_image = "sentinel-checks-solidity:local"
    _diag_re = _SOL_DIAG_RE
    _diag_rule = "solcjs-error"
    _diag_message = "Solidity compiler diagnostic; run solcjs/forge locally for details."

    def detect(self, root: Path) -> bool:
        return (
            (root / "foundry.toml").is_file()
            or (root / "hardhat.config.js").is_file()
            or (root / "hardhat.config.ts").is_file()
            or _has_source(root, (".sol",), ("contracts", "src"))
        )

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        if (root / "package-lock.json").is_file() or (root / "yarn.lock").is_file():
            return audit_lockfile(root, ecosystem="npm", querier=self._querier, timeout=timeout)
        return CheckResult(
            name="dependencies",
            status="incomplete",
            summary="Solidity static dependency audit requires package-lock.json or yarn.lock.",
        )

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        if name == "tests":
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Solidity EVM test execution requires Foundry (forge) or Hardhat runtime; offline container validates contract compilation via solcjs.",
            )
        cmd = [
            "sh",
            "-c",
            'files=$(find . -name "*.sol" | sort); test -n "$files" || exit 64; mkdir -p /tmp/sol_out && solcjs --bin --abi -o /tmp/sol_out $files',
        ]
        res = self._run_cmd(root, image, timeout, cmd, runner)
        return self._classify_result(
            name,
            res,
            missing_dep_tokens=("File import callback not supported", "Source \"@"),
            missing_dep_summary="External Solidity imports (e.g. @openzeppelin) are not pre-bundled in the repository/container.",
        )


class IacToolchain(_BaseExtendedToolchain):
    """Offline SQL/Dockerfile/HCL structural validation toolchain with explicit plan/apply boundary."""

    name = "iac"
    _default_image = "sentinel-checks-iac:local"
    _diag_re = _IAC_DIAG_RE
    _diag_rule = "iac-syntax"
    _diag_message = "SQL or Dockerfile syntax diagnostic; inspect locally for details."

    def detect(self, root: Path) -> bool:
        return (root / "Dockerfile").is_file() or _has_source(root, (".tf", ".hcl", ".sql"), ("infra", "terraform", "sql", "db"))

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        if name in {"tests", "build"}:
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Declarative IaC/SQL repositories rely on AST/security rules; full terraform plan or database migrations require external providers/credentials.",
            )
        has_dockerfile = (root / "Dockerfile").is_file() or any(root.glob("Dockerfile.*"))
        has_sql = _has_source(root, (".sql",), ("sql", "db"))
        has_hcl = _has_source(root, (".tf", ".hcl"), ("infra", "terraform"))
        if has_hcl and not has_dockerfile and not has_sql:
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Terraform/HCL validation requires provider plugins (`terraform validate`); SentinelPR Tree-sitter IaC rules remain active.",
            )
        cmd = [
            "sh",
            "-c",
            (
                'checked=0; '
                'for df in Dockerfile Dockerfile.*; do '
                '  if [ -f "$df" ]; then checked=1; grep -qE "^[[:space:]]*FROM[[:space:]]+" "$df" || { echo "$df:1: missing FROM instruction"; exit 1; }; fi; '
                'done; '
                'for sf in $(find . -name "*.sql" | sort); do '
                '  checked=1; err=$(sqlite3 :memory: < "$sf" 2>&1) || { echo "$sf:1: $err"; exit 1; }; '
                'done; '
                'test "$checked" = 1 || exit 64'
            ),
        ]
        res = self._run_cmd(root, image, timeout, cmd, runner)
        return self._classify_result(
            name,
            res,
            missing_dep_tokens=("SERIAL", "ENGINE=", "CREATE EXTENSION", "DELIMITER"),
            missing_dep_summary="SQL uses non-SQLite dialect extensions (Postgres/MySQL); static Tree-sitter SQL rules remain active.",
        )
