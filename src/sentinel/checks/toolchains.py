"""Pluggable offline container toolchain adapters for polyglot project validation."""

import json
from pathlib import Path, PurePosixPath
import re
from typing import Optional, Protocol

from sentinel.checks.lockfile_audit import VulnerabilityQuerier, audit_lockfile
from sentinel.checks.models import CheckIssue, CheckName, CheckResult
from sentinel.container import ContainerRunner, DockerContainerRunner

_SH_BOOTSTRAP = (
    "mkdir -p /tmp/project && "
    "tar -xf - -C /tmp/project && "
    "cd /tmp/project && "
    'exec "$@"'
)
_GO_BOOTSTRAP = (
    "mkdir -p /tmp/project && "
    "tar -xf - -C /tmp/project && "
    "(test -d /opt/gocache && cp -r /opt/gocache /tmp/gocache || true) && "
    "cd /tmp/project && "
    'exec "$@"'
)
_JAVA_BOOTSTRAP = (
    "mkdir -p /tmp/project && "
    "tar -xf - -C /tmp/project && "
    "(test -d /opt/m2 && cp -r /opt/m2 /tmp/m2 || true) && "
    "cd /tmp/project && "
    'exec "$@"'
)
_CSHARP_BOOTSTRAP = (
    "mkdir -p /tmp/project /tmp/.local/share/NuGet/Migrations && "
    "touch /tmp/.local/share/NuGet/Migrations/1 && "
    "tar -xf - -C /tmp/project && "
    "cd /tmp/project && "
    'exec "$@"'
)
_TS_ERROR_RE = re.compile(r"^(.+?)\((\d+),\d+\):\s+error\s+(TS\d+):", re.MULTILINE)
_GO_DIAG_RE = re.compile(r"^(?:\./)?(.+?\.go):(\d+)(?::\d+)?:\s+", re.MULTILINE)
_JAVA_DIAG_RE = re.compile(r"^\[ERROR\]\s+(.+?\.java):\[(\d+),\d+\]", re.MULTILINE)
_RUBY_DIAG_RE = re.compile(r"^(.+?\.rb):(\d+):", re.MULTILINE)
_PHP_DIAG_RE = re.compile(r"\bin\s+(.+?\.php)\s+on line\s+(\d+)", re.MULTILINE)
_CSHARP_DIAG_RE = re.compile(r"^(.+?\.cs)\((\d+),\d+\):\s+(?:error|warning)\s+(CS\d+):", re.MULTILINE)
_CPP_CHECK_RE = re.compile(r"^(.+?):(\d+):([A-Za-z0-9_.-]+)$", re.MULTILINE)
_CLANG_DIAG_RE = re.compile(r"^(.+?\.(?:c|h|cpp|cc|cxx|hpp|hh|hxx)):(\d+)(?::\d+)?:\s+(?:fatal )?error:", re.MULTILINE)
_CPP_MISSING_LIB_RE = re.compile(r"cannot find -l[A-Za-z0-9_+-]+")
_CPP_MISSING_SUBDIR_HEADER_RE = re.compile(
    r"fatal error:\s*['\"<]?[A-Za-z0-9_.-]+/[^'\"<>\s:]+\.(?:h|hpp|hh|hxx)['\">]?(?::\s*No such file or directory|\s+file not found)"
)
_CPP_MISSING_INCLUDE_RE = re.compile(
    r"fatal error:\s*['\"<]?[^'\"<>\s:]+['\">]?(?::\s*No such file or directory|\s+file not found)"
)
_UNSUPPORTED_CPP_BUILD_MARKERS: tuple[tuple[str, str], ...] = (
    ("meson.build", "Meson"),
    ("BUILD.bazel", "Bazel"),
    ("MODULE.bazel", "Bazel"),
    ("WORKSPACE.bazel", "Bazel"),
    ("WORKSPACE", "Bazel"),
    ("configure.ac", "Autotools"),
    ("configure.in", "Autotools"),
    ("xmake.lua", "XMake"),
    ("SConstruct", "SCons"),
    ("build.ninja", "Ninja"),
)
_UNSUPPORTED_ECOSYSTEM_MARKERS: tuple[tuple[str, str], ...] = (
    ("Package.swift", "Swift"),
    ("mix.exs", "Elixir"),
    ("pubspec.yaml", "Dart/Flutter"),
    ("build.zig", "Zig"),
    ("stack.yaml", "Haskell"),
    ("Project.toml", "Julia"),
)


def _detect_unsupported_cpp_build(root: Path) -> Optional[tuple[str, str]]:
    for filename, system_name in _UNSUPPORTED_CPP_BUILD_MARKERS:
        if (root / filename).is_file():
            return (system_name, filename)
    return None


def _is_cpp_missing_third_party_dep(text: str) -> bool:
    if any(
        tok in text
        for tok in (
            "Could NOT find ",
            "Could not find a package configuration file provided by",
            'By not providing "Find',
            "was not found in the pkg-config search path",
            "No package '",
        )
    ):
        return True
    return bool(_CPP_MISSING_LIB_RE.search(text) or _CPP_MISSING_SUBDIR_HEADER_RE.search(text))


def _is_cpp_missing_include(text: str) -> bool:
    return _CPP_MISSING_INCLUDE_RE.search(text) is not None


def detect_unsupported_ecosystem(root: Path) -> Optional[tuple[str, str]]:
    """Identify known unsupported project ecosystems when no registered toolchain matches."""
    if any(adapter.detect(root) for adapter in _TOOLCHAINS.values()):
        return None
    for filename, eco_name in _UNSUPPORTED_ECOSYSTEM_MARKERS:
        if (root / filename).is_file():
            return (eco_name, filename)
    return None


def _offline_dep_incomplete(
    name: CheckName,
    res,
    tokens: tuple[str, ...],
    summary: str,
) -> Optional[CheckResult]:
    if res.returncode in (0, 78, 124, 125, 126, 127) or res.unavailable or res.timed_out:
        return None
    raw_text = res.stdout.decode("utf-8", errors="replace")
    if any(tok in raw_text for tok in tokens):
        return CheckResult(name=name, status="incomplete", summary=summary)
    return None


class CheckToolchainAdapter(Protocol):
    """Language/ecosystem validation adapter running checks strictly in offline containers."""

    name: str

    def detect(self, root: Path) -> bool:
        ...

    def default_image(self) -> str:
        ...

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        ...

    def audit_dependencies(
        self,
        root: Path,
        requirements: str,
        timeout: int,
    ) -> CheckResult:
        ...


def _safe_rel_path(raw_path: str) -> Optional[str]:
    cleaned = raw_path.strip().removeprefix("/tmp/project/").removeprefix("./")
    if not cleaned:
        return None
    posix = PurePosixPath(cleaned)
    if posix.is_absolute() or ".." in posix.parts:
        return None
    return posix.as_posix()


_SHELL_NOT_FOUND_RE = re.compile(
    r"(?m)^(?:/bin/)?(?:sh|ash|bash|dash|env):.*(?:command not found|not found|No such file or directory)"
)
_DOCKER_IMG_ERR_RE = re.compile(r"(?m)^(?:docker:|Unable to find image|Error response from daemon:.*No such image)")


def _common_container_guard(name: CheckName, res) -> Optional[CheckResult]:
    if res.unavailable:
        return CheckResult(
            name=name,
            status="incomplete",
            summary="Docker engine is unavailable; no target check ran and no host fallback was used.",
        )
    if res.timed_out:
        return CheckResult(name=name, status="incomplete", summary="Check timed out; disposable container removed.")
    text = res.stdout.decode("utf-8", errors="replace")
    if res.returncode != 0 and text.lstrip().lower().startswith((
        "failed to connect to the docker api",
        "docker: error during connect",
        "error during connect",
        "cannot connect to the docker daemon",
    )):
        return CheckResult(
            name=name,
            status="incomplete",
            summary="Docker engine is unavailable; no target check ran and no host fallback was used.",
        )
    if res.returncode in (78, 125, 126, 127) or (
        res.returncode != 0
        and (
            _SHELL_NOT_FOUND_RE.search(text) is not None
            or _DOCKER_IMG_ERR_RE.search(text) is not None
            or any(
                tok in text
                for tok in (
                    "no Go files in",
                    "no matching package named",
                    "in offline mode",
                    "No such image",
                    "Cannot find module 'eslint'",
                    "Cannot find module 'typescript'",
                    "Cannot find module '/opt/",
                )
            )
        )
    ):
        return CheckResult(
            name=name,
            status="incomplete",
            summary="Container, toolchain binary, or prepared offline dependency cache is unavailable. Verify the check image.",
        )
    if res.returncode == 124:
        return CheckResult(name=name, status="incomplete", summary="Tool output exceeded the diagnostic budget.")
    return None


class PythonToolchain:
    """Default Python toolchain delegating to SentinelPR's existing Ruff/mypy/pytest/pip-audit runner."""

    name = "python"

    def detect(self, root: Path) -> bool:
        return any((root / marker).is_file() for marker in ("pyproject.toml", "setup.py", "setup.cfg", "requirements-audit.txt"))

    def default_image(self) -> str:
        return "sentinel-checks:local"

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        from sentinel.checks.runner import container_check

        return container_check(name, root, image, timeout, requirements=requirements, runner=runner)

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        from sentinel.checks.runner import audit_dependencies

        return audit_dependencies(root, requirements, timeout)


class NodeTSToolchain:
    """Offline container toolchain for Node.js / TypeScript projects (eslint, tsc, npm test)."""

    name = "node"

    def __init__(self, querier: Optional[VulnerabilityQuerier] = None):
        self._querier = querier

    _COMMANDS = {
        "lint": ["env", "HOME=/tmp", "CI=true", "eslint", "--no-error-on-unmatched-pattern", "--ext", ".js,.jsx,.ts,.tsx,.mjs,.cjs", "--format", "json", "."],
        "types": ["env", "HOME=/tmp", "CI=true", "tsc", "--noEmit", "--pretty", "false"],
        "tests": ["env", "HOME=/tmp", "CI=true", "npm", "test"],
        "build": ["env", "HOME=/tmp", "CI=true", "tsc", "--noEmit"],
    }

    def detect(self, root: Path) -> bool:
        return (root / "package.json").is_file()

    def default_image(self) -> str:
        return "sentinel-checks-node:local"

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        active_runner = runner or DockerContainerRunner()
        res = active_runner.run(
            image=image,
            files=root,
            command=["-c", _SH_BOOTSTRAP, "sentinel-node", *self._COMMANDS[name]],
            timeout=timeout,
            entrypoint="sh",
            memory="1g",
            cpus="1",
            max_output_bytes=1_000_000,
        )
        guarded = _common_container_guard(name, res)
        if guarded is not None:
            return guarded
        if res.returncode == 0:
            return CheckResult(name=name, status="passed", summary="Node/TS tool completed successfully in an offline container.")

        text = res.stdout.decode("utf-8", errors="replace")
        if name == "lint":
            if "ESLint couldn't find a configuration file" in text or "No ESLint configuration found" in text:
                return CheckResult(
                    name=name,
                    status="incomplete",
                    summary="ESLint configuration file not found in repository; configure ESLint to enable offline linting.",
                )
            issues = _parse_eslint_json(text)
            if issues is None:
                return CheckResult(name=name, status="error", summary="ESLint returned malformed JSON diagnostics.")
            return CheckResult(
                name=name,
                status="failed",
                summary="ESLint reported code diagnostics. Run ESLint locally for details; raw output is withheld.",
                issues=issues,
            )
        if name == "types":
            if "tsc: The TypeScript Compiler" in text or "Cannot find a tsconfig.json" in text:
                return CheckResult(
                    name=name,
                    status="incomplete",
                    summary="No tsconfig.json found in repository; TypeScript compilation check skipped.",
                )
            issues = [
                CheckIssue(rule=rule, message="TypeScript compiler diagnostic; run tsc locally for details.", path=path, line=int(line))
                for raw_path, line, rule in _TS_ERROR_RE.findall(text)
                if (path := _safe_rel_path(raw_path)) is not None
            ]
            return CheckResult(
                name=name,
                status="failed",
                summary="TypeScript compiler reported diagnostics. Run tsc locally for details; raw output is withheld.",
                issues=issues,
            )
        if name == "tests":
            return CheckResult(
                name=name,
                status="failed",
                summary="The Node/TS test suite reported failures. Raw test output is withheld to protect credentials.",
            )
        if name == "build":
            if "tsc: The TypeScript Compiler" in text or "Cannot find a tsconfig.json" in text:
                return CheckResult(
                    name=name,
                    status="incomplete",
                    summary="No tsconfig.json found in repository; TypeScript compilation check skipped.",
                )
            return CheckResult(
                name=name,
                status="failed",
                summary="The Node/TS project failed compilation/build in the prepared offline container.",
            )
        return CheckResult(name=name, status="error", summary=f"Node/TS check exited with code {res.returncode}.")

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        return audit_lockfile(root, ecosystem="npm", querier=self._querier, timeout=timeout)


def _parse_eslint_json(text: str) -> Optional[list[CheckIssue]]:
    try:
        payload = json.loads(text)
    except ValueError:
        return None
    if not isinstance(payload, list):
        return None
    issues: list[CheckIssue] = []
    for file_entry in payload:
        if not isinstance(file_entry, dict):
            return None
        path = _safe_rel_path(str(file_entry.get("filePath", "")))
        for msg in file_entry.get("messages", []):
            if not isinstance(msg, dict):
                continue
            if int(msg.get("severity", 0)) < 1:
                continue
            rule = str(msg.get("ruleId") or "eslint-syntax")
            line = msg.get("line")
            if path is not None and isinstance(line, int) and line >= 1:
                issues.append(CheckIssue(rule=rule, message="Lint violation; run ESLint locally for details.", path=path, line=line))
    return issues


class GoToolchain:
    """Offline container toolchain for Go modules (go vet, go build, go test)."""

    name = "go"

    def __init__(self, querier: Optional[VulnerabilityQuerier] = None):
        self._querier = querier

    _COMMANDS = {
        "lint": ["env", "HOME=/tmp", "GOCACHE=/tmp/gocache", "GOPROXY=off", "GOSUMDB=off", "go", "vet", "./..."],
        "types": ["env", "HOME=/tmp", "GOCACHE=/tmp/gocache", "GOPROXY=off", "GOSUMDB=off", "go", "build", "./..."],
        "tests": ["env", "HOME=/tmp", "GOCACHE=/tmp/gocache", "GOPROXY=off", "GOSUMDB=off", "go", "test", "-count=1", "./..."],
        "build": ["env", "HOME=/tmp", "GOCACHE=/tmp/gocache", "GOPROXY=off", "GOSUMDB=off", "go", "build", "-o", "/tmp/sentinel-go-build", "./..."],
    }

    def detect(self, root: Path) -> bool:
        return (root / "go.mod").is_file()

    def default_image(self) -> str:
        return "sentinel-checks-go:local"

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        active_runner = runner or DockerContainerRunner()
        res = active_runner.run(
            image=image,
            files=root,
            command=["-c", _GO_BOOTSTRAP, "sentinel-go", *self._COMMANDS[name]],
            timeout=timeout,
            entrypoint="sh",
            memory="1g",
            cpus="1",
            max_output_bytes=1_000_000,
            tmp_exec=True,
        )
        dep_inc = _offline_dep_incomplete(
            name,
            res,
            ("module lookup disabled by GOPROXY=off", "missing go.sum entry", "cannot find module providing package"),
            "Go module dependencies are not vendored or pre-cached in the offline container. Vendor modules or build a derived image from Dockerfile.checks.go and pass --check-image.",
        )
        if dep_inc is not None:
            return dep_inc
        guarded = _common_container_guard(name, res)
        if guarded is not None:
            return guarded
        if res.returncode == 0:
            return CheckResult(name=name, status="passed", summary="Go tool completed successfully in an offline container.")

        text = res.stdout.decode("utf-8", errors="replace")
        if name in {"lint", "types"}:
            rule_name = "go-vet" if name == "lint" else "go-compile"
            issues = [
                CheckIssue(rule=rule_name, message="Go diagnostic; run go vet/build locally for details.", path=path, line=int(line))
                for raw_path, line in _GO_DIAG_RE.findall(text)
                if (path := _safe_rel_path(raw_path)) is not None
            ]
            return CheckResult(
                name=name,
                status="failed",
                summary=f"Go {name} reported diagnostics. Run Go tools locally for details; raw output is withheld.",
                issues=issues,
            )
        if name == "tests":
            return CheckResult(
                name=name,
                status="failed",
                summary="The Go test suite reported failures. Raw test output is withheld to protect credentials.",
            )
        if name == "build":
            return CheckResult(
                name=name,
                status="failed",
                summary="The Go module failed to build in the prepared offline container.",
            )
        return CheckResult(name=name, status="error", summary=f"Go check exited with code {res.returncode}.")

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        return audit_lockfile(root, ecosystem="go", querier=self._querier, timeout=timeout)


def _parse_cargo_json(text: str) -> list[CheckIssue]:
    issues: list[CheckIssue] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("reason") != "compiler-message":
            continue
        msg = event.get("message") or {}
        level = msg.get("level")
        if level not in {"error", "warning"}:
            continue
        code = ((msg.get("code") or {}).get("code")) or f"cargo-{level}"
        spans = msg.get("spans") or []
        primary = next((s for s in spans if s.get("is_primary")), spans[0] if spans else None)
        if not isinstance(primary, dict):
            continue
        path = _safe_rel_path(str(primary.get("file_name", "")))
        row = primary.get("line_start")
        if path is not None and isinstance(row, int) and row >= 1:
            issues.append(CheckIssue(rule=str(code), message="Cargo diagnostic; run cargo check/clippy locally for details.", path=path, line=row))
    return issues


class RustToolchain:
    """Offline container toolchain for Rust Cargo crates (clippy, check, test, build)."""

    name = "rust"

    def __init__(self, querier: Optional[VulnerabilityQuerier] = None):
        self._querier = querier

    _COMMANDS = {
        "lint": ["env", "HOME=/tmp", "CARGO_NET_OFFLINE=true", "CARGO_TARGET_DIR=/tmp/target", "cargo", "clippy", "--offline", "--message-format=json", "--", "-D", "warnings"],
        "types": ["env", "HOME=/tmp", "CARGO_NET_OFFLINE=true", "CARGO_TARGET_DIR=/tmp/target", "cargo", "check", "--offline", "--message-format=json"],
        "tests": ["env", "HOME=/tmp", "CARGO_NET_OFFLINE=true", "CARGO_TARGET_DIR=/tmp/target", "cargo", "test", "--offline"],
        "build": ["env", "HOME=/tmp", "CARGO_NET_OFFLINE=true", "CARGO_TARGET_DIR=/tmp/target", "cargo", "build", "--offline"],
    }

    def detect(self, root: Path) -> bool:
        return (root / "Cargo.toml").is_file()

    def default_image(self) -> str:
        return "sentinel-checks-rust:local"

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        active_runner = runner or DockerContainerRunner()
        res = active_runner.run(
            image=image,
            files=root,
            command=["-c", _SH_BOOTSTRAP, "sentinel-rust", *self._COMMANDS[name]],
            timeout=timeout,
            entrypoint="sh",
            memory="2g",
            cpus="1",
            max_output_bytes=1_000_000,
            tmp_exec=True,
        )
        dep_inc = _offline_dep_incomplete(
            name,
            res,
            (
                "failed to select a version for",
                "attempting to make an HTTP request, but --offline was specified",
                "cannot be resolved because offline",
            ),
            "Rust crate dependencies are not vendored or pre-cached in the offline container. Pre-vendor crates in a derived image from Dockerfile.checks.rust and pass --check-image.",
        )
        if dep_inc is not None:
            return dep_inc
        guarded = _common_container_guard(name, res)
        if guarded is not None:
            return guarded
        if res.returncode == 0:
            return CheckResult(name=name, status="passed", summary="Rust Cargo tool completed successfully in an offline container.")

        text = res.stdout.decode("utf-8", errors="replace")
        if name in {"lint", "types"}:
            return CheckResult(
                name=name,
                status="failed",
                summary=f"Cargo {name} reported diagnostics. Run cargo locally for details; raw output is withheld.",
                issues=_parse_cargo_json(text),
            )
        if name == "tests":
            return CheckResult(
                name=name,
                status="failed",
                summary="The Rust test suite reported failures. Raw test output is withheld to protect credentials.",
            )
        if name == "build":
            return CheckResult(
                name=name,
                status="failed",
                summary="The Rust crate failed to build in the prepared offline container.",
            )
        return CheckResult(name=name, status="error", summary=f"Rust check exited with code {res.returncode}.")

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        return audit_lockfile(root, ecosystem="cargo", querier=self._querier, timeout=timeout)


class JavaToolchain:
    """Offline container toolchain for Maven Java projects (mvn -B -o)."""

    name = "java"

    def __init__(self, querier: Optional[VulnerabilityQuerier] = None):
        self._querier = querier

    _COMMANDS = {
        "lint": ["env", "HOME=/tmp", "mvn", "-B", "-o", "-Dmaven.repo.local=/tmp/m2", "test-compile"],
        "types": ["env", "HOME=/tmp", "mvn", "-B", "-o", "-Dmaven.repo.local=/tmp/m2", "test-compile"],
        "tests": ["env", "HOME=/tmp", "mvn", "-B", "-o", "-Dmaven.repo.local=/tmp/m2", "test"],
        "build": ["env", "HOME=/tmp", "mvn", "-B", "-o", "-Dmaven.repo.local=/tmp/m2", "package", "-DskipTests"],
    }

    def detect(self, root: Path) -> bool:
        return any((root / marker).is_file() for marker in ("pom.xml", "build.gradle", "build.gradle.kts", "build.sbt"))

    def default_image(self) -> str:
        return "sentinel-checks-java:local"

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        if not (root / "pom.xml").is_file():
            if (root / "build.sbt").is_file():
                return CheckResult(
                    name=name,
                    status="incomplete",
                    summary="SBT (build.sbt) offline container validation is not yet configured; pom.xml is required for Maven offline checks.",
                )
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Gradle offline container validation is not yet configured; pom.xml is required for Maven offline checks.",
            )
        active_runner = runner or DockerContainerRunner()
        res = active_runner.run(
            image=image,
            files=root,
            command=["-c", _JAVA_BOOTSTRAP, "sentinel-java", *self._COMMANDS[name]],
            timeout=timeout,
            entrypoint="sh",
            memory="2g",
            cpus="1",
            max_output_bytes=1_000_000,
        )
        dep_inc = _offline_dep_incomplete(
            name,
            res,
            (
                "The following artifacts could not be resolved",
                "not cached in the local repository",
                "Cannot access",
            ),
            "Required Maven artifacts are not pre-cached in the offline container (/opt/m2). Build a derived image from Dockerfile.checks.java with dependencies pre-fetched and pass --check-image.",
        )
        if dep_inc is not None:
            return dep_inc
        guarded = _common_container_guard(name, res)
        if guarded is not None:
            return guarded
        if res.returncode == 0:
            return CheckResult(name=name, status="passed", summary="Java Maven tool completed successfully in an offline container.")

        text = res.stdout.decode("utf-8", errors="replace")
        if name in {"lint", "types"}:
            issues = [
                CheckIssue(rule="javac-error", message="Java compilation diagnostic; run mvn test-compile locally for details.", path=path, line=int(line))
                for raw_path, line in _JAVA_DIAG_RE.findall(text)
                if (path := _safe_rel_path(raw_path)) is not None
            ]
            return CheckResult(
                name=name,
                status="failed",
                summary=f"Maven {name} reported diagnostics. Run Maven locally for details; raw output is withheld.",
                issues=issues,
            )
        if name == "tests":
            return CheckResult(
                name=name,
                status="failed",
                summary="The Java test suite reported failures. Raw test output is withheld to protect credentials.",
            )
        if name == "build":
            return CheckResult(
                name=name,
                status="failed",
                summary="The Java project failed to build in the prepared offline container.",
            )
        return CheckResult(name=name, status="error", summary=f"Java check exited with code {res.returncode}.")

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        return audit_lockfile(root, ecosystem="maven", querier=self._querier, timeout=timeout)


class RubyToolchain:
    """Offline container toolchain for Ruby projects (ruby -wc syntax/warnings and test runner)."""

    name = "ruby"

    def __init__(self, querier: Optional[VulnerabilityQuerier] = None):
        self._querier = querier

    _COMMANDS = {
        "lint": [
            "env",
            "HOME=/tmp",
            "ruby",
            "-e",
            'exit(Dir.glob("**/*.rb").sort.all? { |f| system("ruby", "-wc", f) } ? 0 : 1)',
        ],
        "types": [
            "env",
            "HOME=/tmp",
            "ruby",
            "-e",
            'exit(Dir.glob("**/*.rb").sort.all? { |f| system("ruby", "-c", f) } ? 0 : 1)',
        ],
        "build": [
            "env",
            "HOME=/tmp",
            "ruby",
            "-e",
            'exit(Dir.glob("**/*.rb").sort.all? { |f| system("ruby", "-c", f) } ? 0 : 1)',
        ],
        "tests": [
            "env",
            "HOME=/tmp",
            "ruby",
            "-e",
            'files = (Dir.glob("{test,spec}/**/*_{test,spec}.rb") + Dir.glob("*_{test,spec}.rb") + Dir.glob("{test,spec}/**/test_*.rb")).uniq.sort; puts("SENTINEL_NO_TESTS") || exit(0) if files.empty?; exit(files.all? { |f| system("ruby", "-Ilib:test:spec", f) } ? 0 : 1)',
        ],
    }

    def detect(self, root: Path) -> bool:
        return any((root / marker).is_file() for marker in ("Gemfile", "Gemfile.lock", "Rakefile")) or any(
            root.glob("*.gemspec")
        )

    def default_image(self) -> str:
        return "sentinel-checks-ruby:local"

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        active_runner = runner or DockerContainerRunner()
        res = active_runner.run(
            image=image,
            files=root,
            command=["-c", _SH_BOOTSTRAP, "sentinel-ruby", *self._COMMANDS[name]],
            timeout=timeout,
            entrypoint="sh",
            memory="1g",
            cpus="1",
            max_output_bytes=1_000_000,
        )
        dep_inc = _offline_dep_incomplete(
            name,
            res,
            ("LoadError", "cannot load such file"),
            "Required Ruby gems are not pre-installed in the offline container. Build a derived image from Dockerfile.checks.ruby with project gems and pass --check-image.",
        )
        if dep_inc is not None:
            return dep_inc
        guarded = _common_container_guard(name, res)
        if guarded is not None:
            return guarded
        text = res.stdout.decode("utf-8", errors="replace")
        if name == "tests" and "SENTINEL_NO_TESTS" in text:
            return CheckResult(name=name, status="incomplete", summary="No Ruby test files found in repository.")
        if res.returncode == 0:
            return CheckResult(name=name, status="passed", summary="Ruby tool completed successfully in an offline container.")

        if name in {"lint", "types"}:
            issues = [
                CheckIssue(rule=f"ruby-{name}", message="Ruby diagnostic; run ruby -wc locally for details.", path=path, line=int(line))
                for raw_path, line in _RUBY_DIAG_RE.findall(text)
                if (path := _safe_rel_path(raw_path)) is not None
            ]
            return CheckResult(
                name=name,
                status="failed",
                summary=f"Ruby {name} reported diagnostics. Run ruby -wc locally for details; raw output is withheld.",
                issues=issues,
            )
        if name == "tests":
            return CheckResult(
                name=name,
                status="failed",
                summary="The Ruby test suite reported failures. Raw test output is withheld to protect credentials.",
            )
        if name == "build":
            return CheckResult(
                name=name,
                status="failed",
                summary="The Ruby project failed syntax verification in the prepared offline container.",
            )
        return CheckResult(name=name, status="error", summary=f"Ruby check exited with code {res.returncode}.")

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        return audit_lockfile(root, ecosystem="rubygems", querier=self._querier, timeout=timeout)


class PhpToolchain:
    """Offline container toolchain for PHP projects (php -l and standalone/phpunit tests)."""

    name = "php"

    def __init__(self, querier: Optional[VulnerabilityQuerier] = None):
        self._querier = querier

    _LINT_SCRIPT = (
        '$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(".")); '
        "$rc = 0; "
        "foreach ($it as $f) { "
        '$p = $f->getPathname(); '
        'if (substr($p, -4) !== ".php" || strpos($p, "/vendor/") !== false) continue; '
        'exec("php -l " . escapeshellarg($p) . " 2>&1", $out, $code); '
        'if ($code !== 0) { echo implode("\n", $out) . "\n"; $rc = 1; } '
        "$out = []; "
        "} exit($rc);"
    )
    _TEST_SCRIPT = (
        'if (is_file("vendor/bin/phpunit")) { passthru("php vendor/bin/phpunit", $rc); exit($rc); } '
        '$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(".")); '
        "$tests = []; "
        "foreach ($it as $f) { "
        '$p = $f->getPathname(); '
        '$b = basename($p); '
        'if (substr($b, -8) === "Test.php" || strncmp($b, "test_", 5) === 0) $tests[] = $p; '
        "} sort($tests); "
        'if (!$tests) { echo "SENTINEL_NO_TESTS\n"; exit(0); } '
        "$rc = 0; "
        "foreach ($tests as $t) { "
        'passthru("php -d zend.assertions=1 -d assert.exception=1 " . escapeshellarg($t), $c); '
        "if ($c !== 0) $rc = 1; "
        "} exit($rc);"
    )

    _COMMANDS = {
        "lint": ["env", "HOME=/tmp", "php", "-r", _LINT_SCRIPT],
        "types": ["env", "HOME=/tmp", "php", "-r", _LINT_SCRIPT],
        "build": ["env", "HOME=/tmp", "php", "-r", _LINT_SCRIPT],
        "tests": ["env", "HOME=/tmp", "php", "-r", _TEST_SCRIPT],
    }

    def detect(self, root: Path) -> bool:
        return any((root / marker).is_file() for marker in ("composer.json", "composer.lock"))

    def default_image(self) -> str:
        return "sentinel-checks-php:local"

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        active_runner = runner or DockerContainerRunner()
        res = active_runner.run(
            image=image,
            files=root,
            command=["-c", _SH_BOOTSTRAP, "sentinel-php", *self._COMMANDS[name]],
            timeout=timeout,
            entrypoint="sh",
            memory="1g",
            cpus="1",
            max_output_bytes=1_000_000,
        )
        dep_inc = _offline_dep_incomplete(
            name,
            res,
            ("Failed opening required", "vendor/autoload.php"),
            "Required PHP Composer packages are not pre-installed in the offline container. Vendor dependencies or build a derived image from Dockerfile.checks.php and pass --check-image.",
        )
        if dep_inc is not None:
            return dep_inc
        guarded = _common_container_guard(name, res)
        if guarded is not None:
            return guarded
        text = res.stdout.decode("utf-8", errors="replace")
        if name == "tests" and "SENTINEL_NO_TESTS" in text:
            return CheckResult(name=name, status="incomplete", summary="No PHP test files found in repository.")
        if res.returncode == 0:
            return CheckResult(name=name, status="passed", summary="PHP tool completed successfully in an offline container.")

        if name in {"lint", "types"}:
            issues = [
                CheckIssue(rule="php-lint", message="PHP diagnostic; run php -l locally for details.", path=path, line=int(line))
                for raw_path, line in _PHP_DIAG_RE.findall(text)
                if (path := _safe_rel_path(raw_path)) is not None
            ]
            return CheckResult(
                name=name,
                status="failed",
                summary=f"PHP {name} reported diagnostics. Run php -l locally for details; raw output is withheld.",
                issues=issues,
            )
        if name == "tests":
            return CheckResult(
                name=name,
                status="failed",
                summary="The PHP test suite reported failures. Raw test output is withheld to protect credentials.",
            )
        if name == "build":
            return CheckResult(
                name=name,
                status="failed",
                summary="The PHP project failed syntax verification in the prepared offline container.",
            )
        return CheckResult(name=name, status="error", summary=f"PHP check exited with code {res.returncode}.")

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        return audit_lockfile(root, ecosystem="packagist", querier=self._querier, timeout=timeout)


class CSharpToolchain:
    """Offline container toolchain for C# / .NET projects (dotnet build & dotnet test)."""

    name = "csharp"

    def __init__(self, querier: Optional[VulnerabilityQuerier] = None):
        self._querier = querier

    _ENV_ARGS = (
        "env",
        "HOME=/tmp",
        "DOTNET_CLI_HOME=/tmp",
        "NUGET_PACKAGES=/opt/nuget",
        "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1",
        "DOTNET_NOLOGO=1",
        "DOTNET_CLI_TELEMETRY_OPTOUT=1",
    )
    _COMMANDS = {
        "lint": [*_ENV_ARGS, "dotnet", "build", "--nologo", "--source", "/opt/nuget"],
        "types": [*_ENV_ARGS, "dotnet", "build", "--nologo", "--source", "/opt/nuget"],
        "build": [*_ENV_ARGS, "dotnet", "build", "--nologo", "--source", "/opt/nuget"],
        "tests": [*_ENV_ARGS, "dotnet", "test", "--nologo", "-p:RestoreSources=/opt/nuget"],
    }

    def detect(self, root: Path) -> bool:
        return any(root.glob("*.csproj")) or any(root.glob("*.sln")) or (root / "Directory.Build.props").is_file()

    def default_image(self) -> str:
        return "sentinel-checks-csharp:local"

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        active_runner = runner or DockerContainerRunner()
        res = active_runner.run(
            image=image,
            files=root,
            command=["-c", _CSHARP_BOOTSTRAP, "sentinel-csharp", *self._COMMANDS[name]],
            timeout=timeout,
            entrypoint="sh",
            memory="2g",
            cpus="1",
            max_output_bytes=1_000_000,
            tmp_exec=True,
        )
        guarded = _common_container_guard(name, res)
        if guarded is not None:
            return guarded
        text = res.stdout.decode("utf-8", errors="replace")
        if res.returncode != 0 and any(code in text for code in ("NU1004", "NU1101", "NU1301", "NETSDK1004")):
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Required NuGet packages or restore assets are unavailable in the prepared offline container.",
            )
        if name == "tests" and (
            "No test is available" in text
            or "No test matches" in text
            or "does not have a test adapter" in text
        ):
            return CheckResult(name=name, status="incomplete", summary="No .NET test cases were discovered in repository.")
        if res.returncode == 0:
            return CheckResult(name=name, status="passed", summary="C# .NET tool completed successfully in an offline container.")

        if name in {"lint", "types"}:
            issues = [
                CheckIssue(rule=rule, message="C# compiler diagnostic; run dotnet build locally for details.", path=path, line=int(line))
                for raw_path, line, rule in _CSHARP_DIAG_RE.findall(text)
                if (path := _safe_rel_path(raw_path)) is not None
            ]
            return CheckResult(
                name=name,
                status="failed",
                summary=f".NET {name} reported diagnostics. Run dotnet build locally for details; raw output is withheld.",
                issues=issues,
            )
        if name == "tests":
            return CheckResult(
                name=name,
                status="failed",
                summary="The .NET test suite reported failures. Raw test output is withheld to protect credentials.",
            )
        if name == "build":
            return CheckResult(
                name=name,
                status="failed",
                summary="The C# project failed to build in the prepared offline container.",
            )
        return CheckResult(name=name, status="error", summary=f"C# check exited with code {res.returncode}.")

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        return audit_lockfile(root, ecosystem="nuget", querier=self._querier, timeout=timeout)


def _classify_cpp_container_result(name: CheckName, root: Path, res) -> CheckResult:
    """Classify offline C/C++ container output into structured CheckResult without mutating inputs."""
    raw_text = res.stdout.decode("utf-8", errors="replace")
    if res.returncode not in (0, 78, 124, 125, 126, 127) and not res.unavailable and not res.timed_out:
        if name in {"build", "tests", "types"} and _is_cpp_missing_third_party_dep(raw_text):
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Missing third-party C/C++ headers or libraries in the offline container. Build a derived image from Dockerfile.checks.cpp with project dependencies and pass --check-image.",
            )
        if (
            name == "types"
            and (
                (root / "CMakeLists.txt").is_file()
                or (root / "Makefile").is_file()
                or _detect_unsupported_cpp_build(root) is not None
            )
            and _is_cpp_missing_include(raw_text)
        ):
            return CheckResult(
                name=name,
                status="incomplete",
                summary="C/C++ syntax check could not resolve custom include paths without compile_commands.json; rely on CMake/Make build or supply a prepared --check-image.",
            )
    guarded = _common_container_guard(name, res)
    if guarded is not None:
        return guarded
    if name == "build" and "SENTINEL_NO_BUILD" in raw_text:
        unsupported = _detect_unsupported_cpp_build(root)
        if unsupported is not None:
            return CheckResult(
                name=name,
                status="incomplete",
                summary=f"Detected unsupported C/C++ build system ({unsupported[0]}: {unsupported[1]}). Built-in offline C/C++ checks support CMakeLists.txt and Makefile; supply a custom --check-image or run build in project CI.",
            )
        return CheckResult(name=name, status="incomplete", summary="No CMakeLists.txt or Makefile found for offline C/C++ build.")
    if name == "tests" and ("SENTINEL_NO_TESTS" in raw_text or "No tests were found" in raw_text):
        unsupported = _detect_unsupported_cpp_build(root)
        if unsupported is not None and "SENTINEL_NO_TESTS" in raw_text:
            return CheckResult(
                name=name,
                status="incomplete",
                summary=f"Detected unsupported C/C++ build system ({unsupported[0]}: {unsupported[1]}). Built-in offline C/C++ tests support CTest and Makefile; supply a custom --check-image or run tests in project CI.",
            )
        return CheckResult(name=name, status="incomplete", summary="No C/C++ CTest or Makefile test target found in repository.")
    if res.returncode == 0:
        return CheckResult(name=name, status="passed", summary="C/C++ tool completed successfully in an offline container.")

    if name == "lint":
        issues = [
            CheckIssue(rule=rule, message="C/C++ static analysis diagnostic; run cppcheck locally for details.", path=path, line=int(line))
            for raw_path, line, rule in _CPP_CHECK_RE.findall(raw_text)
            if (path := _safe_rel_path(raw_path)) is not None
        ]
        return CheckResult(
            name=name,
            status="failed",
            summary="C/C++ static analysis reported diagnostics. Run cppcheck locally for details; raw output is withheld.",
            issues=issues,
        )
    if name == "types":
        issues = [
            CheckIssue(rule="clang-error", message="C/C++ compiler diagnostic; run clang locally for details.", path=path, line=int(line))
            for raw_path, line in _CLANG_DIAG_RE.findall(raw_text)
            if (path := _safe_rel_path(raw_path)) is not None
        ]
        return CheckResult(
            name=name,
            status="failed",
            summary="C/C++ syntax/type check reported diagnostics. Run clang locally for details; raw output is withheld.",
            issues=issues,
        )
    if name == "tests":
        return CheckResult(
            name=name,
            status="failed",
            summary="The C/C++ test suite reported failures. Raw test output is withheld to protect credentials.",
        )
    if name == "build":
        return CheckResult(
            name=name,
            status="failed",
            summary="The C/C++ project failed to build in the prepared offline container.",
        )
    return CheckResult(name=name, status="error", summary=f"C/C++ check exited with code {res.returncode}.")


class CppToolchain:
    """Offline container toolchain for C/C++ projects (cppcheck, clang syntax check, cmake/ctest/make)."""

    name = "cpp"

    def __init__(self, querier: Optional[VulnerabilityQuerier] = None):
        self._querier = querier

    _TYPES_CMD = (
        "rc=0; "
        'for f in $(find . -type f \\( -name "*.c" -o -name "*.cpp" -o -name "*.cc" -o -name "*.cxx" \\) | sort); do '
        'case "$f" in *.c) clang -fsyntax-only "$f" || rc=1 ;; *) clang++ -std=c++20 -fsyntax-only "$f" || rc=1 ;; esac; '
        "done; exit $rc"
    )
    _BUILD_CMD = (
        "if [ -f CMakeLists.txt ]; then cmake -S . -B /tmp/build && cmake --build /tmp/build; "
        "elif [ -f Makefile ]; then make; "
        'else echo "SENTINEL_NO_BUILD"; fi'
    )
    _TEST_CMD = (
        "if [ -f CMakeLists.txt ]; then cmake -S . -B /tmp/build && cmake --build /tmp/build && ctest --test-dir /tmp/build --output-on-failure; "
        "elif [ -f Makefile ]; then make test; "
        'else echo "SENTINEL_NO_TESTS"; fi'
    )

    _COMMANDS = {
        "lint": [
            "env",
            "HOME=/tmp",
            "cppcheck",
            "--enable=warning,performance,portability",
            "--template={file}:{line}:{id}",
            "--error-exitcode=1",
            "--quiet",
            ".",
        ],
        "types": ["env", "HOME=/tmp", "sh", "-c", _TYPES_CMD],
        "build": ["env", "HOME=/tmp", "sh", "-c", _BUILD_CMD],
        "tests": ["env", "HOME=/tmp", "sh", "-c", _TEST_CMD],
    }

    def detect(self, root: Path) -> bool:
        return (
            any(
                (root / marker).is_file()
                for marker in ("CMakeLists.txt", "conan.lock", "conanfile.txt", "conanfile.py", "vcpkg.json", "Makefile")
            )
            or _detect_unsupported_cpp_build(root) is not None
        )

    def default_image(self) -> str:
        return "sentinel-checks-cpp:local"

    def run_container_check(
        self,
        name: CheckName,
        root: Path,
        image: str,
        timeout: int,
        requirements: str,
        runner: Optional[ContainerRunner],
    ) -> CheckResult:
        active_runner = runner or DockerContainerRunner()
        res = active_runner.run(
            image=image,
            files=root,
            command=["-c", _SH_BOOTSTRAP, "sentinel-cpp", *self._COMMANDS[name]],
            timeout=timeout,
            entrypoint="sh",
            memory="2g",
            cpus="1",
            max_output_bytes=1_000_000,
            tmp_exec=True,
        )
        return _classify_cpp_container_result(name, root, res)

    def audit_dependencies(self, root: Path, requirements: str, timeout: int) -> CheckResult:
        return audit_lockfile(root, ecosystem="cpp", querier=self._querier, timeout=timeout)


_TOOLCHAINS: dict[str, CheckToolchainAdapter] = {
    "python": PythonToolchain(),
    "node": NodeTSToolchain(),
    "go": GoToolchain(),
    "rust": RustToolchain(),
    "java": JavaToolchain(),
    "ruby": RubyToolchain(),
    "php": PhpToolchain(),
    "csharp": CSharpToolchain(),
    "cpp": CppToolchain(),
}


def detect_toolchain(root: Path, *, explicit: Optional[str] = None) -> CheckToolchainAdapter:
    """Resolve the active CheckToolchainAdapter explicitly or by repository manifest files."""
    if explicit and explicit != "auto":
        adapter = _TOOLCHAINS.get(explicit.lower())
        if adapter is None:
            raise ValueError(f"Unsupported check toolchain: {explicit}")
        return adapter

    for candidate in (
        _TOOLCHAINS["python"],
        _TOOLCHAINS["go"],
        _TOOLCHAINS["rust"],
        _TOOLCHAINS["java"],
        _TOOLCHAINS["csharp"],
        _TOOLCHAINS["ruby"],
        _TOOLCHAINS["php"],
        _TOOLCHAINS["node"],
        _TOOLCHAINS["cpp"],
    ):
        if candidate.detect(root):
            return candidate
    return _TOOLCHAINS["python"]
