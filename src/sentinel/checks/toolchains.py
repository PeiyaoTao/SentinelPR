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
_TS_ERROR_RE = re.compile(r"^(.+?)\((\d+),\d+\):\s+error\s+(TS\d+):", re.MULTILINE)
_GO_DIAG_RE = re.compile(r"^(?:\./)?(.+?\.go):(\d+)(?::\d+)?:\s+", re.MULTILINE)
_JAVA_DIAG_RE = re.compile(r"^\[ERROR\]\s+(.+?\.java):\[(\d+),\d+\]", re.MULTILINE)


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
        and any(
            tok in text
            for tok in (
                "command not found",
                "not found",
                "Cannot find module",
                "no Go files",
                "no matching package named",
                "cannot access",
                "in offline mode",
                "No such image",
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
        "lint": ["env", "HOME=/tmp", "mvn", "-B", "-o", "test-compile"],
        "types": ["env", "HOME=/tmp", "mvn", "-B", "-o", "test-compile"],
        "tests": ["env", "HOME=/tmp", "mvn", "-B", "-o", "test"],
        "build": ["env", "HOME=/tmp", "mvn", "-B", "-o", "package", "-DskipTests"],
    }

    def detect(self, root: Path) -> bool:
        return any((root / marker).is_file() for marker in ("pom.xml", "build.gradle", "build.gradle.kts"))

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
            return CheckResult(
                name=name,
                status="incomplete",
                summary="Gradle offline container validation is not yet configured; pom.xml is required for Maven offline checks.",
            )
        active_runner = runner or DockerContainerRunner()
        res = active_runner.run(
            image=image,
            files=root,
            command=["-c", _SH_BOOTSTRAP, "sentinel-java", *self._COMMANDS[name]],
            timeout=timeout,
            entrypoint="sh",
            memory="2g",
            cpus="1",
            max_output_bytes=1_000_000,
        )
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


_TOOLCHAINS: dict[str, CheckToolchainAdapter] = {
    "python": PythonToolchain(),
    "node": NodeTSToolchain(),
    "go": GoToolchain(),
    "rust": RustToolchain(),
    "java": JavaToolchain(),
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
        _TOOLCHAINS["node"],
    ):
        if candidate.detect(root):
            return candidate
    return _TOOLCHAINS["python"]
