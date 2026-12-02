"""Bounded snapshots and offline containers; no project code runs on the host."""
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
from typing import Optional, cast

from sentinel.checks.models import CHECK_NAMES, CheckIssue, CheckName, CheckResult, ValidationReport
from sentinel.checks.toolchains import detect_toolchain, detect_unsupported_ecosystem
from sentinel.container import ContainerRunner, DockerContainerRunner
from sentinel.snapshot import MAX_FILE_BYTES, copy_bounded_snapshot

MAX_FILE = MAX_FILE_BYTES
# Deliberately narrow: no entropy-only guesses or literal values in output.
SECRET_PATTERNS = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b"),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "slack-token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,200}\b"),
}


def snapshot(root: Path, destination: Path) -> tuple[str, list[str]]:
    """Copy a bounded, link-free snapshot via the unified snapshot module."""
    return copy_bounded_snapshot(root, destination, max_file=MAX_FILE)


def scan_secrets(root: Path) -> CheckResult:
    issues = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        source = data.decode("utf-8", errors="replace")
        for rule, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(source):
                issues.append(
                    CheckIssue(
                        rule=rule,
                        message="Potential credential detected; verify and rotate if real. Value redacted.",
                        path=path.relative_to(root).as_posix(),
                        line=source.count("\n", 0, match.start()) + 1,
                    )
                )
    return CheckResult(
        name="secrets",
        status="failed" if issues else "passed",
        summary=f"{len(issues)} potential credentials. Scans the current snapshot, not Git history.",
        issues=issues,
    )


# This constant script is executed only inside the disposable container.
# Stream the bounded snapshot into tmpfs; no host directory or socket is mounted.
BOOTSTRAP = """import os, subprocess, sys, tarfile
os.mkdir('/tmp/project')
with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as archive:
    archive.extractall('/tmp/project', filter='data')
os.chdir('/tmp/project')
# Check the prepared environment without installing or importing target packages.
from importlib.metadata import version, PackageNotFoundError
from pathlib import Path
from packaging.requirements import Requirement, InvalidRequirement
import re, tomllib
try:
    requirements = []
    lock = Path(sys.argv[1])
    if lock.is_file():
        for row in lock.read_text().splitlines():
            row = row.partition('#')[0].strip()
            if not row:
                continue
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9.!+_-]*', row):
                sys.exit(78)
            requirements.append(Requirement(row))
    if Path('pyproject.toml').is_file():
        project = tomllib.loads(Path('pyproject.toml').read_text())
        requirements.extend(Requirement(row) for row in project.get('project', {}).get('dependencies', []))
        requirements.extend(Requirement(row) for row in project.get('build-system', {}).get('requires', []))
    for requirement in requirements:
        if requirement.marker is not None and not requirement.marker.evaluate():
            continue
        if requirement.url or version(requirement.name) not in requirement.specifier:
            sys.exit(78)
except (PackageNotFoundError, InvalidRequirement, ValueError):
    sys.exit(78)
os.environ.update(HOME='/tmp', PYTHONDONTWRITEBYTECODE='1', SENTINEL_LLM_PROVIDER='heuristics', PYTHONPATH='/tmp/project/src:/tmp/project')
with open('/tmp/tool-output', 'w+b') as output:
    code = subprocess.call(sys.argv[2:], stdout=output, stderr=subprocess.STDOUT)
    size = output.tell()
    output.seek(0)
    sys.stdout.buffer.write(output.read(1_000_000))
sys.exit(124 if size > 1_000_000 else code)
"""
COMMANDS = {
    "lint": ["python", "-I", "-m", "ruff", "check", "--output-format", "json", "."],
    "types": ["python", "-I", "-m", "mypy", "--no-incremental", "--show-error-codes", "."],
    "tests": ["python", "-m", "pytest", "--tb=no", "-q"],
    "build": ["python", "-I", "-m", "build", "--no-isolation", "--outdir", "/tmp/dist"],
}


def container_check(
    name: CheckName,
    root: Path,
    image: str,
    timeout: int,
    requirements: str = "requirements-audit.txt",
    runner: Optional[ContainerRunner] = None,
) -> CheckResult:
    active_runner = runner or DockerContainerRunner()
    res = active_runner.run(
        image=image,
        files=root,
        command=["-I", "-c", BOOTSTRAP, requirements, *COMMANDS[name]],
        timeout=timeout,
        entrypoint="python",
        memory="1g",
        cpus="1",
        max_output_bytes=1_000_000,
    )
    if res.unavailable:
        return CheckResult(
            name=name,
            status="incomplete",
            summary="Docker engine is unavailable; no target check ran and no host fallback was used.",
        )
    if res.timed_out:
        return CheckResult(name=name, status="incomplete", summary="Check timed out; disposable container removed.")
    return classify_container_result(name, res.returncode, res.stdout)


def classify_container_result(name: CheckName, code: int, raw: bytes) -> CheckResult:
    """Interpret status independently of transport; never expose raw logs."""
    text = raw.decode("utf-8", errors="replace")
    if code != 0 and text.lstrip().lower().startswith((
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
    if code in (125, 126, 127) or (code != 0 and ("No module named" in text or "Unmet dependencies" in text)):
        return CheckResult(
            name=name,
            status="incomplete",
            summary="Container, tool, or prepared dependency environment unavailable. Verify the check image.",
        )
    if code == 78:
        return CheckResult(
            name=name,
            status="incomplete",
            summary="Prepared image does not satisfy target dependency pins or declared requirements; rebuild the trusted image.",
        )
    if code == 124:
        return CheckResult(name=name, status="incomplete", summary="Tool output exceeded the diagnostic budget.")
    if code == 0:
        return CheckResult(name=name, status="passed", summary="Tool completed successfully in an offline container.")
    if name in ("lint", "types") and code == 1:
        return parse_code_diagnostics(name, raw, text)
    if name == "tests" and code == 1:
        return CheckResult(
            name=name,
            status="failed",
            summary="The project test suite reported failures. Raw test output is withheld to protect credentials.",
        )
    if name == "tests" and code in (2, 3, 4, 5):
        return CheckResult(
            name=name,
            status="incomplete",
            summary="Tests did not complete: collection, configuration, interruption, or no tests collected.",
        )
    if name == "build" and code == 1:
        return CheckResult(name=name, status="failed", summary="The project failed to build an sdist and wheel in the prepared environment.")
    return CheckResult(name=name, status="error", summary=f"Tool could not complete (exit {code}); check tool configuration and the prepared image.")


def parse_code_diagnostics(name: CheckName, raw: bytes, text: str) -> CheckResult:
    """Export tool codes and locations only."""
    issues = []
    if name == "lint" and len(raw) <= 1_000_000:
        try:
            diagnostics = json.loads(text)
            for item in diagnostics:
                rule = item.get("code") or "syntax"
                file = PurePosixPath(item["filename"]).relative_to("/tmp/project").as_posix()
                issues.append(CheckIssue(rule=str(rule), message="Lint violation; run Ruff locally for details.", path=file, line=int(item["location"]["row"])))
        except (ValueError, TypeError, KeyError, AttributeError):
            return CheckResult(name=name, status="error", summary="Linter returned malformed diagnostics.")
    if name == "types":
        for match in re.finditer(r"^(.+?):(\d+)(?::\d+)?: error: .*?\[([a-z-]+)\]$", text, re.MULTILINE):
            file, line, rule = match.groups()
            file = file.removeprefix("/tmp/project/")
            if not PurePosixPath(file).is_absolute() and ".." not in PurePosixPath(file).parts:
                issues.append(CheckIssue(rule=rule, message="Type-checking diagnostic; run mypy locally for details.", path=file, line=int(line)))
    return CheckResult(
        name=name,
        status="failed",
        summary="Tool reported code diagnostics. Run the tool locally for details; raw output is withheld to protect credentials.",
        issues=issues,
    )


def audit_dependencies(root: Path, requirements: str, timeout: int) -> CheckResult:
    """Audit exact pins only; never resolve/install dependencies or execute metadata."""
    path = root / requirements
    if not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        return CheckResult(name="dependencies", status="incomplete", summary="A fully pinned requirements file is required for dependency auditing.")
    lines = []
    for row in path.read_text(encoding="utf-8").splitlines():
        row = row.partition("#")[0].strip()
        if not row:
            continue
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9.!+_-]*", row):
            return CheckResult(
                name="dependencies",
                status="incomplete",
                summary="Audit input must contain exact name==version pins, including transitive dependencies; URLs, options, ranges, and markers are unsupported.",
            )
        lines.append(row)
    if not lines:
        return CheckResult(name="dependencies", status="incomplete", summary="Dependency audit input contains no pinned packages.")
    with tempfile.TemporaryDirectory(prefix="sentinel-audit-") as directory:
        safe_input = Path(directory) / "requirements.txt"
        safe_input.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-m", "pip_audit", "--disable-pip", "--no-deps", "--progress-spinner", "off", "--format", "json", "-r", str(safe_input)],
                cwd=directory,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return CheckResult(name="dependencies", status="incomplete", summary="Vulnerability database query timed out.")
    if b"No module named pip_audit" in proc.stderr:
        return CheckResult(name="dependencies", status="incomplete", summary="Install the SentinelPR checks extra to provide pip-audit.")
    if proc.returncode not in (0, 1):
        return CheckResult(name="dependencies", status="error", summary="Dependency auditor failed; verify network access and tool configuration.")
    try:
        payload = json.loads(proc.stdout)
        packages = payload["dependencies"]
        if not isinstance(packages, list) or len(packages) != len(set(lines)):
            raise ValueError("Incomplete audit")
        if any("skip_reason" in p for p in packages):
            return CheckResult(name="dependencies", status="incomplete", summary="The vulnerability service could not audit every pinned dependency.")
        issues = [
            CheckIssue(
                rule=v["id"],
                message=f"{p['name']} {p['version']}: known vulnerability; fixed versions: {', '.join(v.get('fix_versions', [])) or 'not reported'}",
            )
            for p in packages
            for v in p["vulns"]
        ]
    except (ValueError, TypeError, KeyError):
        return CheckResult(name="dependencies", status="error", summary="Dependency auditor returned invalid or incomplete JSON.")
    if proc.returncode == 1 and not issues:
        return CheckResult(name="dependencies", status="error", summary="Dependency audit failed without vulnerability evidence.")
    return CheckResult(
        name="dependencies",
        status="failed" if issues else "passed",
        summary=f"{len(issues)} known vulnerabilities in the supplied pins. Lock completeness is the caller's responsibility.",
        issues=issues,
    )


def run_checks(
    root: str | Path,
    names: list[str],
    image: str = "sentinel-checks:local",
    timeout: int = 300,
    requirements: str = "requirements-audit.txt",
    runner: Optional[ContainerRunner] = None,
    toolchain: Optional[str] = None,
) -> ValidationReport:
    if not names or any(name not in CHECK_NAMES for name in names):
        raise ValueError("Unknown or empty validation check selection")
    if timeout < 1 or not image or image.startswith("-"):
        raise ValueError("Check timeout and container image must be valid")
    with tempfile.TemporaryDirectory(prefix="sentinel-checks-") as directory:
        staged = Path(directory) / "source"
        staged.mkdir()
        digest, omitted = snapshot(Path(root), staged)
        unsupported = detect_unsupported_ecosystem(staged) if toolchain in (None, "auto") else None
        adapter = detect_toolchain(staged, explicit=toolchain)
        effective_image = adapter.default_image() if image == "sentinel-checks:local" and adapter.name != "python" else image
        results = []
        for name in dict.fromkeys(names):
            if name == "secrets":
                result = scan_secrets(staged)
            elif unsupported is not None:
                result = CheckResult(
                    name=cast(CheckName, name),
                    status="incomplete",
                    summary=f"Detected unsupported project ecosystem ({unsupported[0]}: {unsupported[1]}). No built-in offline toolchain is configured for this ecosystem; run checks in your project CI.",
                )
            elif name == "dependencies":
                result = adapter.audit_dependencies(staged, requirements, timeout)
            else:
                result = adapter.run_container_check(
                    cast(CheckName, name),
                    staged,
                    effective_image,
                    timeout,
                    requirements,
                    runner=runner,
                )
            if omitted:
                if result.status == "passed":
                    result.status = "incomplete"
                result.summary += f" Snapshot omitted {len(omitted)} unreadable, linked, or over-budget files."
            results.append(result)
        return ValidationReport(results=results, snapshot_id=digest)
