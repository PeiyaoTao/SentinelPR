"""Shared container guardrails, path sanitization, and toolchain adapter protocol."""

from pathlib import Path, PurePosixPath
import re
from typing import Optional, Protocol

from sentinel.checks.models import CheckName, CheckResult
from sentinel.container import ContainerResult, ContainerRunner

_SH_BOOTSTRAP = (
    "mkdir -p /tmp/project && "
    "tar -xf - -C /tmp/project && "
    "cd /tmp/project && "
    'exec "$@"'
)

_SHELL_NOT_FOUND_RE = re.compile(
    r"(?m)^(?:/bin/)?(?:sh|ash|bash|dash|env):.*(?:command not found|not found|No such file or directory)"
)
_DOCKER_IMG_ERR_RE = re.compile(r"(?m)^(?:docker:|Unable to find image|Error response from daemon:.*No such image)")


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


def _offline_dep_incomplete(
    name: CheckName,
    res: ContainerResult,
    tokens: tuple[str, ...],
    summary: str,
) -> Optional[CheckResult]:
    if res.returncode in (0, 78, 124, 125, 126, 127) or res.unavailable or res.timed_out:
        return None
    raw_text = res.stdout.decode("utf-8", errors="replace")
    if any(tok in raw_text for tok in tokens):
        return CheckResult(name=name, status="incomplete", summary=summary)
    return None


def _common_container_guard(name: CheckName, res: ContainerResult) -> Optional[CheckResult]:
    if res.unavailable:
        return CheckResult(
            name=name,
            status="incomplete",
            summary="Docker engine is unavailable; no target check ran and no host fallback was used.",
        )
    if res.timed_out:
        return CheckResult(name=name, status="incomplete", summary="Check timed out; disposable container removed.")
    text = res.stdout.decode("utf-8", errors="replace")
    lower_text = text.lower()
    if res.returncode != 0 and any(
        tok in lower_text
        for tok in (
            "failed to connect to the docker api",
            "permission denied while trying to connect to the docker",
            "docker: error during connect",
            "error during connect",
            "cannot connect to the docker daemon",
            "is the docker daemon running",
        )
    ):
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
