"""Pure-static lockfile parsers and fail-closed CVE auditing without host package-manager execution."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import tomllib
from typing import Optional, Protocol
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from sentinel.checks.models import CheckIssue, CheckResult

_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_MAX_LOCKFILE_BYTES = 8_000_000
_MAX_OSV_RESPONSE_BYTES = 2_000_000
_GO_SUM_VERSION_RE = re.compile(r"^([^\s]+)\s+([^\s/]+?)(?:/go\.mod)?\s+h1:")
_UNRESOLVED_PROP_RE = re.compile(r"\$\{[^}]+\}")

_ECOSYSTEM_CONFIG = {
    "npm": ("package-lock.json", "npm"),
    "go": ("go.sum", "Go"),
    "cargo": ("Cargo.lock", "crates.io"),
    "maven": ("pom.xml", "Maven"),
}


@dataclass(frozen=True)
class PinnedPackage:
    """Exact package version extracted statically from a lockfile or manifest."""

    ecosystem: str
    name: str
    version: str


@dataclass(frozen=True)
class VulnerabilityMatch:
    """Matched CVE/advisory record for a pinned package."""

    package: PinnedPackage
    vuln_id: str
    fixed_versions: tuple[str, ...] = ()


class VulnerabilityQuerier(Protocol):
    """Port for querying advisories against exact pinned packages."""

    def query_batch(self, packages: list[PinnedPackage], timeout: int) -> list[VulnerabilityMatch]:
        ...


def _read_bounded_text(path: Path) -> str:
    raw = path.read_bytes()
    if len(raw) > _MAX_LOCKFILE_BYTES:
        raise ValueError(f"{path.name} exceeds static audit size limit")
    return raw.decode("utf-8", errors="replace")


def parse_npm_lockfile(path: Path) -> list[PinnedPackage]:
    """Parse package-lock.json (v1/v2/v3) into deduplicated exact npm pins."""
    data = json.loads(_read_bounded_text(path))
    if not isinstance(data, dict):
        raise ValueError("package-lock.json must be a JSON object")

    pins: dict[tuple[str, str], PinnedPackage] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            version = str(meta.get("version", "")).strip()
            if not version:
                continue
            name = str(meta.get("name", "")).strip()
            if not name:
                parts = pkg_path.split("node_modules/")
                name = parts[-1].strip("/")
            if name:
                pins[(name, version)] = PinnedPackage(ecosystem="npm", name=name, version=version)

    def _walk_v1_deps(deps: object) -> None:
        if not isinstance(deps, dict):
            return
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = str(meta.get("version", "")).strip()
            if version and not version.startswith(("file:", "git+", "http:", "https:")):
                pins[(str(name), version)] = PinnedPackage(ecosystem="npm", name=str(name), version=version)
            if "dependencies" in meta:
                _walk_v1_deps(meta["dependencies"])

    if not pins and "dependencies" in data:
        _walk_v1_deps(data.get("dependencies"))

    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_go_sum(path: Path) -> list[PinnedPackage]:
    """Parse go.sum into deduplicated exact Go module versions."""
    pins: dict[tuple[str, str], PinnedPackage] = {}
    for line in _read_bounded_text(path).splitlines():
        line = line.strip()
        if not line:
            continue
        match = _GO_SUM_VERSION_RE.match(line)
        if not match:
            continue
        module, raw_ver = match.groups()
        version = raw_ver.removesuffix("+incompatible").lstrip("v")
        if version:
            pins[(module, version)] = PinnedPackage(ecosystem="Go", name=module, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_cargo_lock(path: Path) -> list[PinnedPackage]:
    """Parse Cargo.lock via stdlib tomllib into exact crates.io package pins."""
    data = tomllib.loads(_read_bounded_text(path))
    pins: dict[tuple[str, str], PinnedPackage] = {}
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name", "")).strip()
        version = str(pkg.get("version", "")).strip()
        if name and version:
            pins[(name, version)] = PinnedPackage(ecosystem="crates.io", name=name, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_maven_pom(path: Path) -> tuple[list[PinnedPackage], list[str]]:
    """Parse literal dependency versions from pom.xml, flagging unresolved Maven properties."""
    root = ET.fromstring(_read_bounded_text(path))
    props: dict[str, str] = {}
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag == "properties":
            for prop in elem:
                p_name = prop.tag.rsplit("}", 1)[-1]
                if prop.text:
                    props[p_name] = prop.text.strip()

    pins: dict[tuple[str, str], PinnedPackage] = {}
    unresolved: list[str] = []
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1] != "dependency":
            continue
        group_id = ""
        artifact_id = ""
        version = ""
        for child in elem:
            c_tag = child.tag.rsplit("}", 1)[-1]
            val = (child.text or "").strip()
            if c_tag == "groupId":
                group_id = val
            elif c_tag == "artifactId":
                artifact_id = val
            elif c_tag == "version":
                version = val
        if not group_id or not artifact_id:
            continue
        coord = f"{group_id}:{artifact_id}"
        if not version:
            unresolved.append(coord)
            continue
        if version.startswith("${") and version.endswith("}"):
            resolved = props.get(version[2:-1], "")
            version = resolved if resolved else version
        if _UNRESOLVED_PROP_RE.search(version) or any(ch in version for ch in "[](),"):
            unresolved.append(coord)
            continue
        pins[(coord, version)] = PinnedPackage(ecosystem="Maven", name=coord, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version)), unresolved


class LocalOSVDatabaseQuerier:
    """Air-gapped vulnerability matcher backed by a local JSON advisory snapshot."""

    def __init__(self, db_path: Path):
        self.db_path = db_path

    def query_batch(self, packages: list[PinnedPackage], timeout: int) -> list[VulnerabilityMatch]:
        data = json.loads(_read_bounded_text(self.db_path))
        if not isinstance(data, dict):
            raise ValueError("Local OSV database must be a JSON object")
        matches: list[VulnerabilityMatch] = []
        for pkg in packages:
            entries = data.get(f"{pkg.ecosystem}:{pkg.name}", [])
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                affected = {str(v) for v in entry.get("affected_versions", [])}
                if pkg.version in affected:
                    fixed = tuple(str(v) for v in entry.get("fixed_versions", []))
                    matches.append(VulnerabilityMatch(package=pkg, vuln_id=str(entry.get("id", "UNKNOWN")), fixed_versions=fixed))
        return matches


class OSVApiQuerier:
    """Opt-in online OSV.dev batch querier using stdlib urllib (never executes target code)."""

    def query_batch(self, packages: list[PinnedPackage], timeout: int) -> list[VulnerabilityMatch]:
        if not packages:
            return []
        queries = [
            {"package": {"ecosystem": pkg.ecosystem, "name": pkg.name}, "version": pkg.version}
            for pkg in packages
        ]
        body = json.dumps({"queries": queries}).encode("utf-8")
        req = urllib.request.Request(
            _OSV_BATCH_URL,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw = resp.read(_MAX_OSV_RESPONSE_BYTES + 1)
        if len(raw) > _MAX_OSV_RESPONSE_BYTES:
            raise ValueError("OSV batch response exceeded size budget")
        payload = json.loads(raw.decode("utf-8"))
        results = payload.get("results")
        if not isinstance(results, list) or len(results) != len(packages):
            raise ValueError("OSV batch response count mismatch")

        matches: list[VulnerabilityMatch] = []
        for pkg, entry in zip(packages, results):
            for vuln in entry.get("vulns", []):
                vid = str(vuln.get("id", "UNKNOWN"))
                matches.append(VulnerabilityMatch(package=pkg, vuln_id=vid))
        return matches


class FakeVulnerabilityQuerier:
    """In-memory test double for deterministic lockfile CVE audit testing."""

    def __init__(self, advisories: Optional[dict[tuple[str, str], list[tuple[str, tuple[str, ...]]]]] = None):
        self.advisories = advisories or {}
        self.queried: list[PinnedPackage] = []

    def query_batch(self, packages: list[PinnedPackage], timeout: int) -> list[VulnerabilityMatch]:
        self.queried.extend(packages)
        matches: list[VulnerabilityMatch] = []
        for pkg in packages:
            for vuln_id, fixed in self.advisories.get((pkg.name, pkg.version), []):
                matches.append(VulnerabilityMatch(package=pkg, vuln_id=vuln_id, fixed_versions=fixed))
        return matches


def _resolve_querier(explicit: Optional[VulnerabilityQuerier]) -> Optional[VulnerabilityQuerier]:
    if explicit is not None:
        return explicit
    db_path = os.getenv("SENTINEL_OSV_DB_PATH", "").strip()
    if db_path and Path(db_path).is_file():
        return LocalOSVDatabaseQuerier(Path(db_path))
    if os.getenv("SENTINEL_OSV_ONLINE", "").strip().lower() == "true":
        return OSVApiQuerier()
    return None


def audit_lockfile(
    root: Path,
    *,
    ecosystem: str,
    querier: Optional[VulnerabilityQuerier] = None,
    timeout: int = 30,
) -> CheckResult:
    """Statically parse exact ecosystem pins and audit against local/opt-in OSV advisories."""
    entry = _ECOSYSTEM_CONFIG.get(ecosystem.lower())
    if entry is None:
        return CheckResult(name="dependencies", status="incomplete", summary=f"Unsupported static lockfile ecosystem: {ecosystem}.")

    lock_name, _ = entry
    lock_path = root / lock_name
    if not lock_path.is_file() or not lock_path.resolve().is_relative_to(root.resolve()):
        return CheckResult(
            name="dependencies",
            status="incomplete",
            summary=f"A {lock_name} file is required for {ecosystem} dependency auditing; host package managers are never executed.",
        )

    unresolved: list[str] = []
    try:
        if ecosystem.lower() == "npm":
            packages = parse_npm_lockfile(lock_path)
        elif ecosystem.lower() == "go":
            packages = parse_go_sum(lock_path)
        elif ecosystem.lower() == "cargo":
            packages = parse_cargo_lock(lock_path)
        else:
            packages, unresolved = parse_maven_pom(lock_path)
    except (OSError, ValueError, ET.ParseError) as error:
        return CheckResult(
            name="dependencies",
            status="incomplete",
            summary=f"Could not statically parse {lock_name} ({type(error).__name__}).",
        )

    if not packages:
        return CheckResult(
            name="dependencies",
            status="incomplete",
            summary=f"{lock_name} contains no statically pinned dependencies.",
        )

    active_querier = _resolve_querier(querier)
    if active_querier is None:
        return CheckResult(
            name="dependencies",
            status="incomplete",
            summary=(
                f"Parsed {len(packages)} pinned {ecosystem} package(s) from {lock_name}, but no vulnerability database is configured "
                "(set SENTINEL_OSV_DB_PATH for offline audit or SENTINEL_OSV_ONLINE=true); no host execution performed."
            ),
        )

    try:
        matches = active_querier.query_batch(packages, timeout)
    except (OSError, urllib.error.URLError, ValueError, TimeoutError) as error:
        return CheckResult(
            name="dependencies",
            status="incomplete",
            summary=f"Vulnerability lookup unavailable ({type(error).__name__}); {len(packages)} package(s) remain unverified.",
        )

    issues = [
        CheckIssue(
            rule=m.vuln_id,
            message=(
                f"{m.package.name} {m.package.version}: known vulnerability; "
                f"fixed versions: {', '.join(m.fixed_versions) or 'not reported'}"
            ),
            path=lock_name,
        )
        for m in matches
    ]
    if unresolved and not issues:
        return CheckResult(
            name="dependencies",
            status="incomplete",
            summary=(
                f"Audited {len(packages)} pinned {ecosystem} package(s) with 0 known vulnerabilities, "
                f"but {len(unresolved)} dependency version(s) in {lock_name} use unresolved properties or ranges."
            ),
        )
    return CheckResult(
        name="dependencies",
        status="failed" if issues else "passed",
        summary=f"Audited {len(packages)} statically pinned {ecosystem} package(s) from {lock_name}: {len(issues)} known vulnerabilities.",
        issues=issues,
    )
