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
_GEMFILE_SPEC_RE = re.compile(r"^ {4}([A-Za-z0-9][A-Za-z0-9._-]*)\s+\((\d[^)\s-]*)(?:-[^)\s]+)?\)$")
_GRADLE_LOCK_RE = re.compile(r"^([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):([A-Za-z0-9._+-]+)=")
_MIX_LOCK_RE = re.compile(r'^\s*"([A-Za-z0-9_-]+)":\s*\{:hex,\s*:([A-Za-z0-9_-]+),\s*"([^"]+)"')
_PUBSPEC_PKG_RE = re.compile(r"^  ([A-Za-z0-9_]+):\s*$")
_PUBSPEC_VER_RE = re.compile(r'^    version:\s*"([^"]+)"\s*$')
_ZIG_DEP_BLOCK_RE = re.compile(
    r"\.([A-Za-z0-9_]+)\s*=\s*\.\{([^{}]*)\}",
    re.DOTALL,
)
_ZIG_URL_RE = re.compile(r'\.url\s*=\s*"([^"]+)"')
_ZIG_HASH_RE = re.compile(r'\.hash\s*=\s*"([^"]+)"')
_SEMVER_TAG_RE = re.compile(r"(?:^|/|v)(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)(?:\.tar\.(?:gz|xz|zst)|\.zip|/|$)")

_ECOSYSTEM_CONFIG = {
    "npm": ("package-lock.json", "npm"),
    "go": ("go.sum", "Go"),
    "cargo": ("Cargo.lock", "crates.io"),
    "maven": ("pom.xml", "Maven"),
    "rubygems": ("Gemfile.lock", "RubyGems"),
    "packagist": ("composer.lock", "Packagist"),
    "nuget": ("packages.lock.json", "NuGet"),
    "cpp": ("conan.lock", "ConanCenter"),
    "gradle": ("gradle.lockfile", "Maven"),
    "swift": ("Package.resolved", "SwiftURL"),
    "pub": ("pubspec.lock", "Pub"),
    "hex": ("mix.lock", "Hex"),
    "zig": ("build.zig.zon", "Zig"),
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


def parse_gemfile_lock(path: Path) -> list[PinnedPackage]:
    """Parse Bundler Gemfile.lock specs into deduplicated RubyGems pins."""
    pins: dict[tuple[str, str], PinnedPackage] = {}
    in_specs = False
    for raw_line in _read_bounded_text(path).splitlines():
        stripped = raw_line.strip()
        if not stripped:
            in_specs = False
            continue
        if not raw_line.startswith(" "):
            in_specs = False
            continue
        if raw_line == "  specs:":
            in_specs = True
            continue
        if in_specs:
            match = _GEMFILE_SPEC_RE.match(raw_line)
            if match:
                name, version = match.groups()
                pins[(name, version)] = PinnedPackage(ecosystem="RubyGems", name=name, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_composer_lock(path: Path) -> list[PinnedPackage]:
    """Parse PHP composer.lock packages and packages-dev into Packagist pins."""
    data = json.loads(_read_bounded_text(path))
    if not isinstance(data, dict):
        raise ValueError("composer.lock must be a JSON object")
    pins: dict[tuple[str, str], PinnedPackage] = {}
    for section in ("packages", "packages-dev"):
        entries = data.get(section, [])
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", "")).strip()
            version = str(entry.get("version", "")).strip().lstrip("v")
            if name and version and not version.startswith("dev-"):
                pins[(name, version)] = PinnedPackage(ecosystem="Packagist", name=name, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_nuget_packages_lock(path: Path) -> list[PinnedPackage]:
    """Parse NuGet packages.lock.json resolved dependency graph."""
    data = json.loads(_read_bounded_text(path))
    if not isinstance(data, dict):
        raise ValueError("packages.lock.json must be a JSON object")
    pins: dict[tuple[str, str], PinnedPackage] = {}
    deps_by_tfm = data.get("dependencies", {})
    if isinstance(deps_by_tfm, dict):
        for tfm_deps in deps_by_tfm.values():
            if not isinstance(tfm_deps, dict):
                continue
            for pkg_name, meta in tfm_deps.items():
                if not isinstance(meta, dict):
                    continue
                resolved = str(meta.get("resolved", "")).strip()
                name = str(pkg_name).strip()
                if name and resolved:
                    pins[(name, resolved)] = PinnedPackage(ecosystem="NuGet", name=name, version=resolved)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_conan_lock(path: Path) -> list[PinnedPackage]:
    """Parse Conan v1/v2 conan.lock references into exact ConanCenter pins."""
    data = json.loads(_read_bounded_text(path))
    if not isinstance(data, dict):
        raise ValueError("conan.lock must be a JSON object")
    pins: dict[tuple[str, str], PinnedPackage] = {}

    def _add_ref(ref_str: str) -> None:
        base = ref_str.split("#", 1)[0].split("@", 1)[0].strip()
        if "/" in base:
            name, version = base.split("/", 1)
            if name and version and not any(ch in version for ch in "[](),*"):
                pins[(name, version)] = PinnedPackage(ecosystem="ConanCenter", name=name, version=version)

    for key in ("requires", "build_requires", "python_requires"):
        refs = data.get(key, [])
        if isinstance(refs, list):
            for item in refs:
                if isinstance(item, str):
                    _add_ref(item)

    graph_lock = data.get("graph_lock", {})
    if isinstance(graph_lock, dict):
        nodes = graph_lock.get("nodes", {})
        if isinstance(nodes, dict):
            for node in nodes.values():
                if isinstance(node, dict) and isinstance(node.get("ref"), str):
                    _add_ref(node["ref"])

    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_vcpkg_manifest(path: Path) -> list[PinnedPackage]:
    """Parse exact pinned package overrides from a C/C++ vcpkg.json manifest."""
    data = json.loads(_read_bounded_text(path))
    if not isinstance(data, dict):
        raise ValueError("vcpkg.json must be a JSON object")
    pins: dict[tuple[str, str], PinnedPackage] = {}
    overrides = data.get("overrides", [])
    if isinstance(overrides, list):
        for entry in overrides:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", "")).strip()
            version = ""
            for field in ("version", "version-string", "version-semver", "version-date"):
                val = str(entry.get(field, "")).strip()
                if val:
                    version = val
                    break
            if name and version:
                pins[(name, version)] = PinnedPackage(ecosystem="vcpkg", name=name, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_gradle_lockfile(path: Path) -> list[PinnedPackage]:
    """Parse Gradle gradle.lockfile lines (`group:artifact:version=...`) into Maven pins."""
    pins: dict[tuple[str, str], PinnedPackage] = {}
    for raw_line in _read_bounded_text(path).splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        match = _GRADLE_LOCK_RE.match(line)
        if match:
            coord, version = match.groups()
            pins[(coord, version)] = PinnedPackage(ecosystem="Maven", name=coord, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_swift_package_resolved(path: Path) -> list[PinnedPackage]:
    """Parse SwiftPM Package.resolved (v1/v2/v3 JSON) into exact SwiftURL package pins."""
    data = json.loads(_read_bounded_text(path))
    if not isinstance(data, dict):
        raise ValueError("Package.resolved must be a JSON object")
    pins_raw = data.get("pins")
    if pins_raw is None and isinstance(data.get("object"), dict):
        pins_raw = data["object"].get("pins")
    if not isinstance(pins_raw, list):
        return []
    pins: dict[tuple[str, str], PinnedPackage] = {}
    for entry in pins_raw:
        if not isinstance(entry, dict):
            continue
        state = entry.get("state") or {}
        if not isinstance(state, dict):
            continue
        version = str(state.get("version") or "").strip()
        if not version:
            continue
        raw_loc = str(entry.get("location") or entry.get("repositoryURL") or entry.get("identity") or "").strip()
        name = raw_loc.removeprefix("https://").removeprefix("http://").removesuffix(".git")
        if name:
            pins[(name, version)] = PinnedPackage(ecosystem="SwiftURL", name=name, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_pubspec_lock(path: Path) -> list[PinnedPackage]:
    """Statically parse Dart/Flutter pubspec.lock package pins."""
    pins: dict[tuple[str, str], PinnedPackage] = {}
    in_packages = False
    current_pkg: Optional[str] = None
    for raw_line in _read_bounded_text(path).splitlines():
        if raw_line and not raw_line.startswith(" "):
            in_packages = raw_line.strip() == "packages:"
            current_pkg = None
            continue
        if not in_packages:
            continue
        pkg_match = _PUBSPEC_PKG_RE.match(raw_line)
        if pkg_match:
            current_pkg = pkg_match.group(1)
            continue
        ver_match = _PUBSPEC_VER_RE.match(raw_line)
        if ver_match and current_pkg:
            ver = ver_match.group(1).strip()
            if ver:
                pins[(current_pkg, ver)] = PinnedPackage(ecosystem="Pub", name=current_pkg, version=ver)
            current_pkg = None
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_mix_lock(path: Path) -> list[PinnedPackage]:
    """Parse Elixir mix.lock Hex entries into exact Hex package pins."""
    pins: dict[tuple[str, str], PinnedPackage] = {}
    for raw_line in _read_bounded_text(path).splitlines():
        match = _MIX_LOCK_RE.match(raw_line)
        if match:
            _, hex_pkg, version = match.groups()
            pins[(hex_pkg, version)] = PinnedPackage(ecosystem="Hex", name=hex_pkg, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


def parse_zig_zon(path: Path) -> list[PinnedPackage]:
    """Parse Zig build.zig.zon `.dependencies` URL/hash blocks into Zig package pins."""
    text = _read_bounded_text(path)
    deps_marker = ".dependencies"
    idx = text.find(deps_marker)
    scope = text[idx:] if idx != -1 else text
    pins: dict[tuple[str, str], PinnedPackage] = {}
    for pkg_name, body in _ZIG_DEP_BLOCK_RE.findall(scope):
        if pkg_name == "dependencies":
            continue
        url_match = _ZIG_URL_RE.search(body)
        hash_match = _ZIG_HASH_RE.search(body)
        if not hash_match and not url_match:
            continue
        url = url_match.group(1).strip() if url_match else pkg_name
        ver_match = _SEMVER_TAG_RE.search(url)
        version = ver_match.group(1) if ver_match else (hash_match.group(1)[:16] if hash_match else "unknown")
        pins[(pkg_name, version)] = PinnedPackage(ecosystem="Zig", name=pkg_name, version=version)
    return sorted(pins.values(), key=lambda p: (p.name, p.version))


_STATIC_PARSERS = {
    "npm": parse_npm_lockfile,
    "go": parse_go_sum,
    "cargo": parse_cargo_lock,
    "rubygems": parse_gemfile_lock,
    "packagist": parse_composer_lock,
    "nuget": parse_nuget_packages_lock,
    "gradle": parse_gradle_lockfile,
    "swift": parse_swift_package_resolved,
    "pub": parse_pubspec_lock,
    "hex": parse_mix_lock,
    "zig": parse_zig_zon,
}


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
    eco = ecosystem.lower()
    entry = _ECOSYSTEM_CONFIG.get(eco)
    if entry is None:
        return CheckResult(name="dependencies", status="incomplete", summary=f"Unsupported static lockfile ecosystem: {ecosystem}.")

    lock_name, _ = entry
    lock_path = root / lock_name
    if eco == "cpp" and (not lock_path.is_file() or not lock_path.resolve().is_relative_to(root.resolve())):
        vcpkg_path = root / "vcpkg.json"
        if vcpkg_path.is_file() and vcpkg_path.resolve().is_relative_to(root.resolve()):
            lock_name = "vcpkg.json"
            lock_path = vcpkg_path
    if not lock_path.is_file() or not lock_path.resolve().is_relative_to(root.resolve()):
        hint = "conan.lock or vcpkg.json" if eco == "cpp" else lock_name
        return CheckResult(
            name="dependencies",
            status="incomplete",
            summary=f"A {hint} file is required for {ecosystem} dependency auditing; host package managers are never executed.",
        )

    unresolved: list[str] = []
    try:
        parser_fn = _STATIC_PARSERS.get(eco)
        if parser_fn is not None:
            packages = parser_fn(lock_path)
        elif eco == "cpp":
            packages = parse_vcpkg_manifest(lock_path) if lock_name == "vcpkg.json" else parse_conan_lock(lock_path)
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
