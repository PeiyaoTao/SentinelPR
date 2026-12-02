"""Read a bounded working-directory snapshot without importing or executing its code."""

import ast
import io
from pathlib import Path
import tokenize

from sentinel.agents.triage import is_ignored_file
from sentinel.config import SentinelConfig
from sentinel.languages import ParsedUnit, UNSUPPORTED_SOURCE_SUFFIXES, get_adapter_for_path
from sentinel.quality.index import RepositoryIndex
from sentinel.snapshot import EXCLUDED_DIRECTORIES, is_link, is_test_file, list_working_tree_files
from sentinel.state import ASTSymbolScope, PRReviewState, RepositoryInventory

__all__ = [
    "EXCLUDED_DIRECTORIES",
    "OTHER_SOURCE_SUFFIXES",
    "CONTEXT_NAMES",
    "is_test_file",
    "is_context_file",
    "collect_repository",
    "repository_symbols",
    "repository_triage_node",
]

OTHER_SOURCE_SUFFIXES = set(UNSUPPORTED_SOURCE_SUFFIXES)
CONTEXT_NAMES = {
    "pyproject.toml", "setup.cfg", "setup.py", "package.json", "Dockerfile",
    "Makefile", "tox.ini", "pytest.ini", ".gitlab-ci.yml", "Jenkinsfile",
    "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts",
    "tsconfig.json", "composer.json", "Gemfile",
}


def is_context_file(path: str) -> bool:
    item = Path(path)
    return (
        item.name in CONTEXT_NAMES
        or item.name.lower().startswith(("readme", "license", "contributing"))
        or (item.name.startswith("requirements") and item.suffix == ".txt")
        or (path.startswith(".github/workflows/") and item.suffix in {".yml", ".yaml"})
    )


def collect_repository(path: str | Path, config: SentinelConfig) -> tuple[RepositoryInventory, dict[str, str]]:
    root = Path(path).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"Repository path must be a directory: {root}")
    listed_files, _ = list_working_tree_files(root, require_git_if_marker=True)
    inventory = RepositoryInventory(root=str(root), files=listed_files)
    contents: dict[str, str] = {}
    total_bytes = 0
    for name in inventory.files:
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"Repository entry escapes the selected directory: {name}")
        if any(part in EXCLUDED_DIRECTORIES for part in relative.parts):
            inventory.excluded_files[name] = "generated, dependency, or repository metadata"
            continue
        if relative.name.startswith(".env") or relative.suffix.lower() in {".pem", ".key", ".p12", ".pfx"}:
            inventory.excluded_files[name] = "credential/configuration secret file"
            continue
        if is_ignored_file(name, config.ignored_file_patterns):
            inventory.excluded_files[name] = "configured noise filter"
            continue
        adapter = get_adapter_for_path(name)
        source = adapter is not None
        context = is_context_file(name)
        if not source and not context:
            if relative.suffix.lower() in OTHER_SOURCE_SUFFIXES:
                inventory.uninspected_files[name] = f"unsupported language ({relative.suffix.lower()}); no static analyzer registered"
            else:
                inventory.excluded_files[name] = "outside supported source and project context scope"
            continue
        target = root / relative
        try:
            if any(is_link(part) for part in (target, *target.parents) if part != root and root in part.parents):
                inventory.uninspected_files[name] = "symbolic link or junction is not followed"
                continue
            resolved = target.resolve(strict=True)
            if not resolved.is_relative_to(root):
                inventory.uninspected_files[name] = "file resolves outside selected directory"
                continue
            if not resolved.is_file():
                inventory.uninspected_files[name] = "not a regular file"
                continue
            if len(contents) >= config.repository_max_files:
                inventory.uninspected_files[name] = "repository file budget exceeded"
                continue
            with resolved.open("rb") as handle:
                raw = handle.read(config.repository_max_file_bytes + 1)
            if len(raw) > config.repository_max_file_bytes:
                inventory.uninspected_files[name] = "per-file byte budget exceeded"
                continue
            if total_bytes + len(raw) > config.repository_max_total_bytes:
                inventory.uninspected_files[name] = "repository byte budget exceeded"
                continue
            if source and adapter is not None:
                if adapter.profile.name == "python":
                    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
                    content = raw.decode(encoding)
                    ast.parse(content, filename=name)
                else:
                    if b"\0" in raw:
                        raise ValueError("Binary file")
                    content = raw.decode("utf-8-sig")
                    unit = adapter.parse(name, content)
                    if unit.has_syntax_error:
                        raise SyntaxError(unit.error_message or f"Invalid {adapter.profile.name} syntax")
            else:
                content = raw.decode("utf-8-sig")
        except (OSError, UnicodeError, SyntaxError, ValueError, LookupError) as error:
            inventory.uninspected_files[name] = f"{type(error).__name__}: {error}"
            continue
        contents[name] = content
        total_bytes += len(raw)
        if source:
            inventory.analyzed_files.append(name)
        else:
            inventory.context_files.append(name)
    return inventory, contents


def repository_symbols(
    path: str,
    content: str,
    *,
    tree: ast.Module | None = None,
    unit: ParsedUnit | None = None,
) -> list[ASTSymbolScope]:
    """Non-overlapping top-level scopes preserve decorators/annotations and exact source offsets."""
    adapter = get_adapter_for_path(path)
    if adapter is not None:
        if unit is None and tree is not None and adapter.profile.name == "python":
            unit = ParsedUnit(file_path=path, language="python", source=content, tree=tree)
        return adapter.repository_symbols(path, content, unit=unit)
    return []


def repository_triage_node(state: PRReviewState) -> dict:
    inventory = state["repository_inventory"]
    head_files = state.get("head_files", {})
    index = state.get("quality_index") or RepositoryIndex(head_files)
    return {
        "quality_index": index,
        "symbols": [
            scope
            for name in inventory.analyzed_files
            for scope in repository_symbols(
                name,
                head_files[name],
                tree=index.trees.get(name),
                unit=index.units.get(name),
            )
        ],
    }
