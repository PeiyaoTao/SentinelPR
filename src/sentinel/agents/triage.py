"""
Triage Agent: Diff parsing, noise pre-filtering, full-file AST slicing, and trust zone tagging.
"""

import ast
import fnmatch
from pathlib import PurePosixPath
import re
from typing import Any, Dict, List, Optional, Set

from sentinel.conventions import load_repo_conventions
from sentinel.languages import (
    ParsedUnit,
    UNSUPPORTED_SOURCE_SUFFIXES,
    classify_trust_zone_for_profile,
    get_adapter_for_path,
    get_profile_for_path,
    is_supported_source_file,
)
from sentinel.llm_budget import resolve_review_profile
from sentinel.quality.index import RepositoryIndex
from sentinel.runtime import get_active_config
from sentinel.state import ASTSymbolScope, DiffHunk, PRReviewState, TrustZone


def parse_diff_hunks(diff_text: str) -> List[DiffHunk]:
    """
    Parses unified diff text into structured DiffHunk objects.
    Extracts hunk line ranges (@@ -old_start,old_lines +new_start,new_lines @@).
    """
    hunks: List[DiffHunk] = []
    current_file: str = ""
    hunk_header_re = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

    current_hunk_lines: List[str] = []
    current_old_start = 0
    current_old_lines = 0
    current_new_start = 0
    current_new_lines = 0

    lines = diff_text.splitlines()
    for line in lines:
        if line.startswith("diff --git"):
            # Save any previous hunk
            if current_hunk_lines and current_file:
                hunks.append(
                    DiffHunk(
                        file_path=current_file,
                        old_start=current_old_start,
                        old_lines=current_old_lines,
                        new_start=current_new_start,
                        new_lines=current_new_lines,
                        content="\n".join(current_hunk_lines),
                    )
                )
                current_hunk_lines = []
            # Extract destination file: +++ b/path/to/file
            continue
        elif line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue
        elif line.startswith("--- a/"):
            continue

        match = hunk_header_re.match(line)
        if match:
            if current_hunk_lines and current_file:
                hunks.append(
                    DiffHunk(
                        file_path=current_file,
                        old_start=current_old_start,
                        old_lines=current_old_lines,
                        new_start=current_new_start,
                        new_lines=current_new_lines,
                        content="\n".join(current_hunk_lines),
                    )
                )
                current_hunk_lines = []

            current_old_start = int(match.group(1))
            current_old_lines = int(match.group(2)) if match.group(2) else 1
            current_new_start = int(match.group(3))
            current_new_lines = int(match.group(4)) if match.group(4) else 1
            current_hunk_lines.append(line)
        elif current_hunk_lines or match:
            current_hunk_lines.append(line)

    # Append trailing hunk
    if current_hunk_lines and current_file:
        hunks.append(
            DiffHunk(
                file_path=current_file,
                old_start=current_old_start,
                old_lines=current_old_lines,
                new_start=current_new_start,
                new_lines=current_new_lines,
                content="\n".join(current_hunk_lines),
            )
        )

    return hunks


def is_ignored_file(file_path: str, patterns: List[str]) -> bool:
    """Checks whether the file matches any ignore pattern (lockfiles, assets, minified)."""
    norm_path = file_path.replace("\\", "/")
    filename = norm_path.split("/")[-1]
    for pattern in patterns:
        if fnmatch.fnmatch(filename, pattern) or fnmatch.fnmatch(norm_path, pattern):
            return True
    return False


def extract_changed_line_numbers(hunks: List[DiffHunk]) -> Dict[str, Set[int]]:
    """
    Computes the set of modified line numbers in the *head* file for each changed file,
    including points affected by deletions.
    """
    file_lines: Dict[str, Set[int]] = {}
    for hunk in hunks:
        if hunk.file_path not in file_lines:
            file_lines[hunk.file_path] = set()

        current_line = hunk.new_start
        for line in hunk.content.splitlines():
            if line.startswith("@@"):
                continue
            elif line.startswith("+"):
                file_lines[hunk.file_path].add(current_line)
                current_line += 1
            elif line.startswith("-"):
                # Mark the insertion/deletion anchor in the head file
                file_lines[hunk.file_path].add(max(1, current_line))
            else:
                # Context line
                current_line += 1

    return file_lines


def classify_trust_zone(file_path: str, code_snippet: str) -> TrustZone:
    """
    Classifies symbol into PERIMETER, INTERNAL_CORE, or INTER_MODULE based on path and annotations.
    """
    return classify_trust_zone_for_profile(file_path, code_snippet, get_profile_for_path(file_path))


def slice_ast_symbols(
    file_path: str,
    full_code: str,
    changed_lines: Set[int],
    *,
    tree: Optional[ast.Module] = None,
    unit: Optional[ParsedUnit] = None,
) -> List[ASTSymbolScope]:
    """
    Parses the full head file into an AST/CST (or reuses a pre-parsed unit/tree), extracts enclosing symbols
    that intersect with changed lines (preserving decorators/annotations), and attaches file-level imports.
    """
    if not full_code.strip():
        return []

    adapter = get_adapter_for_path(file_path)
    if adapter is None:
        return []

    resolved_unit = unit
    if resolved_unit is None and tree is not None and adapter.profile.name == "python":
        resolved_unit = ParsedUnit(file_path=file_path, language="python", source=full_code, tree=tree)
    return adapter.slice_symbols(file_path, full_code, changed_lines, unit=resolved_unit)


def triage_agent_node(state: PRReviewState) -> Dict[str, Any]:
    """
    LangGraph node: Ingests raw diff and head files, filters noise,
    extracts hunks, and produces scoped AST symbols.
    """
    diff_text = state.get("diff", "")
    head_files = state.get("head_files", {})
    all_hunks = parse_diff_hunks(diff_text)

    # Filter out ignored files (lockfiles, assets, minified)
    config = get_active_config()
    filtered_hunks = [
        hunk for hunk in all_hunks
        if not is_ignored_file(hunk.file_path, config.ignored_file_patterns)
    ]

    changed_lines_map = extract_changed_line_numbers(filtered_hunks)
    index = state.get("quality_index") or RepositoryIndex(head_files)
    all_symbols: List[ASTSymbolScope] = []
    unsupported_files: List[str] = []
    existing_uninspected = set(state.get("uninspected_files", []))
    unsupported_reasons: Dict[str, str] = dict(state.get("uninspected_reasons", {}))

    for file_path, changed_lines in changed_lines_map.items():
        if not is_supported_source_file(file_path):
            suffix = PurePosixPath(file_path.replace("\\", "/")).suffix.lower()
            if suffix in UNSUPPORTED_SOURCE_SUFFIXES:
                if file_path not in existing_uninspected:
                    unsupported_files.append(file_path)
                unsupported_reasons[file_path] = f"unsupported language ({suffix}); no static analyzer registered"
            continue
        content = head_files.get(file_path, "")
        if content:
            file_symbols = slice_ast_symbols(
                file_path,
                content,
                changed_lines,
                tree=index.trees.get(file_path),
                unit=index.units.get(file_path),
            )[: config.max_symbols_per_file]
            all_symbols.extend(file_symbols)

    changed_files = list(changed_lines_map.keys())
    changed_source_files = sum(1 for p in changed_files if is_supported_source_file(p))
    total_churn_lines = sum(
        1
        for hunk in filtered_hunks
        for line in hunk.content.splitlines()
        if (line.startswith("+") or line.startswith("-")) and not line.startswith(("+++", "---"))
    )
    has_perimeter = any(s.trust_zone == TrustZone.PERIMETER for s in all_symbols)
    review_profile = resolve_review_profile(
        config,
        total_churn_lines=total_churn_lines,
        changed_py_files=changed_source_files,
        has_perimeter=has_perimeter,
    )
    repo_conventions = state.get("repo_conventions") or load_repo_conventions(head_files)

    return {
        "changed_files": changed_files,
        "hunks": filtered_hunks,
        "symbols": all_symbols,
        "quality_index": index,
        "review_profile": review_profile,
        "repo_conventions": repo_conventions,
        "uninspected_files": unsupported_files,
        "uninspected_reasons": unsupported_reasons,
        "candidate_findings": [],  # initialize empty list for reducers
        "repro_tests": {},
        "verified_findings": [],
    }
