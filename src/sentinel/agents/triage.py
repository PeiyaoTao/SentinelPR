"""
Triage Agent: Diff parsing, noise pre-filtering, full-file AST slicing, and trust zone tagging.
"""

import ast
import fnmatch
import re
from typing import Any, Dict, List, Optional, Set

from sentinel.conventions import load_repo_conventions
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
    norm_path = file_path.replace("\\", "/").lower()

    # Perimeter indicators
    if any(p in norm_path for p in ["api/", "routes/", "controllers/", "views/", "endpoints/", "cli/"]):
        return TrustZone.PERIMETER
    if any(decorator in code_snippet for decorator in ["@app.route", "@router.", "@get(", "@post(", "@click.command"]):
        return TrustZone.PERIMETER

    # Inter-module indicators
    if any(m in norm_path for m in ["clients/", "adapters/", "integrations/", "external/"]):
        return TrustZone.INTER_MODULE

    # Default to internal domain core
    return TrustZone.INTERNAL_CORE


def slice_ast_symbols(
    file_path: str,
    full_code: str,
    changed_lines: Set[int],
    *,
    tree: Optional[ast.Module] = None,
) -> List[ASTSymbolScope]:
    """
    Parses the full head file into an AST (or reuses a pre-parsed tree), extracts enclosing symbols
    that intersect with changed lines (preserving decorators), and attaches relevant file-level imports.
    """
    symbols: List[ASTSymbolScope] = []
    if not full_code.strip():
        return symbols

    # Extract top-level imports first to provide context
    imports: List[str] = []
    if tree is None:
        try:
            tree = ast.parse(full_code)
        except SyntaxError:
            return [
                ASTSymbolScope(
                    symbol_name=file_path.split("/")[-1],
                    symbol_type="file",
                    file_path=file_path,
                    start_line=1,
                    end_line=len(full_code.splitlines()),
                    code_snippet=full_code,
                    trust_zone=classify_trust_zone(file_path, full_code),
                    imports=[],
                )
            ]

    lines = full_code.splitlines()

    for import_node in tree.body:
        if isinstance(import_node, (ast.Import, ast.ImportFrom)):
            start = import_node.lineno - 1
            end = import_node.end_lineno or import_node.lineno
            imports.append("\n".join(lines[start:end]))

    covered_lines: Set[int] = set()

    # Traverse functions, async functions, and classes
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # Preserve decorators: start_line should include the first decorator
            if getattr(node, "decorator_list", None):
                start_line = min(d.lineno for d in node.decorator_list)
            else:
                start_line = node.lineno

            end_line = node.end_lineno if hasattr(node, "end_lineno") and node.end_lineno else node.lineno
            node_range = set(range(start_line, end_line + 1))

            if node_range.intersection(changed_lines):
                covered_lines.update(node_range)
                snippet = "\n".join(lines[start_line - 1 : end_line])
                symbol_type = "class" if isinstance(node, ast.ClassDef) else "function"
                trust_zone = classify_trust_zone(file_path, snippet)

                symbols.append(
                    ASTSymbolScope(
                        symbol_name=node.name,
                        symbol_type=symbol_type,
                        file_path=file_path,
                        start_line=start_line,
                        end_line=end_line,
                        code_snippet=snippet,
                        trust_zone=trust_zone,
                        imports=imports,
                    )
                )

    # Capture changed lines outside any function/class (e.g., top-level secrets, globals, statements)
    uncovered_changed_lines = changed_lines - covered_lines
    if uncovered_changed_lines:
        start_line = max(1, min(uncovered_changed_lines) - 2)
        end_line = min(len(lines), max(uncovered_changed_lines) + 3)
        symbols.append(
            ASTSymbolScope(
                symbol_name="module_scope",
                symbol_type="module",
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                code_snippet="\n".join(lines[start_line - 1 : end_line]),
                trust_zone=classify_trust_zone(file_path, full_code),
                imports=imports,
            )
        )

    return symbols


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

    for file_path, changed_lines in changed_lines_map.items():
        if not file_path.endswith(".py"):
            continue
        content = head_files.get(file_path, "")
        if content:
            file_symbols = slice_ast_symbols(
                file_path,
                content,
                changed_lines,
                tree=index.trees.get(file_path),
            )[: config.max_symbols_per_file]
            all_symbols.extend(file_symbols)

    changed_files = list(changed_lines_map.keys())
    changed_py_files = sum(1 for p in changed_files if p.endswith(".py"))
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
        changed_py_files=changed_py_files,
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
        "candidate_findings": [],  # initialize empty list for reducers
        "repro_tests": {},
        "verified_findings": [],
    }
