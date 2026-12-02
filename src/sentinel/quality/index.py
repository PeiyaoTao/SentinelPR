"""Shared polyglot index. Resolution is conservative and never imports or executes target modules."""

import ast
from dataclasses import dataclass
import hashlib
import json
from pathlib import PurePosixPath
import posixpath
from typing import Any, Literal, Optional

from sentinel.languages import (
    ExtractedSymbol,
    ParsedUnit,
    get_adapter_by_name,
    get_adapter_for_path,
    is_supported_source_file,
    strip_test_stem,
)
from sentinel.quality.models import SourceLocation

_JS_TS_RESOLVE_EXTS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def scoped_nodes(node):
    """Walk one Python lexical scope, excluding nested functions, classes and lambdas."""
    yield node
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            yield from scoped_nodes(child)


def local_definition_names(node):
    """Collect local Python definition bindings without entering nested scopes."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield child.name
        elif not isinstance(child, ast.Lambda):
            yield from local_definition_names(child)


def compute_cyclomatic_complexity(node: ast.AST, *, include_nested: bool = False) -> int:
    """Calculate cyclomatic branch complexity for a Python lexical scope or subtree."""
    complexity = 1
    nodes = ast.walk(node) if include_nested else scoped_nodes(node)
    for item in nodes:
        if isinstance(item, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.IfExp)):
            complexity += 1
        elif isinstance(item, ast.comprehension):
            complexity += 1 + len(item.ifs)
        elif isinstance(item, ast.BoolOp):
            complexity += len(item.values) - 1
    return complexity


@dataclass(frozen=True)
class Symbol:
    id: str
    name: str
    qualified_name: str
    module: str
    location: SourceLocation
    node: Any
    kind: Literal["function", "class"] = "function"
    language: str = "python"
    extracted: Optional[ExtractedSymbol] = None


@dataclass(frozen=True)
class Dependency:
    source: str
    target: str
    location: SourceLocation


class RepositoryIndex:
    def __init__(self, files: dict[str, str]):
        self.files = {p: text for p, text in sorted(files.items()) if is_supported_source_file(p)}
        self.hashes = {p: digest(text) for p, text in self.files.items()}
        self.snapshot_id = digest(json.dumps(self.hashes, sort_keys=True))
        self.units: dict[str, ParsedUnit] = {}
        self.languages: dict[str, str] = {}
        self.trees: dict[str, ast.Module] = {}
        self.symbols: dict[str, Symbol] = {}
        self.modules: dict[str, str] = {}
        self.module_names: dict[str, str] = {}
        self.dependencies: list[Dependency] = []
        self.bindings: dict[str, dict[str, str]] = {}
        self.calls: dict[str, set[str]] = {}
        self.unresolved_calls = 0
        self.errors: dict[str, str] = {}
        self.limitations: list[str] = []
        self._extracted_by_path: dict[str, list[ExtractedSymbol]] = {}
        ambiguous: set[str] = set()

        for path, text in self.files.items():
            adapter = get_adapter_for_path(path)
            if adapter is None:
                continue
            unit = adapter.parse(path, text)
            if unit.has_syntax_error or unit.tree is None:
                self.errors[path] = unit.error_message or "SyntaxError"
                continue
            self.units[path] = unit
            self.languages[path] = unit.language
            parts = list(PurePosixPath(path).with_suffix("").parts)
            if len(parts) > 1 and parts[0] == "src":
                parts.pop(0)
            if parts and parts[-1] == "__init__":
                parts.pop()
            module = ".".join(parts)
            self.module_names[path] = module
            if module in self.modules:
                ambiguous.add(module)
            self.modules[module] = path

            if unit.language == "python":
                self.trees[path] = unit.tree
                self._index_symbols(path, module, unit.tree)
            else:
                self._index_polyglot_symbols(path, module, adapter, unit)

        for name in ambiguous:
            del self.modules[name]
            self.limitations.append(f"Ambiguous module name {name!r}; imports to it were not resolved.")

        for path, tree in self.trees.items():
            self._index_imports(path, tree)
        for path, unit in self.units.items():
            if unit.language != "python":
                self._index_polyglot_imports(path, unit)
        self._index_calls()

    def _index_symbols(self, path, module, tree):
        def visit(node, parents=()):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    qualified = ".".join((*parents, child.name))
                    sid = f"{path}::{qualified}@{child.lineno}"
                    start = min([child.lineno, *(d.lineno for d in child.decorator_list)])
                    assert child.end_lineno is not None
                    kind: Literal["function", "class"] = "class" if isinstance(child, ast.ClassDef) else "function"
                    self.symbols[sid] = Symbol(
                        sid,
                        child.name,
                        qualified,
                        module,
                        SourceLocation(file_path=path, start_line=start, end_line=child.end_lineno),
                        child,
                        kind=kind,
                        language="python",
                    )
                    visit(child, (*parents, child.name))
                else:
                    visit(child, parents)

        visit(tree)

    def _index_polyglot_symbols(self, path: str, module: str, adapter, unit: ParsedUnit) -> None:
        extracted = adapter.extract_index_symbols(unit)
        self._extracted_by_path[path] = extracted
        for sym in extracted:
            sid = f"{path}::{sym.qualified_name}@{sym.start_line}"
            self.symbols[sid] = Symbol(
                id=sid,
                name=sym.name,
                qualified_name=sym.qualified_name,
                module=module,
                location=SourceLocation(file_path=path, start_line=sym.start_line, end_line=sym.end_line),
                node=sym.syntax_node,
                kind=sym.kind,
                language=unit.language,
                extracted=sym,
            )

    def _index_imports(self, path, tree):
        bindings: dict[str, str] = {}
        self.bindings[path] = bindings
        module = self.module_names[path]
        package = module if path.endswith("/__init__.py") else module.rpartition(".")[0]
        # Only unconditional module-level imports support definite dependency edges.
        for node in tree.body:
            imported = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bindings[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
                    imported.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parents = package.split(".") if package else []
                    if node.level > len(parents):
                        self.limitations.append(f"Unresolved relative import at {path}:{node.lineno}.")
                        continue
                    prefix = parents[: len(parents) - node.level + 1]
                    base = ".".join([*prefix, *([base] if base else [])])
                imported.append(base)
                for alias in node.names:
                    if alias.name != "*":
                        full = f"{base}.{alias.name}" if base else alias.name
                        bindings[alias.asname or alias.name] = full
                        imported.append(full)
            for name in dict.fromkeys(imported):
                target = self.modules.get(name)
                if target and target != path:
                    self.dependencies.append(
                        Dependency(
                            path,
                            target,
                            SourceLocation(file_path=path, start_line=node.lineno, end_line=node.end_lineno),
                        )
                    )
        # Rebound module names cannot be treated as their original import binding.
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bindings.pop(node.name, None)
                continue
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                for child in scoped_nodes(node):
                    if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                        bindings.pop(child.id, None)

    def _resolve_relative_path(self, source_path: str, spec: str, extensions: tuple[str, ...]) -> Optional[str]:
        parent = PurePosixPath(source_path).parent.as_posix()
        joined = spec if parent in {"", "."} else f"{parent}/{spec}"
        normalized = posixpath.normpath(joined)
        if normalized.startswith("../") or normalized == "..":
            return None
        candidates = [normalized]
        for ext in extensions:
            candidates.append(f"{normalized}{ext}")
            candidates.append(f"{normalized}/index{ext}")
        # Also resolve TS ESM `.js` import specifiers to `.ts`/`.tsx` files.
        stem = posixpath.splitext(normalized)[0]
        if stem != normalized:
            for ext in extensions:
                candidates.append(f"{stem}{ext}")
        for candidate in candidates:
            if candidate in self.files and candidate != source_path:
                return candidate
        return None

    def _index_polyglot_imports(self, path: str, unit: ParsedUnit) -> None:
        self.bindings[path] = {}
        adapter = get_adapter_by_name(unit.language)
        imports = adapter.extract_imports(unit)
        seen_targets: set[str] = set()
        for imp in imports:
            spec = imp.raw_specifier.strip()
            if not spec:
                continue
            resolved_targets: list[str] = []
            if unit.language in {"javascript", "typescript", "tsx"}:
                if spec.startswith("."):
                    target = self._resolve_relative_path(path, spec, _JS_TS_RESOLVE_EXTS)
                    if target:
                        resolved_targets.append(target)
                else:
                    dotted = spec.replace("/", ".")
                    target = self.modules.get(dotted)
                    if target and target != path:
                        resolved_targets.append(target)
            elif unit.language == "ruby":
                if spec.startswith(".") or "/" in spec:
                    target = self._resolve_relative_path(path, spec, (".rb",))
                    if target:
                        resolved_targets.append(target)
                else:
                    target = self.modules.get(spec.replace("/", "."))
                    if target and target != path:
                        resolved_targets.append(target)
            elif unit.language in {"c", "cpp"}:
                target = self._resolve_relative_path(path, spec, ())
                if target is None and spec in self.files:
                    target = spec
                if target and target != path:
                    resolved_targets.append(target)
            elif unit.language == "go":
                # Conservative directory-suffix match for intra-repo Go packages.
                suffix = spec.strip("/")
                matching_dirs: dict[str, list[str]] = {}
                for cand_path in self.files:
                    if cand_path == path or not cand_path.endswith(".go"):
                        continue
                    cand_dir = PurePosixPath(cand_path).parent.as_posix()
                    if cand_dir == suffix or cand_dir.endswith(f"/{suffix}") or suffix.endswith(f"/{cand_dir}"):
                        matching_dirs.setdefault(cand_dir, []).append(cand_path)
                if len(matching_dirs) == 1:
                    resolved_targets.extend(next(iter(matching_dirs.values())))
            else:
                # Java, Rust, C#, PHP conservative module/suffix matching.
                normalized = spec.replace("::", ".").replace("\\", ".").replace("/", ".").strip(".")
                if normalized.startswith("crate."):
                    normalized = normalized[len("crate.") :]
                for cand_mod in (normalized, normalized.rpartition(".")[0]):
                    if not cand_mod:
                        continue
                    target = self.modules.get(cand_mod)
                    if target and target != path:
                        resolved_targets.append(target)
                        break
                    matches = [p for m, p in self.modules.items() if (m == cand_mod or m.endswith(f".{cand_mod}")) and p != path]
                    if len(matches) == 1:
                        resolved_targets.append(matches[0])
                        break

            for target in resolved_targets:
                if target in seen_targets or target == path:
                    continue
                seen_targets.add(target)
                self.dependencies.append(
                    Dependency(
                        path,
                        target,
                        SourceLocation(file_path=path, start_line=imp.start_line, end_line=imp.end_line),
                    )
                )

    def call_name(self, path, node: ast.Call, symbol: Symbol) -> str | None:
        parts: list[str] = []
        value = node.func
        while isinstance(value, ast.Attribute):
            parts.insert(0, value.attr)
            value = value.value
        if not isinstance(value, ast.Name):
            return None
        parts.insert(0, value.id)
        assert isinstance(symbol.node, (ast.FunctionDef, ast.AsyncFunctionDef))
        args = symbol.node.args
        shadows = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
        shadows.update(a.arg for a in (args.vararg, args.kwarg) if a)
        shadows.update(n.id for n in scoped_nodes(symbol.node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
        shadows.update(local_definition_names(symbol.node))
        if parts[0] in shadows:
            return None
        binding = self.bindings[path].get(parts[0])
        return ".".join([binding or parts[0], *parts[1:]])

    def _index_calls(self):
        py_targets: dict[str, list[str]] = {}
        poly_by_file_and_name: dict[tuple[str, str], list[str]] = {}
        poly_by_lang_and_name: dict[tuple[str, str], list[str]] = {}

        for symbol in self.symbols.values():
            if symbol.kind != "function":
                continue
            if symbol.language == "python":
                if "." not in symbol.qualified_name:
                    py_targets.setdefault(f"{symbol.module}.{symbol.name}", []).append(symbol.id)
            else:
                poly_by_file_and_name.setdefault((symbol.location.file_path, symbol.name), []).append(symbol.id)
                poly_by_lang_and_name.setdefault((symbol.language, symbol.name), []).append(symbol.id)
                poly_by_lang_and_name.setdefault((symbol.language, symbol.qualified_name), []).append(symbol.id)

        for symbol in self.functions():
            self.calls[symbol.id] = set()
            if symbol.language == "python":
                for node in scoped_nodes(symbol.node):
                    if not isinstance(node, ast.Call):
                        continue
                    name = self.call_name(symbol.location.file_path, node, symbol)
                    candidates = py_targets.get(name, []) if name is not None else []
                    if not candidates and name and "." not in name:
                        candidates = py_targets.get(f"{symbol.module}.{name}", [])
                    if len(candidates) == 1:
                        self.calls[symbol.id].add(candidates[0])
                    else:
                        self.unresolved_calls += 1

        # Index conservative call edges for non-Python files.
        sym_by_key = {
            (s.location.file_path, s.qualified_name): s.id
            for s in self.functions()
            if s.language != "python"
        }
        for path, unit in self.units.items():
            if unit.language == "python":
                continue
            adapter = get_adapter_by_name(unit.language)
            dep_paths = self.get_module_dependencies(path)
            calls = adapter.extract_calls(unit, self._extracted_by_path.get(path, []))
            for call in calls:
                caller_id = sym_by_key.get((path, call.caller_qualified_name))
                if caller_id is None:
                    continue
                leaf = call.callee_name.replace("::", ".").split(".")[-1]
                candidates = poly_by_file_and_name.get((path, leaf), [])
                if not candidates:
                    dep_matches = [
                        sid
                        for dep in dep_paths
                        for sid in poly_by_file_and_name.get((dep, leaf), [])
                    ]
                    candidates = dep_matches
                if not candidates:
                    candidates = poly_by_lang_and_name.get((unit.language, leaf), [])
                if len(candidates) == 1:
                    self.calls[caller_id].add(candidates[0])
                else:
                    self.unresolved_calls += 1

    def functions(self) -> list[Symbol]:
        return [s for s in self.symbols.values() if s.kind == "function"]

    def get_symbol(self, symbol_id: str) -> Symbol:
        return self.symbols[symbol_id]

    def get_callers(self, symbol_id: str) -> list[Symbol]:
        self.get_symbol(symbol_id)
        return [self.symbols[s] for s, targets in self.calls.items() if symbol_id in targets]

    def get_callees(self, symbol_id: str) -> list[Symbol]:
        self.get_symbol(symbol_id)
        return [self.symbols[s] for s in sorted(self.calls.get(symbol_id, set()))]

    def get_module_dependencies(self, path: str) -> list[str]:
        return sorted({edge.target for edge in self.dependencies if edge.source == path})

    def get_related_tests(self, symbol_id: str) -> list[str]:
        from sentinel.repository import is_test_file

        path = self.get_symbol(symbol_id).location.file_path
        return sorted({edge.source for edge in self.dependencies if edge.target == path and is_test_file(edge.source)})

    def get_source(self, path: str, start_line: int, end_line: int) -> str:
        lines = self.files[path].splitlines()
        if not 1 <= start_line <= end_line <= len(lines):
            raise ValueError(f"Source range out of bounds: {path}:{start_line}-{end_line}")
        return "\n".join(lines[start_line - 1 : end_line])

    def pack_excerpts(
        self,
        anchors: list[tuple[str, int, int]],
        budget_chars: int,
        *,
        window: int = 30,
        envelope: dict | None = None,
        excerpts_key: str = "excerpts",
        extra_files: dict[str, str] | None = None,
    ) -> tuple[list[dict], bool]:
        """Pack primary source ranges plus callers, callees, related tests, and dependencies within budget."""
        all_files = {**(extra_files or {}), **self.files}
        primary = list(dict.fromkeys(anchors))
        requests: list[tuple[str, int, int]] = []
        for path, start, end in primary:
            lines = all_files.get(path, "").splitlines()
            if start == end and lines:
                w_start = max(1, start - window)
                w_end = min(len(lines), start + window)
                requests.append((path, w_start, w_end))
            else:
                requests.append((path, start, end))
        for path, start, _ in primary:
            for symbol in self.functions():
                if symbol.location.file_path != path or not symbol.location.start_line <= start <= symbol.location.end_line:
                    continue
                for related in self.get_callers(symbol.id) + self.get_callees(symbol.id):
                    loc = related.location
                    requests.append((loc.file_path, loc.start_line, loc.end_line))
                for test_path in self.get_related_tests(symbol.id):
                    test_lines = all_files.get(test_path, "").splitlines()
                    if test_lines:
                        requests.append((test_path, 1, min(len(test_lines), 100)))
            for dep_path in self.get_module_dependencies(path):
                dep_lines = all_files.get(dep_path, "").splitlines()
                if dep_lines:
                    requests.append((dep_path, 1, min(len(dep_lines), 60)))

        excerpts: list[dict] = []
        base = dict(envelope) if envelope is not None else {}
        for path, start, end in dict.fromkeys(requests):
            lines = all_files.get(path, "").splitlines()
            if not 1 <= start <= end <= len(lines):
                continue
            cur_start, cur_end = start, end
            anchor_line = next((a_start for a_path, a_start, _ in primary if a_path == path and cur_start <= a_start <= cur_end), cur_start)
            excerpt = {
                "file_path": path,
                "start_line": cur_start,
                "end_line": cur_end,
                "source": "\n".join(lines[cur_start - 1 : cur_end]),
            }
            candidate_payload = {**base, excerpts_key: [*excerpts, excerpt]} if envelope is not None else [*excerpts, excerpt]
            while len(json.dumps(candidate_payload)) > budget_chars:
                if cur_start < anchor_line:
                    cur_start += 1
                elif cur_end > anchor_line:
                    cur_end -= 1
                else:
                    break
                excerpt.update(
                    start_line=cur_start,
                    end_line=cur_end,
                    source="\n".join(lines[cur_start - 1 : cur_end]),
                )
                candidate_payload = {**base, excerpts_key: [*excerpts, excerpt]} if envelope is not None else [*excerpts, excerpt]
            if len(json.dumps(candidate_payload)) <= budget_chars:
                excerpts.append(excerpt)

        complete = bool(primary) and all(
            any(e["file_path"] == p and e["start_line"] <= s <= e_line <= e["end_line"] for e in excerpts)
            for p, s, e_line in primary
        )
        return excerpts, complete

    def fulfill_evidence_requests(
        self,
        requests: list[Any],
        existing_excerpts: list[dict],
        budget_chars: int,
    ) -> list[dict]:
        """Fulfill bounded whitelisted read-only evidence requests over indexed files."""
        new_excerpts: list[dict] = []
        current = list(existing_excerpts)
        for req in requests:
            action = getattr(req, "action", req.get("action") if isinstance(req, dict) else "")
            target = getattr(req, "target", req.get("target") if isinstance(req, dict) else "")
            matches = [
                s
                for s in self.symbols.values()
                if s.name == target or s.qualified_name == target or s.id == target or s.location.file_path == target
            ]
            candidate_ranges: list[tuple[str, int, int]] = []
            if action == "fetch_symbol_def":
                candidate_ranges.extend((s.location.file_path, s.location.start_line, s.location.end_line) for s in matches[:3])
                if not matches and target in self.files:
                    lines = self.files[target].splitlines()
                    if lines:
                        candidate_ranges.append((target, 1, min(len(lines), 80)))
            elif action == "fetch_callers":
                for sym in matches[:2]:
                    candidate_ranges.extend(
                        (caller.location.file_path, caller.location.start_line, caller.location.end_line)
                        for caller in self.get_callers(sym.id)[:3]
                    )
            elif action == "fetch_related_test":
                for sym in matches[:2]:
                    for test_path in self.get_related_tests(sym.id)[:2]:
                        lines = self.files.get(test_path, "").splitlines()
                        if lines:
                            candidate_ranges.append((test_path, 1, min(len(lines), 100)))
            for path, start, end in dict.fromkeys(candidate_ranges):
                if any(e["file_path"] == path and e["start_line"] <= start <= end <= e["end_line"] for e in current):
                    continue
                if path not in self.files:
                    continue
                excerpt = {
                    "file_path": path,
                    "start_line": start,
                    "end_line": end,
                    "source": self.get_source(path, start, end),
                }
                if len(json.dumps([*current, excerpt])) <= budget_chars:
                    current.append(excerpt)
                    new_excerpts.append(excerpt)
        return new_excerpts

    @staticmethod
    def _test_file_neighbors(candidates: set[str]) -> dict[str, set[str]]:
        """Group polyglot test files with matching source modules by normalized stem."""
        stems: dict[str, list[str]] = {}
        neighbors: dict[str, set[str]] = {p: set() for p in candidates}
        for path in sorted(candidates):
            stems.setdefault(strip_test_stem(path), []).append(path)
        for group in stems.values():
            if len(group) > 1:
                for p in group:
                    neighbors[p].update(other for other in group if other != p)
        return neighbors

    def _file_adjacency(self, candidates: set[str]) -> dict[str, set[str]]:
        """Build undirected dependency/call/test adjacency over candidate source paths."""
        adj = self._test_file_neighbors(candidates)
        for edge in self.dependencies:
            if edge.source in candidates and edge.target in candidates and edge.source != edge.target:
                adj[edge.source].add(edge.target)
                adj[edge.target].add(edge.source)
        for caller_id, callee_ids in self.calls.items():
            caller_sym = self.symbols.get(caller_id)
            if caller_sym is None:
                continue
            src = caller_sym.location.file_path
            if src not in candidates:
                continue
            for callee_id in callee_ids:
                callee_sym = self.symbols.get(callee_id)
                if callee_sym is not None and callee_sym.location.file_path in candidates and callee_sym.location.file_path != src:
                    dst = callee_sym.location.file_path
                    adj[src].add(dst)
                    adj[dst].add(src)
        return adj

    def build_semantic_bundles(self, file_paths: list[str], *, max_bundle_files: int = 4) -> list[list[str]]:
        """Cluster coupled source files into bounded semantic review units."""
        ordered = list(dict.fromkeys(p for p in file_paths if is_supported_source_file(p)))
        if not ordered:
            return []
        limit = max(1, max_bundle_files)
        order_pos = {p: idx for idx, p in enumerate(ordered)}
        adj = self._file_adjacency(set(ordered))

        visited: set[str] = set()
        bundles: list[list[str]] = []
        for seed in ordered:
            if seed in visited:
                continue
            # Collect component nodes via BFS so hub/coupled neighbors stay adjacent.
            component: list[str] = []
            queue = [seed]
            visited.add(seed)
            while queue:
                cur = queue.pop(0)
                component.append(cur)
                neighbors = sorted(adj.get(cur, ()), key=lambda p: (-len(adj.get(p, ())), order_pos[p]))
                for nxt in neighbors:
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append(nxt)
            for i in range(0, len(component), limit):
                bundles.append(component[i : i + limit])
        return bundles

    def expand_delta_scope(self, delta_files: list[str], candidate_files: list[str]) -> list[str]:
        """Expand synchronize-delta files by 1-hop importer/caller neighbors within PR candidates."""
        candidates = list(dict.fromkeys(p for p in candidate_files if is_supported_source_file(p)))
        candidate_set = set(candidates)
        delta_set = {p for p in delta_files if p in candidate_set}
        if not delta_set:
            return candidates
        adj = self._file_adjacency(candidate_set)
        expanded = set(delta_set)
        for path in delta_set:
            expanded.update(adj.get(path, ()))
        return [p for p in candidates if p in expanded]
