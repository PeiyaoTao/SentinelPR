"""Unified Tree-sitter syntax adapter driving all non-Python languages via LanguageProfile."""

from functools import lru_cache
import hashlib
from typing import Iterable, Optional
import uuid

from tree_sitter import Language, Node, Parser, Query, QueryCursor
from tree_sitter_language_pack import get_language

from sentinel.languages.base import (
    ExtractedCall,
    ExtractedImport,
    ExtractedSymbol,
    LanguageProfile,
    ParsedUnit,
)
from sentinel.languages.profiles import classify_trust_zone_for_profile
from sentinel.languages.rules import load_query_source, rules_for_language
from sentinel.state import ASTSymbolScope, EvidenceSource, Finding, FindingCategory

_WRAPPER_TYPES = frozenset({"export_statement", "decorated_definition"})
_PRECEDING_ATTR_TYPES = frozenset({"attribute_item", "inner_attribute_item"})
_IGNORED_SIBLING_TYPES = frozenset({"comment", "line_comment", "block_comment", "{", "}", ";", ","})
_CASE_LABEL_TYPES = frozenset({"switch_case", "switch_default", "case_statement", "default_case", "expression_case", "type_case", "switch_label"})
_LITERAL_OR_ID_LEAF_TYPES = frozenset(
    {
        "identifier",
        "property_identifier",
        "field_identifier",
        "type_identifier",
        "number",
        "integer",
        "int_literal",
        "number_literal",
        "integer_literal",
        "string",
        "string_literal",
        "string_fragment",
        "string_content",
        "interpreted_string_literal_content",
        "true",
        "false",
        "null",
        "nil",
        "none",
        "name",
    }
)


@lru_cache(maxsize=32)
def _load_language(ts_grammar: str) -> Language:
    return get_language(ts_grammar)  # type: ignore[arg-type]


@lru_cache(maxsize=128)
def _compile_query(ts_grammar: str, query_path: str) -> Query:
    return Query(_load_language(ts_grammar), load_query_source(query_path))


def _node_text(node: Node, raw: bytes) -> str:
    return raw[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _first_error_line(node: Node) -> Optional[int]:
    if node.is_error or node.is_missing:
        return node.start_point[0] + 1
    for child in node.children:
        if child.has_error or child.is_error or child.is_missing:
            found = _first_error_line(child)
            if found is not None:
                return found
    return None


def _unwrap_declarator_name(node: Optional[Node], raw: bytes) -> str:
    cur = node
    depth = 0
    while cur is not None and depth < 8:
        depth += 1
        if cur.type in {"identifier", "field_identifier", "qualified_identifier", "destructor_name", "operator_name"}:
            return _node_text(cur, raw)
        inner = cur.child_by_field_name("declarator") or cur.child_by_field_name("name")
        if inner is not None:
            cur = inner
            continue
        named = [c for c in cur.named_children if c.type not in {"parameter_list", "template_argument_list"}]
        cur = named[0] if named else None
    return ""


def _extract_symbol_name(node: Node, raw: bytes) -> str:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return _node_text(name_node, raw)

    # C / C++ function definitions nest the identifier inside a declarator chain.
    decl_node = node.child_by_field_name("declarator")
    if decl_node is not None:
        name = _unwrap_declarator_name(decl_node, raw)
        if name:
            return name

    # Rust impl_item targets a type node rather than a `name` field.
    if node.type == "impl_item":
        type_node = node.child_by_field_name("type")
        if type_node is not None:
            return _node_text(type_node, raw)

    # JS / TS arrow functions & function expressions often take their name from variable_declarator/pair.
    parent = node.parent
    if parent is not None:
        if parent.type == "variable_declarator":
            var_name = parent.child_by_field_name("name")
            if var_name is not None:
                return _node_text(var_name, raw)
        if parent.type == "pair":
            key_node = parent.child_by_field_name("key")
            if key_node is not None:
                return _node_text(key_node, raw)

    return "<anonymous>"


def _symbol_start_line(node: Node) -> int:
    start_line = node.start_point[0] + 1
    cur = node
    while cur.parent is not None and cur.parent.type in _WRAPPER_TYPES:
        cur = cur.parent
        start_line = min(start_line, cur.start_point[0] + 1)
    # Rust attributes (#[get(...)]) are preceding siblings rather than children.
    prev = cur.prev_sibling
    while prev is not None and prev.type in _PRECEDING_ATTR_TYPES:
        start_line = min(start_line, prev.start_point[0] + 1)
        prev = prev.prev_sibling
    return start_line


def _find_body_node(node: Node, profile: LanguageProfile) -> Node:
    body = node.child_by_field_name("body")
    if body is not None:
        return body
    for child in node.named_children:
        if child.type in profile.block_node_types:
            return child
    return node


def _scoped_ts_nodes(root: Node, nested_boundary_types: frozenset[str]) -> Iterable[Node]:
    yield root
    for child in root.children:
        if child.type not in nested_boundary_types:
            yield from _scoped_ts_nodes(child, nested_boundary_types)


def _logical_op_increment(node: Node, raw: bytes, logical_ops: frozenset[str]) -> int:
    if node.type not in {"binary_expression", "boolean_operator", "binary"}:
        return 0
    op_node = node.child_by_field_name("operator")
    if op_node is not None:
        return 1 if _node_text(op_node, raw).strip() in logical_ops else 0
    for child in node.children:
        if not child.is_named and _node_text(child, raw).strip() in logical_ops:
            return 1
    return 0


def _compute_nesting_depth(
    node: Node,
    nesting_types: frozenset[str],
    boundary_types: frozenset[str],
    depth: int = 0,
) -> int:
    maximum = depth
    for child in node.children:
        if child.type in boundary_types:
            continue
        inc = 1 if child.type in nesting_types else 0
        maximum = max(maximum, _compute_nesting_depth(child, nesting_types, boundary_types, depth + inc))
    return maximum


def _canonicalize_body(
    node: Node,
    raw: bytes,
    boundary_types: frozenset[str],
    tokens: list[str],
) -> int:
    """Collect normalized structural tokens and count non-trivial statements in a function body."""
    stmt_count = 0
    for child in node.named_children:
        if child.type in _IGNORED_SIBLING_TYPES or child.type in boundary_types:
            continue
        if child.type.endswith("statement") or child.type.endswith("declaration") or child.type.endswith("expression"):
            stmt_count += 1
        if child.named_child_count == 0:
            val = _node_text(child, raw) if child.type in _LITERAL_OR_ID_LEAF_TYPES else ""
            tokens.append(f"{child.type}:{val}")
        else:
            tokens.append(f"({child.type}")
            stmt_count += _canonicalize_body(child, raw, boundary_types, tokens)
            tokens.append(")")
    return stmt_count


def _detect_unreachable(
    node: Node,
    raw: bytes,
    profile: LanguageProfile,
    boundary_types: frozenset[str],
) -> tuple[tuple[int, int, str, str], ...]:
    findings: list[tuple[int, int, str, str]] = []
    block_types = frozenset(profile.block_node_types)
    term_types = frozenset(profile.terminator_node_types)

    for candidate in _scoped_ts_nodes(node, boundary_types):
        if candidate.type not in block_types:
            continue
        children = [c for c in candidate.named_children if c.type not in _IGNORED_SIBLING_TYPES]
        for idx, stmt in enumerate(children[:-1]):
            if stmt.type in term_types:
                nxt = children[idx + 1]
                if nxt.type in _CASE_LABEL_TYPES:
                    continue
                digest_src = hashlib.sha256(_node_text(nxt, raw).encode("utf-8")).hexdigest()[:16]
                findings.append((nxt.start_point[0] + 1, nxt.end_point[0] + 1, stmt.type, digest_src))
                break
    return tuple(findings)


def _strip_quotes(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] in {"'", '"', "`", "<"} and text[-1] in {"'", '"', "`", ">"}:
        return text[1:-1]
    return text


def _callee_text(call_node: Node, raw: bytes, language: str) -> str:
    if language == "java" and call_node.type == "method_invocation":
        obj = call_node.child_by_field_name("object")
        name = call_node.child_by_field_name("name")
        if name is None:
            return ""
        n_txt = _node_text(name, raw)
        return f"{_node_text(obj, raw)}.{n_txt}" if obj is not None else n_txt
    if language == "java" and call_node.type == "object_creation_expression":
        t = call_node.child_by_field_name("type")
        return _node_text(t, raw) if t is not None else ""
    if language == "ruby" and call_node.type == "call":
        recv = call_node.child_by_field_name("receiver")
        meth = call_node.child_by_field_name("method")
        if meth is None:
            return ""
        m_txt = _node_text(meth, raw)
        return f"{_node_text(recv, raw)}.{m_txt}" if recv is not None else m_txt
    if language == "php":
        if call_node.type == "function_call_expression":
            fn = call_node.child_by_field_name("function")
            return _node_text(fn, raw) if fn is not None else ""
        name = call_node.child_by_field_name("name")
        return _node_text(name, raw) if name is not None else ""

    fn_node = call_node.child_by_field_name("function") or call_node.child_by_field_name("macro")
    if fn_node is not None:
        return _node_text(fn_node, raw)
    return ""


class TreeSitterAdapter:
    """Configuration-driven Tree-sitter adapter for non-Python languages."""

    def __init__(self, profile: LanguageProfile):
        self.profile = profile
        self._language = _load_language(profile.ts_grammar)
        self._func_types = frozenset(profile.function_node_types)
        self._class_types = frozenset(profile.class_node_types)
        self._branch_types = frozenset(profile.branch_node_types)
        self._nesting_types = frozenset(profile.nesting_node_types)
        self._logical_ops = frozenset(profile.logical_operators)
        self._boundary_types = self._func_types | self._class_types

    def parse(self, path: str, source: str) -> ParsedUnit:
        raw = source.encode("utf-8")
        tree = Parser(self._language).parse(raw)
        has_error = bool(tree.root_node.has_error)
        err_msg: Optional[str] = None
        if has_error:
            err_line = _first_error_line(tree.root_node)
            loc = f" near line {err_line}" if err_line is not None else ""
            err_msg = f"SyntaxError: invalid {self.profile.name} syntax{loc}"
        return ParsedUnit(
            file_path=path,
            language=self.profile.name,
            source=source,
            tree=tree,
            has_syntax_error=has_error,
            error_message=err_msg,
        )

    def is_valid_syntax(self, code: str) -> bool:
        if not code.strip():
            return True
        candidate = code
        if self.profile.name == "php" and "<?" not in code:
            candidate = "<?php\n" + code
        tree = Parser(self._language).parse(candidate.encode("utf-8"))
        return not tree.root_node.has_error

    def _collect_import_lines(self, unit: ParsedUnit, raw: bytes, lines: list[str]) -> list[str]:
        imports: list[str] = []
        import_types = frozenset(self.profile.import_node_types)
        if not import_types or unit.tree is None:
            return imports
        for child in unit.tree.root_node.named_children:
            if child.type in import_types:
                if self.profile.name == "ruby" and _callee_text(child, raw, "ruby") not in {"require", "require_relative"}:
                    continue
                s_line = child.start_point[0]
                e_line = child.end_point[0] + 1
                imports.append("\n".join(lines[s_line:e_line]))
        return imports

    def slice_symbols(
        self,
        path: str,
        source: str,
        changed_lines: set[int],
        *,
        unit: Optional[ParsedUnit] = None,
    ) -> list[ASTSymbolScope]:
        symbols: list[ASTSymbolScope] = []
        if not source.strip():
            return symbols

        parsed = unit if (unit is not None and unit.tree is not None) else self.parse(path, source)
        if parsed.has_syntax_error or parsed.tree is None:
            return [
                ASTSymbolScope(
                    symbol_name=path.split("/")[-1],
                    symbol_type="file",
                    language=self.profile.name,
                    file_path=path,
                    start_line=1,
                    end_line=len(source.splitlines()),
                    code_snippet=source,
                    trust_zone=classify_trust_zone_for_profile(path, source, self.profile),
                    imports=[],
                )
            ]

        raw = source.encode("utf-8")
        lines = source.splitlines()
        imports = self._collect_import_lines(parsed, raw, lines)
        covered_lines: set[int] = set()

        def visit(node: Node) -> None:
            if node.type in self._boundary_types:
                name = _extract_symbol_name(node, raw)
                if name != "<anonymous>":
                    start_line = _symbol_start_line(node)
                    end_line = node.end_point[0] + 1
                    node_range = set(range(start_line, end_line + 1))
                    if node_range.intersection(changed_lines):
                        covered_lines.update(node_range)
                        snippet = "\n".join(lines[start_line - 1 : end_line])
                        symbol_type = "class" if node.type in self._class_types else "function"
                        symbols.append(
                            ASTSymbolScope(
                                symbol_name=name,
                                symbol_type=symbol_type,
                                language=self.profile.name,
                                file_path=path,
                                start_line=start_line,
                                end_line=end_line,
                                code_snippet=snippet,
                                trust_zone=classify_trust_zone_for_profile(path, snippet, self.profile),
                                imports=imports,
                            )
                        )
            for child in node.children:
                visit(child)

        visit(parsed.tree.root_node)

        uncovered = changed_lines - covered_lines
        if uncovered:
            start_line = max(1, min(uncovered) - 2)
            end_line = min(len(lines), max(uncovered) + 3)
            symbols.append(
                ASTSymbolScope(
                    symbol_name="module_scope",
                    symbol_type="module",
                    language=self.profile.name,
                    file_path=path,
                    start_line=start_line,
                    end_line=end_line,
                    code_snippet="\n".join(lines[start_line - 1 : end_line]),
                    trust_zone=classify_trust_zone_for_profile(path, source, self.profile),
                    imports=imports,
                )
            )
        return symbols

    def repository_symbols(
        self,
        path: str,
        source: str,
        *,
        unit: Optional[ParsedUnit] = None,
    ) -> list[ASTSymbolScope]:
        parsed = unit if (unit is not None and unit.tree is not None) else self.parse(path, source)
        if parsed.tree is None:
            return []
        raw = source.encode("utf-8")
        lines = source.splitlines()
        imports = self._collect_import_lines(parsed, raw, lines)
        scopes: list[ASTSymbolScope] = []
        import_types = frozenset(self.profile.import_node_types)

        def collect_top_level(container: Node) -> None:
            for node in container.named_children:
                if node.type in _IGNORED_SIBLING_TYPES or node.type in _PRECEDING_ATTR_TYPES:
                    continue
                if node.type in import_types:
                    if not (self.profile.name == "ruby" and _callee_text(node, raw, "ruby") not in {"require", "require_relative"}):
                        continue
                if node.type == "export_statement":
                    decl = node.child_by_field_name("declaration")
                    target = decl if decl is not None else node
                    if target.type in self._boundary_types:
                        add_scope(target, start_override=node.start_point[0] + 1)
                        continue
                if node.type in {"namespace_declaration", "module"}:
                    body = node.child_by_field_name("body")
                    if body is not None:
                        collect_top_level(body)
                        continue
                if node.type in self._boundary_types:
                    add_scope(node)
                else:
                    # Handle `export const fn = () => ...` / `type_declaration` wrapping `type_spec`.
                    nested = [c for c in node.named_children if c.type in self._boundary_types]
                    if nested:
                        for sub in nested:
                            add_scope(sub, start_override=node.start_point[0] + 1)
                    else:
                        start_line = node.start_point[0] + 1
                        end_line = node.end_point[0] + 1
                        snippet = "\n".join(lines[start_line - 1 : end_line])
                        scopes.append(
                            ASTSymbolScope(
                                symbol_name="module_scope",
                                symbol_type="module",
                                language=self.profile.name,
                                file_path=path,
                                start_line=start_line,
                                end_line=end_line,
                                code_snippet=snippet,
                                trust_zone=classify_trust_zone_for_profile(path, snippet, self.profile),
                                imports=imports,
                            )
                        )

        def add_scope(node: Node, *, start_override: Optional[int] = None) -> None:
            name = _extract_symbol_name(node, raw)
            start_line = min(start_override, _symbol_start_line(node)) if start_override is not None else _symbol_start_line(node)
            end_line = node.end_point[0] + 1
            snippet = "\n".join(lines[start_line - 1 : end_line])
            scopes.append(
                ASTSymbolScope(
                    symbol_name=name,
                    symbol_type="class" if node.type in self._class_types else "function",
                    language=self.profile.name,
                    file_path=path,
                    start_line=start_line,
                    end_line=end_line,
                    code_snippet=snippet,
                    trust_zone=classify_trust_zone_for_profile(path, snippet, self.profile),
                    imports=imports,
                )
            )

        collect_top_level(parsed.tree.root_node)
        return scopes

    def _node_cyclomatic_complexity(self, node: Node, raw: bytes) -> int:
        complexity = 1
        for item in _scoped_ts_nodes(node, self._boundary_types):
            if item.type in self._branch_types:
                complexity += 1
            complexity += _logical_op_increment(item, raw, self._logical_ops)
        return complexity

    def extract_index_symbols(self, unit: ParsedUnit) -> list[ExtractedSymbol]:
        if unit.tree is None or unit.has_syntax_error:
            return []
        raw = unit.source.encode("utf-8")
        extracted: list[ExtractedSymbol] = []

        def visit(node: Node, parents: tuple[str, ...]) -> None:
            for child in node.children:
                if child.type in self._boundary_types:
                    name = _extract_symbol_name(child, raw)
                    if name == "<anonymous>":
                        visit(child, parents)
                        continue
                    qualified = ".".join((*parents, name))
                    start_line = _symbol_start_line(child)
                    end_line = child.end_point[0] + 1
                    body_node = _find_body_node(child, self.profile)
                    is_func = child.type in self._func_types
                    if is_func:
                        complexity = self._node_cyclomatic_complexity(body_node, raw)
                        depth = _compute_nesting_depth(body_node, self._nesting_types, self._boundary_types)
                        tokens: list[str] = []
                        params = child.child_by_field_name("parameters")
                        if params is not None:
                            _canonicalize_body(params, raw, self._boundary_types, tokens)
                        tokens.append("|")
                        stmt_count = _canonicalize_body(body_node, raw, self._boundary_types, tokens)
                        canonical = " ".join(tokens)
                        unreachable = _detect_unreachable(body_node, raw, self.profile, self._boundary_types)
                    else:
                        complexity = 1
                        depth = 0
                        stmt_count = 0
                        canonical = ""
                        unreachable = ()
                    extracted.append(
                        ExtractedSymbol(
                            name=name,
                            qualified_name=qualified,
                            kind="function" if is_func else "class",
                            start_line=start_line,
                            end_line=end_line,
                            body_start_line=child.start_point[0] + 1,
                            body_end_line=end_line,
                            syntax_node=child,
                            cyclomatic_complexity=complexity,
                            max_nesting_depth=depth,
                            statement_count=stmt_count,
                            canonical_body=canonical,
                            unreachable_locations=unreachable,
                        )
                    )
                    visit(child, (*parents, name))
                else:
                    visit(child, parents)

        visit(unit.tree.root_node, ())
        return extracted

    def extract_imports(self, unit: ParsedUnit) -> list[ExtractedImport]:
        if unit.tree is None or unit.has_syntax_error:
            return []
        raw = unit.source.encode("utf-8")
        results: list[ExtractedImport] = []
        import_types = frozenset(self.profile.import_node_types)

        def collect_strings(node: Node) -> list[str]:
            found: list[str] = []
            if node.type in {"string", "interpreted_string_literal", "string_literal", "system_lib_string"}:
                found.append(_strip_quotes(_node_text(node, raw)))
                return found
            for child in node.children:
                found.extend(collect_strings(child))
            return found

        for node in unit.tree.root_node.named_children:
            s_line = node.start_point[0] + 1
            e_line = node.end_point[0] + 1

            # Handle CommonJS `const x = require("./mod")` at module top level in JS/TS.
            if self.profile.name in {"javascript", "typescript", "tsx"} and node.type in {"lexical_declaration", "variable_declaration", "expression_statement"}:
                for cand in _scoped_ts_nodes(node, self._boundary_types):
                    if cand.type == "call_expression" and _callee_text(cand, raw, self.profile.name) == "require":
                        for spec in collect_strings(cand):
                            if spec:
                                results.append(ExtractedImport(raw_specifier=spec, start_line=s_line, end_line=e_line))
                continue

            if node.type not in import_types:
                continue

            if self.profile.name in {"javascript", "typescript", "tsx"}:
                src = node.child_by_field_name("source")
                if src is not None:
                    spec = _strip_quotes(_node_text(src, raw))
                    if spec:
                        results.append(ExtractedImport(raw_specifier=spec, start_line=s_line, end_line=e_line))
            elif self.profile.name == "go":
                for spec in collect_strings(node):
                    if spec:
                        results.append(ExtractedImport(raw_specifier=spec, start_line=s_line, end_line=e_line))
            elif self.profile.name == "java":
                for child in node.named_children:
                    if child.type in {"scoped_identifier", "identifier"}:
                        results.append(ExtractedImport(raw_specifier=_node_text(child, raw), start_line=s_line, end_line=e_line))
                        break
            elif self.profile.name == "rust":
                arg = node.child_by_field_name("argument")
                if arg is not None:
                    results.append(ExtractedImport(raw_specifier=_node_text(arg, raw), start_line=s_line, end_line=e_line))
            elif self.profile.name in {"c", "cpp"}:
                path_node = node.child_by_field_name("path")
                if path_node is not None and path_node.type == "string_literal":
                    results.append(ExtractedImport(raw_specifier=_strip_quotes(_node_text(path_node, raw)), start_line=s_line, end_line=e_line))
            elif self.profile.name == "csharp":
                for child in node.named_children:
                    if child.type in {"qualified_name", "identifier"}:
                        results.append(ExtractedImport(raw_specifier=_node_text(child, raw), start_line=s_line, end_line=e_line))
                        break
            elif self.profile.name == "ruby":
                if _callee_text(node, raw, "ruby") in {"require", "require_relative"}:
                    for spec in collect_strings(node):
                        if spec:
                            results.append(ExtractedImport(raw_specifier=spec, start_line=s_line, end_line=e_line))
            elif self.profile.name == "php":
                if node.type == "namespace_use_declaration":
                    for child in node.named_children:
                        if child.type == "namespace_use_clause":
                            results.append(ExtractedImport(raw_specifier=_node_text(child, raw), start_line=s_line, end_line=e_line))
                else:
                    for spec in collect_strings(node):
                        if spec:
                            results.append(ExtractedImport(raw_specifier=spec, start_line=s_line, end_line=e_line))

        return results

    def extract_calls(
        self,
        unit: ParsedUnit,
        symbols: list[ExtractedSymbol],
    ) -> list[ExtractedCall]:
        if unit.tree is None or unit.has_syntax_error:
            return []
        raw = unit.source.encode("utf-8")
        call_types = frozenset(self.profile.call_node_types)
        calls: list[ExtractedCall] = []

        for sym in symbols:
            if sym.kind != "function" or sym.syntax_node is None:
                continue
            body_node = _find_body_node(sym.syntax_node, self.profile)
            for node in _scoped_ts_nodes(body_node, self._boundary_types):
                if node.type not in call_types:
                    continue
                callee = _callee_text(node, raw, self.profile.name).strip()
                if not callee:
                    continue
                if self.profile.name == "ruby" and callee in {"require", "require_relative"}:
                    continue
                calls.append(
                    ExtractedCall(
                        caller_qualified_name=sym.qualified_name,
                        callee_name=callee,
                        line=node.start_point[0] + 1,
                    )
                )
        return calls

    def cyclomatic_complexity(self, code: str) -> int:
        if not code.strip():
            return 1
        unit = self.parse("<snippet>", code)
        if unit.tree is None:
            return 1
        raw = code.encode("utf-8")
        # Include nested nodes in standalone snippet complexity (matching risk.py fallback semantics).
        complexity = 1
        stack = [unit.tree.root_node]
        while stack:
            item = stack.pop()
            if item.type in self._branch_types:
                complexity += 1
            complexity += _logical_op_increment(item, raw, self._logical_ops)
            stack.extend(item.children)
        return complexity

    def run_declarative_rules(
        self,
        unit: ParsedUnit,
        symbols: list[ASTSymbolScope],
        *,
        categories: Optional[set[FindingCategory]] = None,
        line_offset: int = 0,
    ) -> list[Finding]:
        if unit.tree is None or unit.has_syntax_error or not symbols:
            return []
        specs = rules_for_language(self.profile.name, categories=categories)
        if not specs:
            return []

        raw = unit.source.encode("utf-8")
        findings: list[Finding] = []
        seen: set[tuple[str, int, str]] = set()
        # Prefer the narrowest enclosing symbol when multiple symbols overlap (e.g. class + method).
        ordered_symbols = sorted(symbols, key=lambda s: (s.end_line - s.start_line, s.start_line))

        for spec in specs:
            query = _compile_query(self.profile.ts_grammar, spec.query_path)
            captures = QueryCursor(query).captures(unit.tree.root_node)
            matched_nodes = captures.get(spec.capture_name, [])
            for node in matched_nodes:
                if spec.predicate is not None and not spec.predicate(node, raw):
                    continue
                start_line = node.start_point[0] + 1 + line_offset
                end_line = max(start_line, node.end_point[0] + 1 + line_offset)
                enclosing = next(
                    (s for s in ordered_symbols if s.start_line <= start_line <= s.end_line),
                    None,
                )
                if enclosing is None:
                    continue
                if spec.only_trust_zones is not None and enclosing.trust_zone not in spec.only_trust_zones:
                    continue
                if enclosing.trust_zone in spec.skip_trust_zones:
                    continue
                dedupe_key = (enclosing.file_path, start_line, spec.rule_id)
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                prefix = {
                    FindingCategory.SECURITY: "SEC",
                    FindingCategory.LOGIC: "LOGIC",
                    FindingCategory.ANTI_BLOAT: "BLOAT",
                    FindingCategory.RISK: "RISK",
                }[spec.category]
                findings.append(
                    Finding(
                        id=f"{prefix}-{uuid.uuid4().hex[:8]}",
                        rule_id=spec.rule_id,
                        hypothesis=spec.hypothesis,
                        evidence_source=EvidenceSource.STATIC_AST,
                        category=spec.category,
                        severity=spec.severity,
                        file_path=enclosing.file_path,
                        start_line=start_line,
                        end_line=end_line,
                        title=spec.title,
                        explanation=spec.explanation,
                        suggested_fix=spec.suggested_fix,
                        trust_zone=enclosing.trust_zone,
                        proof_status=spec.proof_status,
                    )
                )
        return findings
