"""Fast-path Python syntax adapter backed by the standard-library ast module."""

import ast
from typing import Optional

from sentinel.languages.base import (
    ExtractedCall,
    ExtractedImport,
    ExtractedSymbol,
    LanguageProfile,
    ParsedUnit,
)
from sentinel.languages.profiles import LANGUAGE_PROFILES, classify_trust_zone_for_profile
from sentinel.state import ASTSymbolScope, Finding, FindingCategory


def _scoped_ast_nodes(node: ast.AST):
    yield node
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            yield from _scoped_ast_nodes(child)


class PythonASTAdapter:
    """Zero-overhead Python syntax adapter preserving existing stdlib ast semantics."""

    profile: LanguageProfile = LANGUAGE_PROFILES["python"]

    def parse(self, path: str, source: str) -> ParsedUnit:
        try:
            tree = ast.parse(source, filename=path)
            return ParsedUnit(file_path=path, language="python", source=source, tree=tree)
        except (SyntaxError, ValueError) as error:
            return ParsedUnit(
                file_path=path,
                language="python",
                source=source,
                tree=None,
                has_syntax_error=True,
                error_message=f"{type(error).__name__}: {error}",
            )

    def is_valid_syntax(self, code: str) -> bool:
        try:
            ast.parse(code)
            return True
        except (SyntaxError, ValueError):
            return False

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

        tree = unit.tree if (unit is not None and isinstance(unit.tree, ast.Module)) else None
        if tree is None:
            try:
                tree = ast.parse(source, filename=path)
            except (SyntaxError, ValueError):
                return [
                    ASTSymbolScope(
                        symbol_name=path.split("/")[-1],
                        symbol_type="file",
                        language="python",
                        file_path=path,
                        start_line=1,
                        end_line=len(source.splitlines()),
                        code_snippet=source,
                        trust_zone=classify_trust_zone_for_profile(path, source, self.profile),
                        imports=[],
                    )
                ]

        lines = source.splitlines()
        imports: list[str] = []
        for import_node in tree.body:
            if isinstance(import_node, (ast.Import, ast.ImportFrom)):
                start = import_node.lineno - 1
                end = import_node.end_lineno or import_node.lineno
                imports.append("\n".join(lines[start:end]))

        covered_lines: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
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
                    symbols.append(
                        ASTSymbolScope(
                            symbol_name=node.name,
                            symbol_type=symbol_type,
                            language="python",
                            file_path=path,
                            start_line=start_line,
                            end_line=end_line,
                            code_snippet=snippet,
                            trust_zone=classify_trust_zone_for_profile(path, snippet, self.profile),
                            imports=imports,
                        )
                    )

        uncovered = changed_lines - covered_lines
        if uncovered:
            start_line = max(1, min(uncovered) - 2)
            end_line = min(len(lines), max(uncovered) + 3)
            symbols.append(
                ASTSymbolScope(
                    symbol_name="module_scope",
                    symbol_type="module",
                    language="python",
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
        parsed = unit.tree if (unit is not None and isinstance(unit.tree, ast.Module)) else ast.parse(source, filename=path)
        lines = source.splitlines()
        imports = [
            segment
            for n in parsed.body
            if isinstance(n, (ast.Import, ast.ImportFrom))
            if (segment := ast.get_source_segment(source, n)) is not None
        ]
        scopes: list[ASTSymbolScope] = []
        for node in parsed.body:
            decorators = getattr(node, "decorator_list", [])
            start = min([node.lineno, *(d.lineno for d in decorators)])
            end = node.end_lineno
            assert end is not None, "Parsed statements have an end line"
            snippet = "\n".join(lines[start - 1 : end])
            scopes.append(
                ASTSymbolScope(
                    symbol_name=getattr(node, "name", "module_scope"),
                    symbol_type=(
                        "class"
                        if isinstance(node, ast.ClassDef)
                        else "function"
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                        else "module"
                    ),
                    language="python",
                    file_path=path,
                    start_line=start,
                    end_line=end,
                    code_snippet=snippet,
                    trust_zone=classify_trust_zone_for_profile(path, snippet, self.profile),
                    imports=imports,
                )
            )
        return scopes

    def extract_index_symbols(self, unit: ParsedUnit) -> list[ExtractedSymbol]:
        return []

    def extract_imports(self, unit: ParsedUnit) -> list[ExtractedImport]:
        return []

    def extract_calls(
        self,
        unit: ParsedUnit,
        symbols: list[ExtractedSymbol],
    ) -> list[ExtractedCall]:
        return []

    def cyclomatic_complexity(self, code: str) -> int:
        try:
            tree = ast.parse(code)
        except (SyntaxError, ValueError):
            return 1
        complexity = 1
        for item in ast.walk(tree):
            if isinstance(item, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.IfExp)):
                complexity += 1
            elif isinstance(item, ast.comprehension):
                complexity += 1 + len(item.ifs)
            elif isinstance(item, ast.BoolOp):
                complexity += len(item.values) - 1
        return complexity

    def run_declarative_rules(
        self,
        unit: ParsedUnit,
        symbols: list[ASTSymbolScope],
        *,
        categories: Optional[set[FindingCategory]] = None,
        line_offset: int = 0,
    ) -> list[Finding]:
        return []
