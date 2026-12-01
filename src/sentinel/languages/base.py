"""Language-agnostic syntax abstraction and unified IR models."""

from dataclasses import dataclass
from typing import Any, Literal, Optional, Protocol

from sentinel.state import ASTSymbolScope, Finding, FindingCategory


@dataclass(frozen=True)
class LanguageProfile:
    """Declarative grammar and structural node mapping for a programming language."""

    name: str
    ts_grammar: str
    extensions: tuple[str, ...]
    function_node_types: tuple[str, ...]
    class_node_types: tuple[str, ...]
    branch_node_types: tuple[str, ...]
    nesting_node_types: tuple[str, ...]
    import_node_types: tuple[str, ...]
    call_node_types: tuple[str, ...]
    terminator_node_types: tuple[str, ...]
    block_node_types: tuple[str, ...]
    perimeter_annotations: tuple[str, ...]
    test_filename_patterns: tuple[str, ...]
    comment_prefix: str
    logical_operators: tuple[str, ...] = ("&&", "||", "??", "and", "or")


@dataclass
class ParsedUnit:
    """Parsed syntax unit for a single source file."""

    file_path: str
    language: str
    source: str
    tree: Any
    has_syntax_error: bool = False
    error_message: Optional[str] = None


@dataclass(frozen=True)
class ExtractedSymbol:
    """Pre-measured symbol record used by RepositoryIndex and quality specialists."""

    name: str
    qualified_name: str
    kind: Literal["function", "class"]
    start_line: int
    end_line: int
    body_start_line: int
    body_end_line: int
    syntax_node: Any
    cyclomatic_complexity: int
    max_nesting_depth: int
    statement_count: int
    canonical_body: str
    unreachable_locations: tuple[tuple[int, int, str, str], ...] = ()


@dataclass(frozen=True)
class ExtractedImport:
    """Conservative module/file dependency extracted from top-level imports."""

    raw_specifier: str
    start_line: int
    end_line: int
    bound_names: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ExtractedCall:
    """Conservative direct call site inside a lexical symbol scope."""

    caller_qualified_name: str
    callee_name: str
    line: int


class SyntaxAdapter(Protocol):
    """Unified interface implemented by Python stdlib AST and Tree-sitter backends."""

    profile: LanguageProfile

    def parse(self, path: str, source: str) -> ParsedUnit:
        ...

    def is_valid_syntax(self, code: str) -> bool:
        ...

    def slice_symbols(
        self,
        path: str,
        source: str,
        changed_lines: set[int],
        *,
        unit: Optional[ParsedUnit] = None,
    ) -> list[ASTSymbolScope]:
        ...

    def repository_symbols(
        self,
        path: str,
        source: str,
        *,
        unit: Optional[ParsedUnit] = None,
    ) -> list[ASTSymbolScope]:
        ...

    def extract_index_symbols(self, unit: ParsedUnit) -> list[ExtractedSymbol]:
        ...

    def extract_imports(self, unit: ParsedUnit) -> list[ExtractedImport]:
        ...

    def extract_calls(
        self,
        unit: ParsedUnit,
        symbols: list[ExtractedSymbol],
    ) -> list[ExtractedCall]:
        ...

    def cyclomatic_complexity(self, code: str) -> int:
        ...

    def run_declarative_rules(
        self,
        unit: ParsedUnit,
        symbols: list[ASTSymbolScope],
        *,
        categories: Optional[set[FindingCategory]] = None,
        line_offset: int = 0,
    ) -> list[Finding]:
        ...
