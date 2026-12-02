"""Language registry, extension routing, adapter cache, and polyglot test naming helpers."""

import fnmatch
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Optional

from sentinel.languages.base import LanguageProfile, ParsedUnit, SyntaxAdapter
from sentinel.languages.profiles import LANGUAGE_PROFILES
from sentinel.languages.python_adapter import PythonASTAdapter
from sentinel.languages.treesitter import TreeSitterAdapter
from sentinel.state import ASTSymbolScope, Finding, FindingCategory

_EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ext: name
    for name, profile in LANGUAGE_PROFILES.items()
    for ext in profile.extensions
}

_ALL_TEST_PATTERNS: tuple[str, ...] = tuple(
    pattern
    for profile in LANGUAGE_PROFILES.values()
    for pattern in profile.test_filename_patterns
)


def supported_extensions() -> frozenset[str]:
    """Return all file extensions supported by registered syntax adapters."""
    return frozenset(_EXTENSION_TO_LANGUAGE)


def get_language_for_path(path: str) -> Optional[str]:
    """Resolve canonical language name from a file path suffix, or None if unsupported."""
    suffix = PurePosixPath(path.replace("\\", "/")).suffix.lower()
    return _EXTENSION_TO_LANGUAGE.get(suffix)


def is_supported_source_file(path: str) -> bool:
    """Return True if a file path maps to any registered LanguageProfile."""
    return get_language_for_path(path) is not None


def get_profile_for_path(path: str) -> Optional[LanguageProfile]:
    """Return the matching LanguageProfile for a path, or None if unsupported."""
    lang = get_language_for_path(path)
    return LANGUAGE_PROFILES[lang] if lang is not None else None


@lru_cache(maxsize=32)
def get_adapter_by_name(language: str) -> SyntaxAdapter:
    """Return a cached SyntaxAdapter instance for a canonical language name."""
    if language == "python":
        return PythonASTAdapter()
    profile = LANGUAGE_PROFILES.get(language)
    if profile is None:
        raise ValueError(f"Unsupported language: {language}")
    return TreeSitterAdapter(profile)


def get_adapter_for_path(path: str) -> Optional[SyntaxAdapter]:
    """Return the SyntaxAdapter for a file path, or None if unsupported."""
    lang = get_language_for_path(path)
    if lang is None:
        return None
    return get_adapter_by_name(lang)


def is_polyglot_test_file(path: str) -> bool:
    """Check filename against all registered language test-file naming conventions."""
    filename = PurePosixPath(path.replace("\\", "/")).name
    lower_name = filename.lower()
    for pattern in _ALL_TEST_PATTERNS:
        if fnmatch.fnmatch(filename, pattern) or fnmatch.fnmatch(lower_name, pattern.lower()):
            return True
    return False


def strip_test_stem(path: str) -> str:
    """Normalize a source or test filename stem to match adjacent modules across languages."""
    name = PurePosixPath(path.replace("\\", "/")).name
    lower = name.lower()
    for suffix in (".test.", ".spec."):
        if suffix in lower:
            idx = lower.index(suffix)
            return name[:idx]
    stem = PurePosixPath(name).stem
    for prefix in ("test_", "Test"):
        if stem.startswith(prefix) and len(stem) > len(prefix):
            return stem[len(prefix) :]
    for tail in ("_test", "_spec", "Tests", "Test"):
        if stem.endswith(tail) and len(stem) > len(tail):
            return stem[: -len(tail)]
    return stem


def _parse_snippet_for_rules(adapter: SyntaxAdapter, symbol: ASTSymbolScope) -> tuple[ParsedUnit, int]:
    if adapter.profile.name == "php" and "<?" not in symbol.code_snippet:
        wrapped_php = adapter.parse(symbol.file_path, f"<?php\n{symbol.code_snippet}")
        if not wrapped_php.has_syntax_error:
            return wrapped_php, symbol.start_line - 2
    unit = adapter.parse(symbol.file_path, symbol.code_snippet)
    if not unit.has_syntax_error:
        return unit, symbol.start_line - 1
    if adapter.profile.name in {"java", "csharp"}:
        wrapped = adapter.parse(symbol.file_path, f"class _SentinelWrapper {{\n{symbol.code_snippet}\n}}")
        if not wrapped.has_syntax_error:
            return wrapped, symbol.start_line - 2
    return unit, symbol.start_line - 1


def evaluate_declarative_rules_for_symbols(
    symbols: list[ASTSymbolScope],
    *,
    category: FindingCategory,
    units: Optional[dict[str, ParsedUnit]] = None,
) -> list[Finding]:
    """Run declarative .scm rules for non-Python symbols, reusing indexed ParsedUnits when available."""
    by_file: dict[str, list[ASTSymbolScope]] = {}
    for sym in symbols:
        if sym.language != "python":
            by_file.setdefault(sym.file_path, []).append(sym)

    findings: list[Finding] = []
    for file_path, file_symbols in by_file.items():
        adapter = get_adapter_for_path(file_path)
        if adapter is None:
            try:
                adapter = get_adapter_by_name(file_symbols[0].language)
            except ValueError:
                continue
        unit = units.get(file_path) if units is not None else None
        if unit is not None and not unit.has_syntax_error and unit.tree is not None:
            findings.extend(
                adapter.run_declarative_rules(
                    unit,
                    file_symbols,
                    categories={category},
                    line_offset=0,
                )
            )
            continue
        for sym in file_symbols:
            snippet_unit, offset = _parse_snippet_for_rules(adapter, sym)
            findings.extend(
                adapter.run_declarative_rules(
                    snippet_unit,
                    [sym],
                    categories={category},
                    line_offset=offset,
                )
            )
    return findings
