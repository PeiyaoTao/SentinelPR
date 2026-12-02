"""Polyglot syntax adapters and language registry."""

from sentinel.languages.base import (
    ExtractedCall,
    ExtractedImport,
    ExtractedSymbol,
    LanguageProfile,
    ParsedUnit,
    SyntaxAdapter,
)
from sentinel.languages.profiles import (
    LANGUAGE_PROFILES,
    UNSUPPORTED_SOURCE_SUFFIXES,
    classify_trust_zone_for_profile,
)
from sentinel.languages.registry import (
    evaluate_declarative_rules_for_symbols,
    get_adapter_by_name,
    get_adapter_for_path,
    get_language_for_path,
    get_profile_for_path,
    is_polyglot_test_file,
    is_supported_source_file,
    strip_test_stem,
    supported_extensions,
)

__all__ = [
    "ExtractedCall",
    "ExtractedImport",
    "ExtractedSymbol",
    "LANGUAGE_PROFILES",
    "LanguageProfile",
    "ParsedUnit",
    "SyntaxAdapter",
    "UNSUPPORTED_SOURCE_SUFFIXES",
    "classify_trust_zone_for_profile",
    "evaluate_declarative_rules_for_symbols",
    "get_adapter_by_name",
    "get_adapter_for_path",
    "get_language_for_path",
    "get_profile_for_path",
    "is_polyglot_test_file",
    "is_supported_source_file",
    "strip_test_stem",
    "supported_extensions",
]
