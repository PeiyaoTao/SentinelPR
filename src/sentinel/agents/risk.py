"""
Risk & Blast Radius Agent: Evaluates PR churn density, cyclomatic complexity,
public perimeter exposure, and missing test coverage risks.
"""

from typing import Any, Dict, List, Optional, Tuple

from sentinel.languages import get_adapter_by_name, get_adapter_for_path
from sentinel.runtime import get_active_config
from sentinel.snapshot import is_test_file
from sentinel.state import (
    ASTSymbolScope,
    Finding,
    FindingCategory,
    PRReviewState,
    ProofStatus,
    RiskAssessment,
    RiskIndicator,
    RiskLevel,
    Severity,
    TrustZone,
)


def compute_symbol_cyclomatic_complexity(symbol: ASTSymbolScope) -> int:
    """
    Calculates cyclomatic complexity for a symbol scope by counting
    decision points and branch control flow nodes.
    """
    adapter = get_adapter_for_path(symbol.file_path)
    if adapter is None:
        try:
            adapter = get_adapter_by_name(symbol.language)
        except ValueError:
            return 1
    return adapter.cyclomatic_complexity(symbol.code_snippet)


def compute_churn(hunks: List[Any]) -> int:
    """Calculates total line additions and deletions across all hunks (excluding context)."""
    churn = 0
    for hunk in hunks:
        for line in hunk.content.splitlines():
            if line.startswith("@@"):
                continue
            elif line.startswith("+") or line.startswith("-"):
                churn += 1
    return churn


def evaluate_pr_risk(
    changed_files: List[str],
    symbols: List[ASTSymbolScope],
    total_churn: int,
    base_files: Optional[Dict[str, str]] = None,
) -> Tuple[RiskAssessment, List[RiskIndicator]]:
    """
    Evaluates PR risk level, computes blast radius, and produces advisory risk indicators.
    Does NOT emit blocking defects.
    """
    risk_indicators: List[RiskIndicator] = []

    # 1. Check for test file presence in the PR using strict pattern matching
    has_test_coverage = any(is_test_file(f) for f in changed_files)

    # 2. Total cyclomatic complexity of changed symbols
    total_complexity = sum(compute_symbol_cyclomatic_complexity(s) for s in symbols)

    # 3. Perimeter symbol exposure
    perimeter_symbols = [s for s in symbols if s.trust_zone == TrustZone.PERIMETER]
    perimeter_count = len(perimeter_symbols)

    # 4. Determine overall PR Review effort
    churn_budget = get_active_config().max_pr_churn_lines
    if total_churn > min(500, churn_budget) or (perimeter_count > 0 and not has_test_coverage) or (total_complexity > 10 and not has_test_coverage):
        risk_level = RiskLevel.HIGH
    elif total_complexity > 5 or total_churn > 150:
        risk_level = RiskLevel.MEDIUM
    else:
        risk_level = RiskLevel.LOW

    # 5. Advisory Risk Indicator for Untested Public Perimeter Modifications
    if perimeter_symbols and not has_test_coverage:
        sym_names = ", ".join(s.symbol_name for s in perimeter_symbols[:3])
        risk_indicators.append(
            RiskIndicator(
                name="Untested Perimeter Modification",
                severity=Severity.HIGH,
                metric_value=f"{perimeter_count} public symbol(s)",
                description=(
                    f"Public perimeter symbol(s) ({sym_names}) were modified without accompanying "
                    "test updates in this pull request. Public entrypoints have high blast radius."
                ),
            )
        )

    summary_text = (
        f"PR review effort: {risk_level.value} (Churn: {total_churn} lines, "
        f"Changed-scope complexity sum: {total_complexity}, "
        f"Perimeter Exposed: {perimeter_count}, "
        f"Test files changed: {'Yes' if has_test_coverage else 'No'})"
    )

    assessment = RiskAssessment(
        risk_level=risk_level,
        cyclomatic_complexity=total_complexity,
        total_churn_lines=total_churn,
        perimeter_symbols_count=perimeter_count,
        has_test_coverage=has_test_coverage,
        summary=summary_text,
    )

    return assessment, risk_indicators


def risk_agent_node(state: PRReviewState) -> Dict[str, Any]:
    """
    LangGraph node: Analyzes PR blast radius, complexity delta, and missing test coverage.
    Returns advisory risk indicators and RiskAssessment without creating blocking findings.
    """
    changed_files = state.get("changed_files", [])
    symbols = state.get("symbols", [])
    hunks = state.get("hunks", [])
    base_files = state.get("base_files", {})

    total_churn = compute_churn(hunks)

    assessment, risk_indicators = evaluate_pr_risk(
        changed_files=changed_files,
        symbols=symbols,
        total_churn=total_churn,
        base_files=base_files,
    )

    return {
        "candidate_findings": [],
        "risk_assessment": assessment,
        "risk_indicators": risk_indicators,
    }
