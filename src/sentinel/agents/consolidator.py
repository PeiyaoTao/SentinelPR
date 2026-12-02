"""
Consolidator Agent: Validates diff-hunk line offsets (preventing GitHub 422 errors)
and produces structured PR findings for the deep report module.
"""

from typing import Any, Dict, List, Set

from sentinel.languages import get_adapter_for_path
from sentinel.report import finalize_report, generate_sarif
from sentinel.runtime import get_active_config
from sentinel.state import (
    ConsolidatedReport,
    DiffHunk,
    Finding,
    PRReviewState,
)

__all__ = ["consolidator_agent_node", "generate_sarif", "get_hunk_line_ranges"]


def get_hunk_line_ranges(hunks: List[DiffHunk]) -> Dict[str, Set[int]]:
    """
    Builds a lookup of all modified and context line numbers available in the PR diff hunks.
    """
    hunk_lines: Dict[str, Set[int]] = {}
    for hunk in hunks:
        if hunk.file_path not in hunk_lines:
            hunk_lines[hunk.file_path] = set()

        current_line = hunk.new_start
        for line in hunk.content.splitlines():
            if line.startswith("@@"):
                continue
            elif line.startswith("-"):
                continue
            else:
                # Additions and context lines are valid for GitHub inline comments
                hunk_lines[hunk.file_path].add(current_line)
                current_line += 1

    return hunk_lines


def _build_comment_body(finding: Finding, head_files: Dict[str, str]) -> str:
    comment_body = (
        f"### SentinelPR: {finding.title}\n"
        f"**Severity**: `{finding.severity.value}` | **Category**: `{finding.category.value}` | **Zone**: `{finding.trust_zone.value}`\n\n"
        f"**Evidence classification**: {'Advisory hypothesis' if finding.hypothesis else finding.proof_status.value}\n\n"
        f"{finding.explanation}\n\n"
    )
    if finding.exact_replacement:
        target_content = head_files.get(finding.file_path, "")
        adapter = get_adapter_for_path(finding.file_path)
        is_valid_replacement = False
        if adapter is not None:
            if target_content:
                lines = target_content.splitlines()
                repl = finding.exact_replacement
                start_idx = max(0, repl.start_line - 1)
                end_idx = min(len(lines), repl.end_line)
                candidate_lines = lines[:start_idx] + repl.replacement_text.splitlines() + lines[end_idx:]
                is_valid_replacement = adapter.is_valid_syntax("\n".join(candidate_lines))
            else:
                is_valid_replacement = adapter.is_valid_syntax(finding.exact_replacement.replacement_text)

        if is_valid_replacement:
            comment_body += f"```suggestion\n{finding.exact_replacement.replacement_text}\n```\n\n"
        else:
            guidance = finding.remediation_guidance or finding.suggested_fix or finding.exact_replacement.replacement_text
            comment_body += f"**Suggested Fix**:\n{guidance}\n\n"
    elif finding.remediation_guidance or finding.suggested_fix:
        comment_body += f"**Suggested Fix**:\n{finding.remediation_guidance or finding.suggested_fix}\n\n"

    if finding.critic_reasoning:
        comment_body += f"<details><summary>Evidence and critic decision</summary>\n\n{finding.critic_reasoning}\n\n</details>"
    return comment_body


def consolidator_agent_node(state: PRReviewState) -> Dict[str, Any]:
    """
    LangGraph node: Ingests verified findings and diff hunks, computes diff offsets,
    and delegates report rendering and outcome derivation to sentinel.report.
    """
    verified_findings = state.get("verified_findings", [])
    hunks = state.get("hunks", [])
    candidate_findings = state.get("candidate_findings", [])
    head_files = state.get("head_files", {})

    hunk_lines_map = get_hunk_line_ranges(hunks)
    inline_comments: List[Dict[str, Any]] = []
    out_of_hunk_notes: List[Dict[str, Any]] = []

    for finding in verified_findings:
        valid_lines = hunk_lines_map.get(finding.file_path, set())
        target_line = finding.end_line
        comment_body = _build_comment_body(finding, head_files)
        if target_line in valid_lines:
            inline_comments.append({
                "path": finding.file_path,
                "line": target_line,
                "side": "RIGHT",
                "body": comment_body,
                "finding_id": finding.id,
            })
        else:
            out_of_hunk_notes.append({
                "path": finding.file_path,
                "line": target_line,
                "body": comment_body,
                "finding_id": finding.id,
            })

    config = get_active_config()
    if config.fast_model == config.frontier_model:
        model_display = f"`{config.fast_model}`"
    else:
        model_display = f"Fast: `{config.fast_model}` | Frontier: `{config.frontier_model}`"

    accepted_count = len(verified_findings)
    total_candidates = len(candidate_findings)
    report = ConsolidatedReport(
        mode="pr",
        structured_render=True,
        verified_findings=verified_findings,
        engine_provider=config.provider.capitalize(),
        engine_models=model_display,
        critic_audit=state.get("critic_audit", []),
        critic_limitations=state.get("critic_limitations", []),
        quality_review=state.get("quality_review"),
        inline_comments=inline_comments,
        out_of_hunk_notes=out_of_hunk_notes,
        total_findings_count=total_candidates,
        accepted_findings_count=accepted_count,
        rejected_findings_count=total_candidates - accepted_count,
        risk_assessment=state.get("risk_assessment"),
        risk_indicators=state.get("risk_indicators", []),
        uninspected_files=list(dict.fromkeys(state.get("uninspected_files", []))),
        uninspected_reasons=dict(state.get("uninspected_reasons", {})),
        review_profile=state.get("review_profile"),
    )
    finalize_report(report)
    return {"consolidated_report": report, "review_outcome": report.review_outcome}
