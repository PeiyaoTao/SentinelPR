"""Deep reporting module: outcome derivation, Markdown/SARIF/HTML rendering, and artifact export."""
from collections import Counter
from html import escape
import json
from pathlib import Path
import re
from typing import Any, Optional
from urllib.parse import quote

from sentinel.checks.models import ValidationReport
from sentinel.quality.ranking import high_signal_recommendations, ranked_recommendations
from sentinel.quality.render import append_quality_sarif, render_quality
from sentinel.state import (
    ConsolidatedReport,
    CriticAudit,
    Finding,
    PRReviewState,
    ReviewOutcome,
    Severity,
)

OUTCOME_PRECEDENCE = (
    ReviewOutcome.CLEAN,
    ReviewOutcome.INCOMPLETE_REVIEW,
    ReviewOutcome.CHANGES_REQUIRED,
    ReviewOutcome.INFRASTRUCTURE_FAILURE,
)
_OUTCOME_RANK = {outcome: idx for idx, outcome in enumerate(OUTCOME_PRECEDENCE)}
_STATUS_LINE_RE = re.compile(
    r"(?m)^(\*\*Status\*\*:\s*|Status:\s*|\*\*Outcome:\*\*\s*`?)(?:CLEAN|CHANGES_REQUIRED|INCOMPLETE_REVIEW|INFRASTRUCTURE_FAILURE)(`?)"
)


def outcome_exit_code(outcome: ReviewOutcome) -> int:
    return {
        ReviewOutcome.CLEAN: 0,
        ReviewOutcome.CHANGES_REQUIRED: 1,
        ReviewOutcome.INCOMPLETE_REVIEW: 2,
        ReviewOutcome.INFRASTRUCTURE_FAILURE: 3,
    }[outcome]


def _max_outcome(*outcomes: ReviewOutcome) -> ReviewOutcome:
    return max(outcomes, key=lambda o: _OUTCOME_RANK[o])


def validation_outcome(previous: ReviewOutcome, validation: ValidationReport) -> ReviewOutcome:
    statuses = {r.status for r in validation.results}
    candidate = previous
    for status, outcome in (
        ("error", ReviewOutcome.INFRASTRUCTURE_FAILURE),
        ("failed", ReviewOutcome.CHANGES_REQUIRED),
        ("incomplete", ReviewOutcome.INCOMPLETE_REVIEW),
    ):
        if status in statuses:
            candidate = _max_outcome(candidate, outcome)
    return candidate


def is_review_complete(report: ConsolidatedReport) -> bool:
    return (
        not report.uninspected_files
        and not report.llm_incomplete
        and not any(call.get("status") not in {"completed", "cached"} for call in report.llm_usage)
        and (report.quality_review is None or report.quality_review.complete)
        and report.review_outcome in {ReviewOutcome.CLEAN, ReviewOutcome.CHANGES_REQUIRED}
    )


def compute_review_outcome(report: ConsolidatedReport) -> ReviewOutcome:
    """Derive final outcome purely from structured facts while respecting prior severity precedence."""
    outcome = report.review_outcome if not report.structured_render else ReviewOutcome.CLEAN
    if any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in report.verified_findings):
        outcome = _max_outcome(outcome, ReviewOutcome.CHANGES_REQUIRED)
    if (
        report.uninspected_files
        or report.llm_incomplete
        or any(call.get("status") not in {"completed", "cached"} for call in report.llm_usage)
        or (report.quality_review is not None and not report.quality_review.complete)
        or (
            report.mode == "repository"
            and report.repository_inventory is not None
            and not report.repository_inventory.analyzed_files
        )
    ):
        outcome = _max_outcome(outcome, ReviewOutcome.INCOMPLETE_REVIEW)
    if report.validation is not None:
        outcome = validation_outcome(outcome, report.validation)
    return outcome


def generate_sarif(verified_findings: list[Finding]) -> dict[str, Any]:
    """Generates standard SARIF 2.1.0 payload for CI security quality gates."""
    rules = []
    results = []
    seen_rules = set()

    for finding in verified_findings:
        rule_id = finding.rule_id or finding.category.value
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": finding.category.value,
                "shortDescription": {"text": finding.title},
            })

        sarif_level = "error" if finding.severity.value in ["CRITICAL", "HIGH"] else "warning"
        if finding.hypothesis or finding.severity.value in ["LOW", "SUGGESTION"]:
            sarif_level = "note"

        results.append({
            "ruleId": rule_id,
            "level": sarif_level,
            "message": {"text": f"[{finding.title}] {finding.explanation}"},
            "properties": {"hypothesis": finding.hypothesis, "proofStatus": finding.proof_status.value},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.file_path},
                        "region": {
                            "startLine": finding.start_line,
                            "endLine": finding.end_line,
                        },
                    }
                }
            ],
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SentinelPR",
                        "semanticVersion": "0.1.0",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_critic_audit(records: list[CriticAudit]) -> str:
    if not records:
        return ""
    lines = ["", "## Critic decision audit", "", "<details>", "<summary>Candidate decisions, reasons, and citations</summary>", ""]
    for entry in records:
        lines += [
            f"<p><strong>{entry.decision}: {escape(entry.title)}</strong><br>",
            f"<code>{escape(entry.file_path)}:{entry.line}</code>; rule <code>{escape(entry.rule_id)}</code>; candidate <code>{escape(entry.finding_id)}</code><br>",
            f"Severity: {entry.original_severity.value} → {entry.final_severity.value}; proof: {entry.proof_status.value}<br>",
            escape(entry.reason) + "</p>",
            "<p>Original claim: " + escape(entry.claim) + "</p>",
            "<p>Deterministic assessment: " + escape(entry.deterministic_reason or entry.reason) + "</p>",
            f"<p>Model status: {entry.model_status}",
        ]
        if entry.model_reason:
            lines += [f"; model: {escape(entry.model or '')}; opinion: {escape(entry.model_decision or '')}<br>", escape(entry.model_reason)]
        lines += ["</p>"]
        for citation in entry.citations:
            lines += [f"- <code>{escape(citation.file_path)}:{citation.line}</code> (source <code>{citation.source_hash[:12]}</code>)"]
        lines += [""]
    return "\n".join([*lines, "Model opinions and source citations do not establish proof.", "", "</details>", ""])


def validation_markdown(validation: ValidationReport, outcome: ReviewOutcome) -> str:
    lines = ["", "## Project validation", "", f"**Final outcome:** {outcome.value}", "", f"Snapshot: `{validation.snapshot_id}`", "", "| Check | Status | Summary |", "| --- | --- | --- |"]
    details = []
    for check in validation.results:
        lines.append(f"| {check.name} | {check.status} | {check.summary} |")
        for issue in check.issues[:50]:
            location = f"{issue.path}:{issue.line}" if issue.path else check.name
            details.append(f"- <code>{escape(location)}</code> — <code>{escape(issue.rule)}</code>: {escape(issue.message)}")
        if len(check.issues) > 50:
            details.append(f"- {check.name}: {len(check.issues) - 50} additional diagnostics are in SARIF/JSON.")
    if details:
        lines.extend(["", "### Validation diagnostics", "", *details])
    return "\n".join(lines) + "\n"


def validation_sarif(validation: ValidationReport) -> dict[str, Any]:
    results = []
    for check in validation.results:
        for issue in check.issues:
            entry: dict[str, Any] = {"ruleId": f"sentinel/{check.name}/{issue.rule}", "level": "error", "message": {"text": issue.message}}
            if issue.path and issue.line:
                entry["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": quote(issue.path, safe="/")}, "region": {"startLine": issue.line}}}]
            results.append(entry)
        if check.status != "passed" and not check.issues:
            results.append({"ruleId": f"sentinel/{check.name}", "level": "error" if check.status == "failed" else "warning", "message": {"text": check.summary}})
    return {
        "tool": {"driver": {"name": "SentinelPR validation"}},
        "results": results,
        "invocations": [{"executionSuccessful": not any(r.status in {"error", "incomplete"} for r in validation.results)}],
    }


def _executive_summary_block(report: ConsolidatedReport) -> str:
    start, end = "<!-- sentinel-summary -->", "<!-- /sentinel-summary -->"
    facts = f"**Review summary:** {report.review_outcome.value}; {report.accepted_findings_count} retained code finding(s). "
    if report.validation is None:
        facts += "Project validation has not been run for this report. "
    else:
        facts += "Validation: " + (", ".join(f"{r.name}: {r.status}" for r in report.validation.results) or "no checks selected") + ". "
    facts += "Measured test coverage: unavailable. CLEAN means no blocking findings within the supported checks; it is not merge approval."
    return start + "\n" + facts + "\n" + end


def refresh_executive_summary(report: ConsolidatedReport) -> None:
    """Replace our generated summary using recorded validation facts."""
    start, end = "<!-- sentinel-summary -->", "<!-- /sentinel-summary -->"
    block = _executive_summary_block(report)
    text = report.summary_markdown
    if start in text:
        before, rest = text.split(start, 1)
        _, after = rest.split(end, 1)
        report.summary_markdown = before + block + after
    else:
        heading, _, rest = text.partition("\n")
        report.summary_markdown = heading + "\n\n" + block + "\n\n" + rest


def _render_llm_usage_markdown(report: ConsolidatedReport) -> str:
    if not report.llm_usage:
        return ""
    completed = sum(c.get("status") in {"completed", "cached"} for c in report.llm_usage)
    lines = [
        "",
        "### Model execution",
        "",
        f"{completed}/{len(report.llm_usage)} requests completed or reused. See review.json for per-request timing and reported token usage.",
    ]
    if report.llm_incomplete:
        lines.append("Some model work timed out, failed, or exceeded the shared budget; contextual coverage is incomplete.")
    return "\n".join(lines) + "\n"


def _render_delegated_markdown(report: ConsolidatedReport) -> str:
    if report.delegated_review is None:
        return ""
    response = report.delegated_review
    lines = [
        "",
        "## External delegated review (unverified advice)",
        "",
        f"{len(response.reviewed_excerpts)}/{len(report.delegation_excerpts)} supplied excerpts reviewed. Gate outcome is based on SentinelPR evidence only.",
    ]
    for finding in response.findings:
        lines += ["", f"### {escape(finding.title)}", "", escape(finding.claim), "", escape(finding.recommendation)]
        for citation in finding.evidence:
            excerpt = next((e for e in report.delegation_excerpts if e["id"] == citation.excerpt_id), None)
            if excerpt is not None:
                lines += ["", f"- <code>{escape(excerpt['file_path'])}:{citation.line}</code>"]
    if response.limitations:
        lines += ["", *(escape(item) for item in response.limitations)]
    return "\n".join(lines) + "\n"


def _render_pr_markdown(report: ConsolidatedReport) -> str:
    engine = report.engine_provider or "Heuristics"
    models = report.engine_models or "`unknown`"
    lines = [
        "## SentinelPR Quality Gate Report",
        f"**Engine**: {engine} ({models}) | **Evaluated**: {report.total_findings_count} candidate findings | **Status**: {report.review_outcome.value}\n",
    ]
    if report.verified_findings:
        lines.append("| Category | Severity | File | Line | Title |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in report.verified_findings:
            lines.append(f"| `{f.category.value}` | `{f.severity.value}` | `{f.file_path}` | L{f.start_line}-L{f.end_line} | {f.title} |")
        lines.append("")
    if report.out_of_hunk_notes:
        lines.append("### Context Observations (Outside Diff Hunks)")
        for note in report.out_of_hunk_notes:
            lines.append(f"- **{note['path']}:{note['line']}**: {note['body'].splitlines()[0]}")
        lines.append("")
    if report.risk_assessment:
        risk = report.risk_assessment
        lines.extend([
            "### PR Review Effort & Blast Radius",
            f"- **Review effort**: `{risk.risk_level.value}`",
            f"- **Changed-scope complexity sum**: `{risk.cyclomatic_complexity}` (sum of scope scores; nested scopes may overlap)",
            f"- **Total Churn**: `{risk.total_churn_lines}` lines",
            f"- **Perimeter Exposed**: `{risk.perimeter_symbols_count}` public symbols",
            f"- **Test files changed**: `{'Yes' if risk.has_test_coverage else 'No'}`\n",
        ])
    if report.uninspected_files:
        lines.append("> [!WARNING]")
        lines.append(f"> **Incomplete Analysis**: {len(report.uninspected_files)} changed file(s) could not be inspected:")
        for uf in dict.fromkeys(report.uninspected_files):
            reason = report.uninspected_reasons.get(uf)
            lines.append(f"> - `{uf}`: {reason}" if reason else f"> - `{uf}`")
        lines.append("")
    if report.critic_limitations:
        lines.extend(["### Critic limitations", "", *(f"- {note}" for note in report.critic_limitations), ""])
    md = "\n".join(lines) + "\n\n" + render_quality(report.quality_review)
    md += render_critic_audit(report.critic_audit)
    return md


def _render_repository_markdown(report: ConsolidatedReport) -> str:
    inventory = report.repository_inventory
    assessment = report.project_assessment
    assert inventory is not None and assessment is not None
    lines = [
        "# SentinelPR Repository Review", "",
        f"**Project:** `{inventory.root}`", "",
        f"**Outcome:** `{report.review_outcome.value}`", "",
        "## Scope and coverage", "",
        f"- Source files statically analyzed: **{len(inventory.analyzed_files)}**",
        f"- Project context files read: **{len(inventory.context_files)}**",
        f"- Excluded inventory entries: **{len(inventory.excluded_files)}**",
        f"- Relevant files not inspected: **{len(inventory.uninspected_files)}**",
        "- Git-ignored files are outside the inventory; plain directories use built-in exclusions.",
        "- CLEAN means no blocking findings from the supported checks, not production approval.",
        "",
    ]
    if not inventory.analyzed_files:
        lines += ["**Incomplete code review:** No supported source files were available for analysis.", ""]
    if assessment.llm_summary:
        lines += ["## Model assessment (static context only; excludes executable validation)", "", assessment.llm_summary, ""]
    lines += ["## Strengths", ""]
    lines += [f"- {item}" for item in assessment.strengths] or ["No structural strengths identified by the available checks."]
    lines += ["", "## Code findings", ""]
    if not report.verified_findings:
        lines += ["No findings retained by the supported static checks.", ""]
    for finding in report.verified_findings:
        lines += [
            f"### [{finding.severity.value}] {finding.title}", "",
            f"**Location:** `{finding.file_path}:{finding.start_line}-{finding.end_line}`  ",
            f"**Category:** {finding.category.value} | **Evidence:** {finding.evidence_source.value} | **Proof:** {finding.proof_status.value}", "",
            "**Classification:** Advisory hypothesis" if finding.hypothesis else "**Classification:** Retained with recorded proof status", "",
            finding.explanation, "",
        ]
        guidance = finding.remediation_guidance or finding.suggested_fix
        if guidance:
            lines += [f"**Advice:** {guidance}", ""]
        if finding.critic_reasoning:
            lines += [f"**Critic:** {finding.critic_reasoning}", ""]
    lines += ["## Project critiques and recommendations (advisory)", ""]
    if not assessment.advice:
        lines += ["No additional project recommendations from the available checks.", ""]
    for item in assessment.advice:
        lines += [f"### [{item.priority}] {item.title}", "", item.rationale, "", f"**Next step:** {item.recommendation}", ""]
        if item.evidence:
            lines += ["**Evidence:** " + ", ".join(f"`{p}`" for p in item.evidence), ""]
        lines += [f"**Source:** {item.source}", ""]
    lines += ["## Recommended next steps", ""]
    lines += [f"{i}. {item.recommendation}" for i, item in enumerate(assessment.advice[:5], 1)] or ["Maintain the existing regression checks and review changes incrementally."]
    lines += ["", "## Limitations", ""]
    lines += [f"- {item}" for item in assessment.limitations]
    if assessment.llm_context_files:
        lines += ["", "**Files included as model excerpts:** " + ", ".join(f"`{p}`" for p in assessment.llm_context_files)]
    lines += ["", "## Files not inspected", ""]
    lines += [f"- `{p}`: {reason}" for p, reason in inventory.uninspected_files.items()] or ["None within the supported inventory scope."]
    if inventory.excluded_files:
        lines += ["", "<details><summary>Excluded files</summary>", ""]
        lines += [f"- `{p}`: {reason}" for p, reason in inventory.excluded_files.items()]
        lines += ["", "</details>"]
    md = "\n".join(lines) + "\n\n" + render_quality(report.quality_review)
    md += render_critic_audit(report.critic_audit)
    return md


def _build_sarif(report: ConsolidatedReport) -> dict[str, Any]:
    sarif = append_quality_sarif(generate_sarif(report.verified_findings), report.quality_review)
    props = sarif["runs"][0].setdefault("properties", {})
    if report.critic_audit:
        props["criticAudit"] = [entry.model_dump(mode="json") for entry in report.critic_audit]
    if report.llm_usage:
        props["llmUsage"] = report.llm_usage
    if report.delegated_review is not None:
        props["delegatedReview"] = report.delegated_review.model_dump(mode="json")
    if report.validation is not None:
        sarif["runs"].append(validation_sarif(report.validation))
    return sarif


def finalize_report(report: ConsolidatedReport) -> ConsolidatedReport:
    """Derive final outcome, Markdown, and SARIF cleanly from structured facts."""
    report.review_outcome = compute_review_outcome(report)
    if report.structured_render:
        md = _render_repository_markdown(report) if report.mode == "repository" else _render_pr_markdown(report)
        md += _render_llm_usage_markdown(report)
        if report.validation is not None:
            md += validation_markdown(report.validation, report.review_outcome)
        md += _render_delegated_markdown(report)
        if report.commit_context:
            md += f"\n\n{report.commit_context}\n"
        report.summary_markdown = md
        refresh_executive_summary(report)
        report.sarif_json = _build_sarif(report)
        return report

    # Legacy/unit-test path for hand-constructed ConsolidatedReport(summary_markdown=...)
    report.summary_markdown = _STATUS_LINE_RE.sub(
        lambda m: f"{m.group(1)}{report.review_outcome.value}{m.group(2)}",
        report.summary_markdown,
    )
    if report.llm_usage and "### Model execution" not in report.summary_markdown:
        report.summary_markdown += _render_llm_usage_markdown(report)
    if report.validation is not None and "## Project validation" not in report.summary_markdown:
        report.summary_markdown += validation_markdown(report.validation, report.review_outcome)
    if report.delegated_review is not None and "## External delegated review" not in report.summary_markdown:
        report.summary_markdown += _render_delegated_markdown(report)
    if report.commit_context and report.commit_context not in report.summary_markdown:
        report.summary_markdown += f"\n\n{report.commit_context}\n"

    report.sarif_json.setdefault("version", "2.1.0")
    runs = report.sarif_json.setdefault("runs", [])
    if runs:
        props = runs[0].setdefault("properties", {})
        if report.llm_usage:
            props["llmUsage"] = report.llm_usage
        if report.delegated_review is not None:
            props["delegatedReview"] = report.delegated_review.model_dump(mode="json")
    if report.validation is not None and not any(
        r.get("tool", {}).get("driver", {}).get("name") == "SentinelPR validation" for r in runs
    ):
        runs.append(validation_sarif(report.validation))
    refresh_executive_summary(report)
    return report


def attach_validation(report: ConsolidatedReport, validation: ValidationReport) -> None:
    report.validation = validation
    finalize_report(report)


def brief(text: str, limit: int = 280) -> str:
    text = " ".join(text.split())
    return escape(text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "…")


def render_pr_summary(report: ConsolidatedReport, head: str, artifact_url: Optional[str] = None) -> str:
    lines = [
        "## SentinelPR review", "",
        f"**Outcome: {report.review_outcome.value}** · {report.accepted_findings_count} retained finding(s).",
        "CLEAN means no blocking findings within supported checks, not merge approval.", "",
    ]
    if report.validation:
        lines += ["**Validation:** " + "; ".join(f"{r.name}: **{r.status}**" for r in report.validation.results) + "."]
        for check in report.validation.results:
            if check.status != "passed":
                lines += [f"- {check.name}: {brief(check.summary)}"]
    else:
        lines += ["**Validation:** not run."]
    lines += ["Measured test coverage: unavailable.", ""]
    if report.inline_comments:
        lines += [f"**Code findings:** {len(report.inline_comments)} location-specific finding(s) in the diff comments.", ""]
    if report.out_of_hunk_notes:
        lines += ["### Findings outside the diff", ""]
        for note in report.out_of_hunk_notes[:5]:
            lines += [f"- <code>{escape(note['path'])}:{note['line']}</code>: {brief(note['body'])}"]
        if len(report.out_of_hunk_notes) > 5:
            lines += [f"{len(report.out_of_hunk_notes) - 5} more in the full report."]
    review = report.quality_review
    if review:
        advice = high_signal_recommendations(review.contextual_advice)
        if advice:
            lines += ["### Optional improvements", ""]
            for item in advice[:3]:
                assert item.decision is not None
                lines += [f"- **{escape(item.subject)}:** {brief(item.decision.recommendation)}"]
        counts = Counter(item.status for item in review.contextual_advice)
        reviewed = counts["reviewed"]
        kept = sum(item.decision is not None and item.decision.disposition == "keep" for item in review.contextual_advice)
        lines += [
            "",
            f"**Contextual coverage:** {reviewed}/{len(review.contextual_advice)} selected groups assessed; {kept} assessed groups need no change.",
            f"Static scope complete: {review.complete}. {review.unresolved_calls} unresolved calls are analyzer limitations, not defects.",
        ]
        if counts:
            lines += ["Assessment status: " + ", ".join(f"{name}: {count}" for name, count in sorted(counts.items())) + "."]
        if not review.contextual_advice:
            lines += ["Contextual advice was not performed or had no eligible groups."]
    if report.uninspected_files:
        lines += [f"**Uninspected files:** {len(report.uninspected_files)}; see full report for paths and limitations."]
    audits = Counter(a.decision for a in report.critic_audit)
    if audits:
        lines += ["**Critic audit:** " + ", ".join(f"{key.lower()}: {value}" for key, value in sorted(audits.items())) + "."]
    if report.llm_usage:
        states = Counter(c["status"] for c in report.llm_usage)
        lines += ["**Model execution:** " + ", ".join(f"{key}: {value}" for key, value in sorted(states.items())) + "."]
    lines += ["", f"Reviewed commit `{head}`."]
    if artifact_url:
        lines += [f"[Full report, evidence, critic audit and JSON/SARIF exports]({artifact_url}) — download **sentinel-pr-review** under Artifacts when the workflow finishes."]
    else:
        lines += ["Full evidence and limitations: review.md, review.json and review.sarif in the configured report directory."]
    return "\n".join(lines) + "\n"


def export_report(
    report: ConsolidatedReport,
    *,
    markdown_path: Optional[str | Path] = None,
    sarif_path: Optional[str | Path] = None,
    html_path: Optional[str | Path] = None,
    json_path: Optional[str | Path] = None,
) -> None:
    if html_path:
        from sentinel.html_report import render_html
        target = Path(html_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render_html(report), encoding="utf-8")
    if json_path:
        target = Path(json_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    if markdown_path:
        target = Path(markdown_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(report.summary_markdown, encoding="utf-8")
    if sarif_path:
        target = Path(sarif_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report.sarif_json, indent=2), encoding="utf-8")


def repository_consolidator_node(state: PRReviewState) -> dict[str, Any]:
    inventory = state["repository_inventory"]
    assessment = state["project_assessment"]
    findings = sorted(
        state["verified_findings"],
        key=lambda f: (list(Severity).index(f.severity), f.file_path, f.start_line, f.title),
    )
    candidates = state.get("candidate_findings", [])
    report = ConsolidatedReport(
        mode="repository",
        structured_render=True,
        verified_findings=findings,
        critic_audit=state.get("critic_audit", []),
        critic_limitations=state.get("critic_limitations", []),
        quality_review=state.get("quality_review"),
        total_findings_count=len(candidates),
        accepted_findings_count=len(findings),
        rejected_findings_count=len(candidates) - len(findings),
        uninspected_files=list(inventory.uninspected_files),
        uninspected_reasons=dict(inventory.uninspected_files),
        repository_inventory=inventory,
        project_assessment=assessment,
    )
    finalize_report(report)
    return {"consolidated_report": report, "review_outcome": report.review_outcome, "verified_findings": findings}
