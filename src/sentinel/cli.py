"""
Command Line Interface (CLI) for SentinelPR.
"""

import argparse
import os
import subprocess
import sys
from typing import Dict, Optional, Tuple

from sentinel.config import SentinelConfig
from sentinel.graph import review_pr, review_repository
from sentinel.report import export_report, outcome_exit_code
from sentinel.runtime import export_trace_jsonl
from sentinel.snapshot import load_cli_git_diff


def get_git_diff_and_files(diff_command: list, base_ref: Optional[str] = None) -> Tuple[str, Dict[str, str], Dict[str, str]]:
    """Runs a git diff command and loads bounded post-change and pre-change files."""
    try:
        return load_cli_git_diff(diff_command, base_ref=base_ref)
    except subprocess.CalledProcessError as e:
        sys.stderr.write(f"Git error: {e.stderr}\n")
        sys.exit(3)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        description="SentinelPR: Autonomous Code Reviewer & PR Quality Gate"
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--repo", nargs="?", const=".", metavar="PATH", help="Review an entire local repository or project directory (default: current directory)")
    modes.add_argument(
        "--git",
        action="store_true",
        help="Review uncommitted changes in current repository (git diff HEAD)",
    )
    modes.add_argument(
        "--branch",
        type=str,
        help="Target base branch to diff against (e.g. main, master)",
    )
    modes.add_argument(
        "--diff-file",
        type=str,
        help="Path to a unified .diff or .patch file to review",
    )
    parser.add_argument(
        "--provider",
        type=str,
        choices=["heuristics", "ollama", "openai", "gemini", "deepseek"],
        help="Select LLM provider (defaults to heuristics / AST rules)",
    )
    parser.add_argument(
        "--model",
        type=str,
        help="Model name (e.g. qwen2.5-coder:7b, gpt-4o-mini, deepseek-chat)",
    )
    parser.add_argument(
        "--base-url",
        type=str,
        help="API base URL (e.g. http://localhost:11434/v1 for Ollama)",
    )
    parser.add_argument("--sarif", type=str, help="File path to export SARIF 2.1.0 report")
    parser.add_argument("--html", metavar="PATH", help="Write a standalone offline HTML viewer")
    parser.add_argument("--json", metavar="PATH", help="Write the complete structured report")
    parser.add_argument("--markdown", metavar="PATH", help="Write the complete review as Markdown")
    parser.add_argument("--trace", metavar="PATH", help="Write structured JSONL execution trace")

    parser.add_argument("--baseline", metavar="PATH", help="Compare repository quality findings with a saved baseline")
    parser.add_argument("--save-baseline", metavar="PATH", help="Save a complete repository quality review as a baseline")
    parser.add_argument("--checks", help="Comma-separated project checks or all: lint,types,tests,build,dependencies,secrets (requires --repo)")
    parser.add_argument(
        "--toolchain",
        choices=[
            "auto",
            "python",
            "node",
            "go",
            "rust",
            "java",
            "kotlin",
            "swift",
            "scala",
            "dart",
            "elixir",
            "zig",
            "ruby",
            "php",
            "csharp",
            "cpp",
            "lua",
            "shell",
            "solidity",
            "iac",
        ],
        default="auto",
        help="Check toolchain adapter (default: auto)",
    )
    parser.add_argument("--check-image", default="sentinel-checks:local", help="Prepared offline validation image")
    parser.add_argument("--check-timeout", type=int, default=300, help="Timeout in seconds per validation tool")
    parser.add_argument("--requirements", default="requirements-audit.txt", help="Pinned audit requirements path relative to the repository")
    parser.add_argument("--no-llm-critic", action="store_true", help="Disable optional contextual model criticism; keep deterministic evidence checks")
    parser.add_argument("--no-llm-quality", action="store_true", help="Disable contextual quality advice; preserve static quality observations")
    parser.add_argument("--profile", choices=["auto", "quick", "standard", "deep"], help="Review depth tier (default: auto)")
    parser.add_argument("--llm-discovery", action="store_true", help="Enable bounded LLM semantic bug discovery (hypotheses gated by critic)")
    args = parser.parse_args()

    from sentinel.checks.models import CHECK_NAMES
    selected_checks = list(CHECK_NAMES) if args.checks == "all" else (args.checks.split(",") if args.checks else [])
    if args.checks and (args.repo is None or any(name not in CHECK_NAMES for name in selected_checks)):
        parser.error("--checks requires --repo and a valid comma-separated check selection")
    if args.check_timeout < 1:
        parser.error("--check-timeout must be positive")
    if (args.baseline or args.save_baseline) and args.repo is None:
        parser.error("Quality baselines require --repo")

    overrides: dict[str, object] = {}
    if args.no_llm_quality:
        overrides["llm_quality_enabled"] = False
    if args.no_llm_critic:
        overrides["llm_critic_enabled"] = False
    if args.profile:
        overrides["review_profile"] = args.profile
    if args.llm_discovery:
        overrides["llm_discovery_enabled"] = True
    if args.provider:
        overrides["provider"] = args.provider
    if args.model:
        overrides["fast_model"] = args.model
        overrides["frontier_model"] = args.model
    if args.base_url:
        overrides["base_url"] = args.base_url
    config = SentinelConfig.from_env().with_overrides(**overrides)

    if args.repo is not None:
        try:
            result = review_repository(args.repo, baseline_path=args.baseline, config=config)
            report = result["consolidated_report"]
            if selected_checks:
                from sentinel.checks.runner import run_checks
                from sentinel.report import attach_validation
                attach_validation(
                    report,
                    run_checks(
                        args.repo,
                        selected_checks,
                        args.check_image,
                        args.check_timeout,
                        args.requirements,
                        toolchain=args.toolchain,
                    ),
                )
            print(report.summary_markdown)
            export_report(report, markdown_path=args.markdown, sarif_path=args.sarif, html_path=args.html, json_path=args.json)
            if args.trace:
                export_trace_jsonl(result.get("trace", []), args.trace)
            if args.save_baseline:
                from sentinel.quality.baseline import save_baseline
                save_baseline(report, args.save_baseline)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            sys.stderr.write(f"Repository review failed: {error}\n")
            sys.exit(3)
        sys.exit(outcome_exit_code(report.review_outcome))

    diff_text = ""
    head_files: Dict[str, str] = {}
    base_files: Dict[str, str] = {}

    if args.git:
        diff_text, head_files, base_files = get_git_diff_and_files(["git", "diff", "HEAD"])
    elif args.branch:
        diff_text, head_files, base_files = get_git_diff_and_files(["git", "diff", f"{args.branch}...HEAD"], base_ref=args.branch)
    elif args.diff_file:
        if not os.path.exists(args.diff_file):
            sys.stderr.write(f"Error: Diff file '{args.diff_file}' not found.\n")
            sys.exit(3)
        with open(args.diff_file, "r", encoding="utf-8", errors="replace") as f:
            diff_text = f.read()

        from sentinel.agents.triage import parse_diff_hunks
        for hunk in parse_diff_hunks(diff_text):
            if os.path.exists(hunk.file_path) and os.path.isfile(hunk.file_path):
                try:
                    with open(hunk.file_path, "r", encoding="utf-8", errors="replace") as f:
                        head_files[hunk.file_path] = f.read()
                except (OSError, UnicodeDecodeError) as e:
                    sys.stderr.write(f"Warning: Failed to read diff target file '{hunk.file_path}': {e}\n")
            elif hunk.file_path not in head_files:
                import textwrap
                reconstructed_lines = ["" for _ in range(max(0, hunk.new_start - 1))]
                hunk_body = []
                for line in hunk.content.splitlines():
                    if line.startswith("@@") or line.startswith("-"):
                        continue
                    elif line.startswith("+"):
                        hunk_body.append(line[1:])
                    else:
                        hunk_body.append(line[1:] if line.startswith(" ") else line)
                dedented_body = textwrap.dedent("\n".join(hunk_body)).splitlines()
                head_files[hunk.file_path] = "\n".join(reconstructed_lines + dedented_body)
    else:
        diff_text, head_files, base_files = get_git_diff_and_files(["git", "diff", "HEAD"])
        if not diff_text.strip():
            print("No uncommitted git changes found. Use --git, --branch <branch>, or --diff-file <path>.")
            print("Run 'python -m sentinel.harness.eval_suite' to execute the synthetic PR benchmark.")
            return

    if not diff_text.strip():
        print("Diff is empty. Nothing to review!")
        return

    print(f"Starting SentinelPR review (Provider: {config.provider}, Model: {config.fast_model})...")

    result = review_pr(diff=diff_text, head_files=head_files, base_files=base_files, config=config)
    report = result.get("consolidated_report")
    verified_findings = result.get("verified_findings", [])

    if report:
        from sentinel.formatter import print_colored_report
        print_colored_report(report, verified_findings)
        from sentinel.quality.render import render_quality
        print(render_quality(report.quality_review))

        export_report(report, markdown_path=args.markdown, sarif_path=args.sarif, html_path=args.html, json_path=args.json)
        if args.trace:
            export_trace_jsonl(result.get("trace", []), args.trace)
        sys.exit(outcome_exit_code(report.review_outcome))
    else:
        sys.stderr.write("Review completed with no report generated.\n")
        sys.exit(3)


if __name__ == "__main__":
    main()
