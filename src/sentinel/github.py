"""Review immutable PR commits and publish only a current, explicit outcome."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Optional, Protocol

import requests

from sentinel.config import SentinelConfig
from sentinel.github_comments import reconcile_comments
from sentinel.graph import review_pr
from sentinel.report import (
    attach_validation,
    export_report,
    finalize_report,
    is_review_complete,
    outcome_exit_code,
    render_pr_summary,
)
from sentinel.snapshot import load_delta_files, load_pr_snapshot, materialize_commit
from sentinel.state import ReviewOutcome


class GitHubPRAdapter(Protocol):
    def is_current_revision(self, head: str, base: str) -> bool:
        ...

    def list_review_comments(self) -> list[dict[str, Any]]:
        ...

    def update_review_comment(self, comment_id: int, body: str) -> None:
        ...

    def publish_review(self, payload: dict[str, Any]) -> int:
        ...

    def post_issue_comment(self, body: str) -> None:
        ...


class RESTGitHubPRAdapter:
    """Production GitHub REST API adapter."""

    def __init__(self, api_url: str, repo: str, number: int, token: str):
        self.pull_url = f"{api_url.rstrip('/')}/repos/{repo}/pulls/{number}"
        self.issue_url = f"{api_url.rstrip('/')}/repos/{repo}/issues/{number}"
        self.base_repo_url = f"{api_url.rstrip('/')}/repos/{repo}"
        self.headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}

    def is_current_revision(self, head: str, base: str) -> bool:
        response = requests.get(self.pull_url, headers=self.headers, timeout=30)
        response.raise_for_status()
        current = response.json()
        return current["head"]["sha"] == head and current["base"]["sha"] == base and current["state"] == "open"

    def list_review_comments(self) -> list[dict[str, Any]]:
        comments: list[dict[str, Any]] = []
        page = 1
        while True:
            response = requests.get(
                self.pull_url + "/comments",
                params={"per_page": 100, "page": page},
                headers=self.headers,
                timeout=30,
            )
            response.raise_for_status()
            batch = response.json()
            comments.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return comments

    def update_review_comment(self, comment_id: int, body: str) -> None:
        endpoint = f"{self.base_repo_url}/pulls/comments/{comment_id}"
        response = requests.patch(endpoint, json={"body": body}, headers=self.headers, timeout=30)
        response.raise_for_status()

    def publish_review(self, payload: dict[str, Any]) -> int:
        response = requests.post(self.pull_url + "/reviews", json=payload, headers=self.headers, timeout=30)
        return response.status_code

    def post_issue_comment(self, body: str) -> None:
        fallback = requests.post(self.issue_url + "/comments", json={"body": body}, headers=self.headers, timeout=30)
        fallback.raise_for_status()


class FakeGitHubPRAdapter:
    """In-memory adapter for GitHub publication tests."""

    def __init__(self, *, revisions: Optional[list[bool]] = None, comments: Optional[list[dict[str, Any]]] = None, review_status: int = 201):
        self._revisions = list(revisions) if revisions is not None else [True, True]
        self.comments = list(comments or [])
        self.review_status = review_status
        self.updated_comments: list[tuple[int, str]] = []
        self.published_reviews: list[dict[str, Any]] = []
        self.issue_comments: list[str] = []

    def is_current_revision(self, head: str, base: str) -> bool:
        if len(self._revisions) > 1:
            return self._revisions.pop(0)
        return self._revisions[0]

    def list_review_comments(self) -> list[dict[str, Any]]:
        return list(self.comments)

    def update_review_comment(self, comment_id: int, body: str) -> None:
        self.updated_comments.append((comment_id, body))

    def publish_review(self, payload: dict[str, Any]) -> int:
        self.published_reviews.append(payload)
        return self.review_status

    def post_issue_comment(self, body: str) -> None:
        self.issue_comments.append(body)


def review_event(outcome: ReviewOutcome, has_findings: bool = False) -> str:
    if outcome == ReviewOutcome.CHANGES_REQUIRED:
        return "REQUEST_CHANGES"
    if outcome != ReviewOutcome.CLEAN or has_findings:
        return "COMMENT"
    return "APPROVE"


def run_github_auto_review(
    env: Optional[Mapping[str, str]] = None,
    adapter: Optional[GitHubPRAdapter] = None,
    config: Optional[SentinelConfig] = None,
) -> int:
    environ = env if env is not None else os.environ
    token = environ.get("GITHUB_TOKEN")
    repo = environ.get("GITHUB_REPOSITORY")
    event_path = environ.get("GITHUB_EVENT_PATH")
    if not token or not repo or not event_path:
        raise ValueError("GITHUB_TOKEN, GITHUB_REPOSITORY, and GITHUB_EVENT_PATH must be set")

    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    pr = event.get("pull_request")
    if not pr:
        print("Not a pull request event. Skipping SentinelPR review.")
        return 0

    root = Path(environ.get("SENTINEL_TARGET_PATH", ".")).resolve()
    number, head, base = pr["number"], pr["head"]["sha"], pr["base"]["sha"]
    api_url = environ.get("GITHUB_API_URL", "https://api.github.com")
    pr_adapter: GitHubPRAdapter = adapter or RESTGitHubPRAdapter(api_url, repo, number, token)

    if not pr_adapter.is_current_revision(head, base):
        print("PR revision changed or closed; refusing to review a stale event.")
        return 2

    snapshot = load_pr_snapshot(root, base, head)
    delta_files: list[str] = []
    if (
        event.get("action") == "synchronize"
        and isinstance(event.get("before"), str)
        and environ.get("SENTINEL_INCREMENTAL_DELTA", "true").lower() != "false"
    ):
        delta_files = load_delta_files(root, event["before"], head)
    result = review_pr(
        snapshot.diff,
        snapshot.head_files,
        base_files=snapshot.base_files,
        uninspected_files=snapshot.uninspected,
        config=config,
        delta_files=delta_files,
    )
    report = result["consolidated_report"]
    checks = environ.get("SENTINEL_CHECKS", "")
    if checks:
        from sentinel.checks.models import CHECK_NAMES
        from sentinel.checks.runner import run_checks

        names = list(CHECK_NAMES) if checks == "all" else checks.split(",")
        with tempfile.TemporaryDirectory(prefix="sentinel-commit-") as directory:
            omitted = materialize_commit(root, head, Path(directory))
            validation = run_checks(
                directory,
                names,
                environ.get("SENTINEL_CHECK_IMAGE", "sentinel-checks:local"),
                requirements=environ.get("SENTINEL_REQUIREMENTS", "requirements-audit.txt"),
            )
            if omitted:
                for check in validation.results:
                    if check.status == "passed":
                        check.status = "incomplete"
                    check.summary += f" Commit snapshot omitted {len(omitted)} files."
            attach_validation(report, validation)

    report.commit_context = f"Reviewed commit `{head}` against merge base `{snapshot.merge_base}`."
    finalize_report(report)

    output = Path(environ.get("SENTINEL_REPORT_DIR", "sentinel-artifacts"))
    output.mkdir(parents=True, exist_ok=True)
    export_report(
        report,
        html_path=output / "review.html",
        markdown_path=output / "review.md",
        sarif_path=output / "review.sarif",
        json_path=output / "review.json",
    )

    code = outcome_exit_code(report.review_outcome)
    print(
        f"SentinelPR result: {report.review_outcome.value}; exit code {code}; "
        f"retained findings={report.accepted_findings_count}; "
        f"model calls incomplete={sum(c['status'] not in {'completed', 'cached'} for c in report.llm_usage)}",
        flush=True,
    )
    if report.validation:
        print("SentinelPR validation: " + ", ".join(f"{c.name}={c.status}" for c in report.validation.results), flush=True)
    print("Full report: " + str(output / "review.json"), flush=True)

    if not pr_adapter.is_current_revision(head, base):
        print("PR revision changed or closed during analysis; report retained, publication skipped.")
        return 2
    if environ.get("SENTINEL_PUBLISH", "true").lower() == "false":
        print("Publication disabled; review artifacts retained.")
        return code

    run_id = environ.get("GITHUB_RUN_ID")
    artifact_url = f"{environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{repo}/actions/runs/{run_id}" if run_id else None
    body = render_pr_summary(report, head, artifact_url)
    event_type = review_event(report.review_outcome, bool(result.get("verified_findings")))
    comments = reconcile_comments(
        pr_adapter,
        report.inline_comments,
        head,
        is_review_complete(report),
        retained_notes=report.out_of_hunk_notes,
    )
    payload = {
        "commit_id": head,
        "body": body,
        "event": event_type,
        "comments": [
            {"path": c["path"], "line": c["line"], "side": c.get("side", "RIGHT"), "body": c["body"]}
            for c in comments
        ],
    }
    status_code = pr_adapter.publish_review(payload)
    if status_code not in (200, 201):
        pr_adapter.post_issue_comment(body)
    return code


if __name__ == "__main__":
    try:
        sys.exit(run_github_auto_review())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, requests.RequestException) as error:
        print(f"GitHub review infrastructure failed ({type(error).__name__}).", file=sys.stderr)
        sys.exit(3)
