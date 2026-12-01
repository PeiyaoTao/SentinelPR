"""Reuse only bot-owned current anchors and preserve unresolved coverage gaps."""
from sentinel.github import FakeGitHubPRAdapter
from sentinel.github_comments import comment_key, reconcile_comments


def test_updates_current_thread_and_creates_new_outdated_anchor():
    comment = {"path": "app.py", "line": 4, "body": "### SentinelPR: Issue\nDetails"}
    key = comment_key(comment)
    existing = {
        "id": 7,
        "path": "app.py",
        "line": 4,
        "body": comment["body"] + f"\n<!-- sentinel-finding:{key} -->",
        "user": {"login": "github-actions[bot]"},
    }
    adapter = FakeGitHubPRAdapter(comments=[existing])
    assert reconcile_comments(adapter, [comment], "new", True) == []
    assert "Reviewed at `new`" in adapter.updated_comments[0][1]

    existing["line"] = None
    assert len(reconcile_comments(adapter, [comment], "next", True)) == 1
    assert len(adapter.updated_comments) == 1


def test_incomplete_run_does_not_retire_old_findings_or_touch_human_comments():
    comment = {"path": "app.py", "line": 4, "body": "### SentinelPR: Issue"}
    body = f"<!-- sentinel-finding:{comment_key(comment)} -->"
    items = [
        {"id": 1, "body": body, "user": {"login": "github-actions[bot]"}},
        {"id": 2, "body": body, "user": {"login": "author"}},
    ]
    adapter = FakeGitHubPRAdapter(comments=items)
    reconcile_comments(adapter, [], "new", False)
    assert adapter.updated_comments == []
    reconcile_comments(adapter, [], "new", True)
    assert [cid for cid, _ in adapter.updated_comments] == [1]
