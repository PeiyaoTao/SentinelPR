"""Maintain our own inline threads while retaining GitHub's revision anchors."""
import hashlib
import re
from typing import Any, Protocol

MARKER = re.compile(r"<!-- sentinel-finding:([a-f0-9]{64}) -->")


class CommentTransportAdapter(Protocol):
    def list_review_comments(self) -> list[dict[str, Any]]:
        ...

    def update_review_comment(self, comment_id: int, body: str) -> None:
        ...


def comment_key(comment: dict[str, Any]) -> str:
    title = comment["body"].splitlines()[0]
    value = f"{comment['path']}:{comment['line']}:{title}"
    return hashlib.sha256(value.encode()).hexdigest()


def reconcile_comments(
    adapter: CommentTransportAdapter,
    comments: list[dict[str, Any]],
    head: str,
    complete: bool,
    retained_notes: Any = (),
) -> list[dict[str, Any]]:
    existing: dict[str, list[dict[str, Any]]] = {}
    for item in adapter.list_review_comments():
        marker = MARKER.search(item.get("body", ""))
        if marker and item.get("user", {}).get("login") == "github-actions[bot]":
            existing.setdefault(marker[1], []).append(item)

    new: list[dict[str, Any]] = []
    current = {comment_key(note) for note in retained_notes}
    for comment in comments:
        key = comment_key(comment)
        current.add(key)
        marker_text = f"<!-- sentinel-finding:{key} -->"
        body = comment["body"] + f"\n\nReviewed at `{head}`.\n" + marker_text
        previous = next(
            (
                item
                for item in reversed(existing.get(key, []))
                if item.get("line") == comment["line"] and item.get("path") == comment["path"]
            ),
            None,
        )
        if previous:
            adapter.update_review_comment(previous["id"], body)
        else:
            new.append({**comment, "body": body})

    if complete:
        for key in existing.keys() - current:
            for previous in existing[key]:
                suffix = "\n\n_Not retained in the latest completed review; see the current report._"
                if suffix not in previous["body"]:
                    adapter.update_review_comment(previous["id"], previous["body"] + suffix)
    return new
