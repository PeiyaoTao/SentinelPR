"""Metamorphic invariance tests: semantics-preserving edits must not alter findings."""
import difflib

from sentinel.config import SentinelConfig
from sentinel.graph import review_pr, review_repository


def _patch(after: str, path: str = "core.py") -> str:
    return f"diff --git a/{path} b/{path}\n" + "".join(
        difflib.unified_diff([], after.splitlines(True), fromfile=f"a/{path}", tofile=f"b/{path}")
    )


def test_pr_findings_invariant_under_local_rename_and_comments():
    base_src = (
        "def add_entry(value, bucket=[]):\n"
        "    item = value\n"
        "    bucket.append(item)\n"
        "    return bucket\n"
    )
    renamed_src = (
        "# harmless comment\n"
        "def add_entry(element, bucket=[]):\n"
        "    # renamed local variable\n"
        "    entry = element\n"
        "    bucket.append(entry)\n"
        "    return bucket\n"
    )
    cfg = SentinelConfig(provider="heuristics")
    r1 = review_pr(_patch(base_src), {"core.py": base_src}, config=cfg)
    r2 = review_pr(_patch(renamed_src), {"core.py": renamed_src}, config=cfg)

    sig1 = [(f.category, f.title) for f in r1["verified_findings"]]
    sig2 = [(f.category, f.title) for f in r2["verified_findings"]]
    assert sig1 == sig2 and len(sig1) == 1


def test_repository_findings_invariant_under_unrelated_helper_reordering(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()

    fn_a = "def helper_a(x):\n    return x + 1\n"
    fn_b = "def leaky(items=[]):\n    return items\n"
    (first / "mod.py").write_text(fn_a + "\n" + fn_b, encoding="utf-8")
    (second / "mod.py").write_text(fn_b + "\n" + fn_a, encoding="utf-8")

    cfg = SentinelConfig(provider="heuristics")
    res1 = review_repository(first, config=cfg)["verified_findings"]
    res2 = review_repository(second, config=cfg)["verified_findings"]

    assert [(f.category, f.title) for f in res1] == [(f.category, f.title) for f in res2]
