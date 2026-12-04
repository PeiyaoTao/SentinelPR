"""AACR-Bench-compatible Python PR evaluation harness (offline static, deterministic replay, or opt-in live)."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import sys
import time
from typing import Any, Optional

from sentinel.config import SentinelConfig, default_config
from sentinel.graph import review_pr
from sentinel.llm import ReplayTransport


def load_aacr_dataset(
    path: str | Path,
    *,
    languages: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    """Load an AACR-Bench JSON list, wrapper dict {'cases': [...]}, or JSONL file filtered by language."""
    raw = Path(path).read_text(encoding="utf-8").strip()
    if not raw:
        return []
    if Path(path).suffix == ".jsonl":
        cases = [json.loads(line) for line in raw.splitlines() if line.strip()]
    else:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            cases = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("cases"), list):
            cases = parsed["cases"]
        else:
            raise ValueError("AACR dataset must be a JSON list, {'cases': [...]}, or JSONL file")
    allowed = {"python"} if languages is None else {lang.strip().lower() for lang in languages if lang.strip()}
    if "all" in allowed:
        return cases
    return [c for c in cases if str(c.get("language", "python")).lower() in allowed]


def _normalize_gt(case: dict[str, Any]) -> list[dict[str, Any]]:
    items = case.get("ground_truth") or case.get("comments") or []
    labels: list[dict[str, Any]] = []
    for item in items:
        labels.append({
            "file_path": item["file_path"],
            "line": int(item["line"]),
            "category": str(item.get("category", "")).upper(),
            "description": item.get("description", ""),
        })
    return labels


def score_case(
    expected: list[dict[str, Any]],
    findings: list[Any],
    *,
    line_tolerance: int = 3,
) -> dict[str, Any]:
    """Match predicted LOGIC/SECURITY findings against ground truth labels within line tolerance."""
    defect_rows = [
        {
            "file_path": f.file_path,
            "line": f.start_line,
            "category": f.category.value,
            "title": f.title,
            "severity": f.severity.value,
            "hypothesis": f.hypothesis,
            "proof_status": f.proof_status.value,
        }
        for f in findings
        if f.category.value in {"LOGIC", "SECURITY"}
    ]
    remaining = list(defect_rows)
    matched: list[dict[str, Any]] = []
    missed: list[dict[str, Any]] = []
    exact_matches = 0

    for label in expected:
        idx = next(
            (
                i
                for i, pred in enumerate(remaining)
                if pred["file_path"] == label["file_path"]
                and abs(pred["line"] - label["line"]) <= line_tolerance
                and (not label["category"] or pred["category"] == label["category"])
            ),
            None,
        )
        if idx is None:
            missed.append(label)
        else:
            pred = remaining.pop(idx)
            if pred["line"] == label["line"]:
                exact_matches += 1
            matched.append(pred)

    return {
        "matched": matched,
        "missed": missed,
        "unexpected": remaining,
        "exact_matches": exact_matches,
        "predictions": defect_rows,
    }


def _aggregate_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(len(r["score"]["matched"]) for r in rows)
    fp = sum(len(r["score"]["unexpected"]) for r in rows)
    fn = sum(len(r["score"]["missed"]) for r in rows)
    exact_tp = sum(r["score"]["exact_matches"] for r in rows)
    clean_cases = [r for r in rows if not r["expected"]]
    latencies = [r["elapsed_seconds"] for r in rows]
    total_tokens = sum(
        (call.get("usage") or {}).get("total_tokens", 0)
        for r in rows
        for call in r["llm_usage"]
    )
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) else None
    return {
        "total_prs": len(rows),
        "true_positives": tp,
        "exact_line_matches": exact_tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "clean_prs": len(clean_cases),
        "clean_prs_with_alerts": sum(bool(r["score"]["predictions"]) for r in clean_cases),
        "incomplete_reviews": sum(r["outcome"] == "INCOMPLETE_REVIEW" for r in rows),
        "median_seconds": round(statistics.median(latencies), 4) if latencies else 0.0,
        "total_tokens": total_tokens,
    }


def evaluate(
    cases: list[dict[str, Any]],
    *,
    responses: Optional[dict[str, list[Any]]] = None,
    live: bool = False,
    line_tolerance: int = 3,
    config: Optional[SentinelConfig] = None,
) -> dict[str, Any]:
    """Evaluate Python PR cases offline statically, with replay responses, or live."""
    base_cfg = config or default_config
    if responses is not None:
        eval_cfg = base_cfg.with_overrides(
            provider="ollama" if base_cfg.provider == "heuristics" else base_cfg.provider,
            review_profile="standard",
            llm_discovery_enabled=True,
            llm_critic_enabled=True,
            llm_quality_enabled=False,
            llm_max_concurrency=1,
            llm_cache_dir="",
        )
        mode = "replay"
    elif live:
        if base_cfg.provider == "heuristics":
            raise ValueError("Configure a live provider before running aacr_eval with --live")
        eval_cfg = base_cfg.with_overrides(llm_discovery_enabled=True)
        mode = "live"
    else:
        eval_cfg = base_cfg.offline().with_overrides(llm_discovery_enabled=False, llm_quality_enabled=False)
        mode = "static"

    rows: list[dict[str, Any]] = []
    for case in cases:
        case_id = str(case.get("id") or case.get("pr_id") or f"case-{len(rows) + 1}")
        transport = ReplayTransport(responses.get(case_id, [])) if responses is not None else None
        overrides = case.get("config_overrides")
        case_cfg = eval_cfg.with_overrides(**overrides) if isinstance(overrides, dict) and overrides else eval_cfg
        started = time.monotonic()
        state = review_pr(
            diff=case["diff"],
            head_files=case["head_files"],
            base_files=case.get("base_files", {}),
            config=case_cfg,
            transport=transport,
        )
        elapsed = round(time.monotonic() - started, 4)
        report = state["consolidated_report"]
        expected = _normalize_gt(case)
        scored = score_case(expected, state.get("verified_findings", []), line_tolerance=line_tolerance)
        rows.append({
            "id": case_id,
            "language": str(case.get("language", "python")).lower(),
            "repo": case.get("repo", ""),
            "outcome": report.review_outcome.value,
            "review_profile": report.review_profile,
            "elapsed_seconds": elapsed,
            "expected": expected,
            "score": scored,
            "llm_usage": report.llm_usage,
        })

    by_language: dict[str, dict[str, Any]] = {}
    for lang in sorted({r["language"] for r in rows}):
        by_language[lang] = _aggregate_metrics([r for r in rows if r["language"] == lang])

    dataset_hash = hashlib.sha256(json.dumps(cases, sort_keys=True).encode("utf-8")).hexdigest()
    return {
        "mode": mode,
        "dataset_hash": dataset_hash,
        "line_tolerance": line_tolerance,
        "metrics": _aggregate_metrics(rows),
        "by_language": by_language,
        "cases": rows,
    }


def compare_results(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare AACR evaluation runs and flag recall, noise, or operational regressions."""
    if baseline.get("dataset_hash") != current.get("dataset_hash"):
        raise ValueError("Cannot compare AACR runs across different datasets")
    b = baseline["metrics"]
    c = current["metrics"]
    regressions: list[str] = []
    if b.get("recall") is not None and c.get("recall") is not None and c["recall"] + 1e-9 < b["recall"]:
        regressions.append(f"recall dropped ({b['recall']:.3f} -> {c['recall']:.3f})")
    if c["false_positives"] > b["false_positives"]:
        regressions.append(f"false positives increased ({b['false_positives']} -> {c['false_positives']})")
    if c["incomplete_reviews"] > b["incomplete_reviews"]:
        regressions.append(f"incomplete reviews increased ({b['incomplete_reviews']} -> {c['incomplete_reviews']})")
    return {
        "baseline_metrics": b,
        "current_metrics": c,
        "regressions": regressions,
        "regression_detected": bool(regressions),
    }


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Evaluate SentinelPR on AACR-Bench-format PR cases")
    parser.add_argument("--dataset", default="benchmarks/aacr-python-sample.json", help="Path to AACR JSON/JSONL dataset")
    parser.add_argument("--languages", default="python", help="Comma-separated language filter or 'all' (default: python)")
    parser.add_argument("--responses", help="Optional JSON file mapping case_id -> list of ReplayTransport payloads")
    parser.add_argument("--live", action="store_true", help="Make live LLM discovery/critic calls instead of offline rules")
    parser.add_argument("--line-tolerance", type=int, default=3, help="Allowed line offset when matching labels")
    parser.add_argument("--compare", help="Baseline AACR evaluation JSON path for regression checking")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if regressions are detected against --compare")
    parser.add_argument("--output", help="Write full evaluation report JSON to PATH")
    args = parser.parse_args(argv)

    langs = {part.strip().lower() for part in args.languages.split(",") if part.strip()}
    cases = load_aacr_dataset(args.dataset, languages=langs)
    responses = json.loads(Path(args.responses).read_text(encoding="utf-8")) if args.responses else None
    result = evaluate(cases, responses=responses, live=args.live, line_tolerance=args.line_tolerance)
    if args.compare:
        baseline = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        result["comparison"] = compare_results(baseline, result)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2), encoding="utf-8")

    summary: dict[str, Any] = {"mode": result["mode"], "metrics": result["metrics"]}
    if len(result["by_language"]) > 1 or any(lang != "python" for lang in result["by_language"]):
        summary["by_language"] = result["by_language"]
    if "comparison" in result:
        summary["comparison"] = result["comparison"]
    print(json.dumps(summary, indent=2))
    if args.fail_on_regression and result.get("comparison", {}).get("regression_detected"):
        sys.exit(1)


if __name__ == "__main__":
    main()
