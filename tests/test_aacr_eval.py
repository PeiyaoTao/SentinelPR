"""Tests for AACR-Bench Python evaluation harness and regression comparison."""
import json
from pathlib import Path

from sentinel.harness.aacr_eval import compare_results, evaluate, load_aacr_dataset, main


def test_aacr_offline_and_replay_evaluation(tmp_path, capsys):
    cases = load_aacr_dataset("benchmarks/aacr-python-sample.json")
    assert len(cases) == 6

    static_result = evaluate(cases)
    assert static_result["mode"] == "static"
    # Static mode catches SQL injection + mutable default (2/4) and maintains 0 false positives
    assert static_result["metrics"]["true_positives"] == 2
    assert static_result["metrics"]["false_positives"] == 0

    responses = json.loads(Path("benchmarks/aacr-python-replay.json").read_text(encoding="utf-8"))
    replay_result = evaluate(cases, responses=responses)
    assert replay_result["mode"] == "replay"
    assert replay_result["metrics"]["true_positives"] == 4
    assert replay_result["metrics"]["false_positives"] == 0
    assert replay_result["metrics"]["recall"] == 1.0
    assert replay_result["metrics"]["precision"] == 1.0
    assert replay_result["metrics"]["clean_prs_with_alerts"] == 0

    baseline_path = tmp_path / "aacr-baseline.json"
    baseline_path.write_text(json.dumps(replay_result), encoding="utf-8")
    current_path = tmp_path / "aacr-current.json"
    main([
        "--dataset", "benchmarks/aacr-python-sample.json",
        "--responses", "benchmarks/aacr-python-replay.json",
        "--compare", str(baseline_path),
        "--fail-on-regression",
        "--output", str(current_path),
    ])
    capsys.readouterr()
    out = json.loads(current_path.read_text(encoding="utf-8"))
    assert out["comparison"]["regression_detected"] is False


def test_aacr_compare_detects_recall_drop():
    cases = load_aacr_dataset("benchmarks/aacr-python-sample.json")
    responses = json.loads(Path("benchmarks/aacr-python-replay.json").read_text(encoding="utf-8"))
    replay_result = evaluate(cases, responses=responses)
    static_result = evaluate(cases)
    comparison = compare_results(replay_result, static_result)
    assert comparison["regression_detected"] is True
    assert any("recall dropped" in msg for msg in comparison["regressions"])


def test_aacr_polyglot_evaluation_and_language_filtering(tmp_path, capsys):
    all_cases = load_aacr_dataset("benchmarks/aacr-polyglot-sample.json", languages={"all"})
    assert len(all_cases) == 12
    ts_go_cases = load_aacr_dataset("benchmarks/aacr-polyglot-sample.json", languages={"typescript", "go"})
    assert len(ts_go_cases) == 5

    static_result = evaluate(all_cases)
    assert static_result["mode"] == "static"
    assert static_result["metrics"]["precision"] == 1.0
    assert static_result["metrics"]["false_positives"] == 0
    assert set(static_result["by_language"]) == {"c", "csharp", "go", "java", "php", "ruby", "rust", "typescript"}

    responses = json.loads(Path("benchmarks/aacr-polyglot-replay.json").read_text(encoding="utf-8"))
    replay_result = evaluate(all_cases, responses=responses)
    assert replay_result["metrics"]["precision"] == 1.0
    assert replay_result["metrics"]["recall"] == 1.0
    assert replay_result["metrics"]["f1"] == 1.0
    assert replay_result["metrics"]["clean_prs_with_alerts"] == 0
    assert replay_result["metrics"]["incomplete_reviews"] == 0

    baseline_path = tmp_path / "poly-baseline.json"
    baseline_path.write_text(json.dumps(replay_result), encoding="utf-8")
    current_path = tmp_path / "poly-current.json"
    main([
        "--dataset", "benchmarks/aacr-polyglot-sample.json",
        "--responses", "benchmarks/aacr-polyglot-replay.json",
        "--languages", "all",
        "--compare", str(baseline_path),
        "--fail-on-regression",
        "--output", str(current_path),
    ])
    capsys.readouterr()
    out = json.loads(current_path.read_text(encoding="utf-8"))
    assert out["comparison"]["regression_detected"] is False
    assert set(out["by_language"]) == {"c", "csharp", "go", "java", "php", "ruby", "rust", "typescript"}


def test_aacr_extended_14_language_benchmark():
    ext_cases = load_aacr_dataset("benchmarks/aacr-polyglot-extended-sample.json", languages={"all"})
    assert len(ext_cases) == 14
    responses = json.loads(Path("benchmarks/aacr-polyglot-extended-replay.json").read_text(encoding="utf-8"))
    replay_result = evaluate(ext_cases, responses=responses)
    assert replay_result["metrics"]["precision"] == 1.0
    assert replay_result["metrics"]["recall"] == 1.0
    assert replay_result["metrics"]["f1"] == 1.0
    assert replay_result["metrics"]["incomplete_reviews"] == 0
    assert len(replay_result["by_language"]) == 14
