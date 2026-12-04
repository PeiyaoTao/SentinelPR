"""Polyglot M1 tests covering 12 languages, AST/CST slicing, indexing, quality, and PR/repo pipelines."""

import difflib
import json

import pytest

from sentinel.agents.consolidator import _build_comment_body
from sentinel.agents.triage import slice_ast_symbols
from sentinel.config import SentinelConfig
from sentinel.graph import review_pr, review_repository
from sentinel.languages import get_adapter_for_path, is_supported_source_file
from sentinel.llm import ReplayTransport
from sentinel.quality.analyzers import architecture, maintainability, readability, redundancy
from sentinel.quality.index import RepositoryIndex
from sentinel.snapshot import is_test_file
from sentinel.state import (
    ExactCodeReplacement,
    Finding,
    FindingCategory,
    ProofStatus,
    ReviewOutcome,
    Severity,
    TrustZone,
)


def _unified_diff(path: str, before: str, after: str) -> str:
    return (
        f"diff --git a/{path} b/{path}\n"
        + "".join(
            difflib.unified_diff(
                before.splitlines(True),
                after.splitlines(True),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
            )
        )
    )


def _llm_response(payload: dict) -> dict:
    return {
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"content": json.dumps(payload)},
            }
        ],
        "usage": {"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
    }


@pytest.mark.parametrize(
    "path,valid_code,broken_code,expected_symbol",
    [
        ("src/app.py", "def greet(name: str) -> str:\n    return name\n", "def greet(:\n", "greet"),
        ("src/app.js", "export function greet(name) {\n  return name;\n}\n", "export function greet( {\n", "greet"),
        ("src/app.ts", "export function greet(name: string): string {\n  return name;\n}\n", "export function greet(: string {\n", "greet"),
        ("src/App.tsx", "export function App() {\n  return <div>hello</div>;\n}\n", "export function App( {\n", "App"),
        ("pkg/app.go", "package main\nfunc Greet(name string) string {\n\treturn name\n}\n", "package main\nfunc Greet( {\n", "Greet"),
        ("src/App.java", "public class App {\n  public String greet(String name) {\n    return name;\n  }\n}\n", "public class App {\n  public String greet( {\n", "greet"),
        ("src/lib.rs", "pub fn greet(name: &str) -> &str {\n    name\n}\n", "pub fn greet( {\n", "greet"),
        ("src/app.c", "int greet(int x) {\n  return x + 1;\n}\n", "int greet( {\n", "greet"),
        ("src/app.cpp", "int greet(int x) {\n  return x + 1;\n}\n", "int greet( {\n", "greet"),
        ("src/App.cs", "public class App {\n  public int Greet(int x) {\n    return x;\n  }\n}\n", "public class App {\n  public int Greet( {\n", "Greet"),
        ("lib/app.rb", "def greet(name)\n  name\nend\n", "def greet(\n", "greet"),
        ("src/app.php", "<?php\nfunction greet($name) {\n  return $name;\n}\n", "<?php\nfunction greet( {\n", "greet"),
    ],
)
def test_all_12_languages_parse_validate_and_slice(path, valid_code, broken_code, expected_symbol):
    assert is_supported_source_file(path)
    adapter = get_adapter_for_path(path)
    assert adapter is not None

    unit = adapter.parse(path, valid_code)
    assert not unit.has_syntax_error
    assert adapter.is_valid_syntax(valid_code)

    broken_unit = adapter.parse(path, broken_code)
    assert broken_unit.has_syntax_error
    assert not adapter.is_valid_syntax(broken_code)

    symbols = slice_ast_symbols(path, valid_code, {2}, unit=unit)
    assert any(s.symbol_name == expected_symbol and s.language == adapter.profile.name for s in symbols)


def test_polyglot_decorators_exports_attributes_and_perimeter():
    ts_code = (
        'import { Request } from "./req";\n'
        "@Controller('/users')\n"
        "export class UserController {\n"
        "  @Get('/')\n"
        "  list() {\n"
        "    return [];\n"
        "  }\n"
        "}\n"
        "export const healthCheck = (req: Request) => {\n"
        "  app.get('/health', () => 'ok');\n"
        "  return true;\n"
        "};\n"
    )
    ts_syms = slice_ast_symbols("domain/users.ts", ts_code, {5, 10})
    names = {s.symbol_name: s for s in ts_syms}
    assert "list" in names
    assert "healthCheck" in names
    assert names["healthCheck"].trust_zone == TrustZone.PERIMETER
    assert names["healthCheck"].start_line == 9

    go_code = (
        'package server\nimport "net/http"\n'
        "func Register() {\n"
        '\thttp.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {})\n'
        "}\n"
    )
    go_syms = slice_ast_symbols("internal/server.go", go_code, {4})
    assert go_syms[0].symbol_name == "Register"
    assert go_syms[0].trust_zone == TrustZone.PERIMETER

    java_code = (
        "import org.springframework.web.bind.annotation.*;\n"
        "@RestController\n"
        "public class OrderController {\n"
        '  @GetMapping("/orders")\n'
        "  public String list() {\n"
        '    return "ok";\n'
        "  }\n"
        "}\n"
    )
    java_syms = slice_ast_symbols("domain/OrderController.java", java_code, {5})
    assert any(s.symbol_name == "OrderController" and s.trust_zone == TrustZone.PERIMETER for s in java_syms)

    rust_code = (
        "use actix_web::get;\n"
        '#[get("/status")]\n'
        "pub fn status() -> &'static str {\n"
        '    "ok"\n'
        "}\n"
    )
    rust_syms = slice_ast_symbols("src/handlers.rs", rust_code, {4})
    assert rust_syms[0].symbol_name == "status"
    assert rust_syms[0].start_line == 2
    assert rust_syms[0].trust_zone == TrustZone.PERIMETER


def test_polyglot_test_detection_and_semantic_bundling():
    assert is_test_file("src/auth.test.ts")
    assert is_test_file("pkg/user_test.go")
    assert is_test_file("src/test/java/OrderServiceTest.java")
    assert is_test_file("spec/payment_spec.rb")
    assert not is_test_file("src/auth.ts")

    index = RepositoryIndex(
        {
            "src/auth.ts": 'import { hashToken } from "./crypto";\nexport function verify(tok: string) {\n  return hashToken(tok);\n}\n',
            "src/crypto.ts": "export function hashToken(t: string) {\n  return t;\n}\n",
            "src/auth.test.ts": 'import { verify } from "./auth";\nexport function testVerify() {\n  return verify("a");\n}\n',
            "pkg/user.go": "package user\nfunc Load() int {\n\treturn 1\n}\n",
            "pkg/user_test.go": "package user\nfunc TestLoad() int {\n\treturn Load()\n}\n",
        }
    )
    assert index.get_module_dependencies("src/auth.ts") == ["src/crypto.ts"]
    verify_sym = next(s for s in index.functions() if s.name == "verify")
    assert {c.name for c in index.get_callers(verify_sym.id)} == {"testVerify"}
    assert index.get_related_tests(verify_sym.id) == ["src/auth.test.ts"]

    bundles = index.build_semantic_bundles(
        ["src/auth.ts", "pkg/user.go", "src/auth.test.ts", "src/crypto.ts", "pkg/user_test.go"],
        max_bundle_files=4,
    )
    assert set(bundles[0]) == {"src/auth.ts", "src/crypto.ts", "src/auth.test.ts"}
    assert set(bundles[1]) == {"pkg/user.go", "pkg/user_test.go"}


def test_polyglot_quality_specialists():
    files = {
        "src/a.ts": 'import { b } from "./b";\nexport function fnA(x: boolean, y: boolean) {\n  if (x && y) {\n    if (x) {\n      return b();\n    }\n  }\n  return 0;\n  const dead = 1;\n}\n',
        "src/b.ts": 'import { fnA } from "./a";\nexport function b() {\n  return fnA(true, false);\n}\n',
        "pkg/dup1.go": "package dup\nfunc First(x int) int {\n\ta := x + 1\n\tb := a * 2\n\tc := b - 3\n\td := c + 4\n\te := d * 5\n\treturn e\n}\n",
        "pkg/dup2.go": "package dup\nfunc Second(x int) int {\n\ta := x + 1\n\tb := a * 2\n\tc := b - 3\n\td := c + 4\n\te := d * 5\n\treturn e\n}\n",
    }
    index = RepositoryIndex(files)
    cfg = SentinelConfig(
        quality_max_function_lines=5,
        quality_max_nesting=1,
        quality_max_complexity=2,
        quality_duplicate_min_statements=5,
    )
    arch_rules = {f.rule_id for f in architecture(index, cfg)}
    read_rules = {f.rule_id for f in readability(index, cfg)}
    maint_rules = {f.rule_id for f in maintainability(index, cfg)}
    red_rules = {f.rule_id for f in redundancy(index, cfg)}

    assert "architecture.import-cycle" in arch_rules
    assert {"readability.long-function", "readability.deep-nesting"} <= read_rules
    assert "maintainability.branch-complexity" in maint_rules
    assert {"redundancy.unreachable", "redundancy.duplicate-function"} <= red_rules


def test_consolidator_validates_polyglot_exact_replacements():
    ts_source = "export function add(a: number, b: number): number {\n  return a - b;\n}\n"
    valid_finding = Finding(
        id="F-1",
        category=FindingCategory.LOGIC,
        severity=Severity.MEDIUM,
        file_path="src/math.ts",
        start_line=2,
        end_line=2,
        title="Wrong operator",
        explanation="Subtracts instead of adds.",
        exact_replacement=ExactCodeReplacement(
            file_path="src/math.ts",
            start_line=2,
            end_line=2,
            replacement_text="  return a + b;",
        ),
    )
    invalid_finding = Finding(
        id="F-2",
        category=FindingCategory.LOGIC,
        severity=Severity.MEDIUM,
        file_path="src/math.ts",
        start_line=2,
        end_line=2,
        title="Broken syntax fix",
        explanation="Invalid suggestion.",
        suggested_fix="Use addition",
        exact_replacement=ExactCodeReplacement(
            file_path="src/math.ts",
            start_line=2,
            end_line=2,
            replacement_text="  return a + ;",
        ),
    )
    assert "```suggestion\n  return a + b;\n```" in _build_comment_body(valid_finding, {"src/math.ts": ts_source})
    invalid_body = _build_comment_body(invalid_finding, {"src/math.ts": ts_source})
    assert "```suggestion" not in invalid_body
    assert "Use addition" in invalid_body


def test_polyglot_pr_review_offline_and_replay():
    ts_before = "export function check(n: number): boolean {\n  return n > 0;\n}\n"
    ts_after = (
        "export function check(n: number): boolean {\n"
        "  const idx = n + 1;\n"
        "  return idx > 0;\n"
        "}\n"
    )
    go_placeholder = "abcdef" + "ghijklmnop1234"
    go_before = "package auth\nfunc Key() string {\n\treturn \"\"\n}\n"
    go_after = f'package auth\nfunc Key() string {{\n\tapi_key := "{go_placeholder}"\n\treturn api_key\n}}\n'

    diff = _unified_diff("src/check.ts", ts_before, ts_after) + _unified_diff("pkg/auth.go", go_before, go_after)
    head_files = {"src/check.ts": ts_after, "pkg/auth.go": go_after}
    base_files = {"src/check.ts": ts_before, "pkg/auth.go": go_before}

    offline_state = review_pr(diff, head_files, base_files=base_files, config=SentinelConfig(provider="heuristics"))
    offline_report = offline_state["consolidated_report"]
    assert offline_report.review_outcome == ReviewOutcome.CHANGES_REQUIRED
    assert any(f.file_path == "pkg/auth.go" and f.category == FindingCategory.SECURITY for f in offline_state["verified_findings"])
    assert offline_report.sarif_json["runs"][0]["results"]
    assert offline_state["repro_tests"] == {}

    # Replay discovery + critic on the TypeScript logic change (ensuring pytest synthesizer is skipped for .ts).
    replay = ReplayTransport(
        [
            _llm_response(
                {
                    "findings": [
                        {
                            "file_path": "src/check.ts",
                            "start_line": 2,
                            "end_line": 2,
                            "category": "LOGIC",
                            "severity": "HIGH",
                            "title": "Off-by-one shift in check",
                            "explanation": "Adds 1 before positivity check.",
                            "suggested_fix": "Check n directly.",
                            "confidence": "high",
                            "evidence": [{"file_path": "src/check.ts", "line": 2}],
                        }
                    ]
                }
            ),
            _llm_response(
                {
                    "decision": "ACCEPT",
                    "reason": "Consistent with supplied TypeScript excerpt.",
                    "evidence": [{"file_path": "pkg/auth.go", "line": 3}],
                }
            ),
            _llm_response(
                {
                    "decision": "ACCEPT",
                    "reason": "Confirmed logic issue in TypeScript snippet.",
                    "evidence": [{"file_path": "src/check.ts", "line": 2}],
                }
            ),
        ]
    )
    cfg = SentinelConfig(
        provider="ollama",
        llm_discovery_enabled=True,
        llm_critic_enabled=True,
        llm_quality_enabled=False,
        llm_max_concurrency=1,
        review_profile="standard",
    )
    replay_state = review_pr(diff, head_files, base_files=base_files, config=cfg, transport=replay)
    ts_findings = [f for f in replay_state["verified_findings"] if f.file_path == "src/check.ts"]
    assert len(ts_findings) == 1
    assert ts_findings[0].proof_status == ProofStatus.UNTESTED
    assert replay_state["repro_tests"] == {}
    assert any(c["path"] == "src/check.ts" for c in replay_state["consolidated_report"].inline_comments)


def test_polyglot_repository_review(tmp_path):
    (tmp_path / "src").mkdir()
    placeholder = "abcdef" + "ghijklmnop1234"
    (tmp_path / "src" / "main.ts").write_text(
        f'export function token() {{\n  const api_key = "{placeholder}";\n  return api_key;\n}}\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "main.test.ts").write_text(
        'import { token } from "./main";\nexport function testToken() {\n  return token();\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Polyglot Repo\n", encoding="utf-8")
    (tmp_path / "Main.hs").write_text('main :: IO ()\nmain = putStrLn "ok"\n', encoding="utf-8")

    state = review_repository(tmp_path, config=SentinelConfig(provider="heuristics"))
    report = state["consolidated_report"]
    assert set(report.repository_inventory.analyzed_files) == {"src/main.ts", "src/main.test.ts"}
    assert "Main.hs" in report.uninspected_files
    assert "go.mod" in report.repository_inventory.context_files
    assert report.review_outcome == ReviewOutcome.CHANGES_REQUIRED
    assert "Source files statically analyzed: **2**" in report.summary_markdown
