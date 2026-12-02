"""Milestone M2 tests: cross-language declarative .scm rules, universal secrets, and templates."""

import difflib

from sentinel.agents.anti_bloat import analyze_symbol_anti_bloat
from sentinel.agents.critic import critic_agent_node
from sentinel.agents.logic import analyze_symbol_logic
from sentinel.agents.security import analyze_symbol_security
from sentinel.agents.triage import slice_ast_symbols
from sentinel.config import SentinelConfig
from sentinel.conventions import select_rule_templates
from sentinel.graph import review_pr
from sentinel.llm import reviewer_implementation_hash
from sentinel.runtime import review_runtime
from sentinel.state import CriticDecision, FindingCategory, ProofStatus, ReviewOutcome, Severity, TrustZone


def _diff(path: str, before: str, after: str) -> str:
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


def _all_findings(path: str, code: str) -> list:
    lines = set(range(1, len(code.splitlines()) + 1))
    symbols = slice_ast_symbols(path, code, lines)
    findings = []
    for sym in symbols:
        findings.extend(analyze_symbol_security(sym))
        findings.extend(analyze_symbol_logic(sym))
        findings.extend(analyze_symbol_anti_bloat(sym))
    return findings


def test_typescript_and_tsx_rules_positive_and_counterexamples():
    bad_ts = (
        "export function run(userCode: string, dir: string, el: HTMLElement, db: any, id: string, a: unknown, b: unknown) {\n"
        "  eval(userCode);\n"
        "  const fn = new Function('x', userCode);\n"
        "  child_process.execSync(`ls ${dir}`);\n"
        "  el.innerHTML = userCode;\n"
        "  db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
        "  if (a == b) {\n"
        "    try { fn(1); } catch (e) {}\n"
        "  }\n"
        "}\n"
    )
    bad_rules = {f.rule_id for f in _all_findings("services/worker.ts", bad_ts)}
    assert {
        "ts.dynamic-eval",
        "ts.command-injection",
        "ts.xss-sink",
        "ts.sql-injection",
        "ts.loose-equality",
        "anti-bloat.empty-catch",
    } <= bad_rules

    bad_tsx = (
        "export function View({ html }: { html: string }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "}\n"
    )
    assert "ts.xss-sink" in {f.rule_id for f in _all_findings("ui/View.tsx", bad_tsx)}

    safe_ts = (
        "export function safe(el: HTMLElement, db: any, a: unknown) {\n"
        "  el.innerHTML = 'static';\n"
        "  db.query(`SELECT 1`);\n"
        "  if (a == null) {\n"
        "    try { return 1; } catch (e) { console.error(e); }\n"
        "  }\n"
        "  return 0;\n"
        "}\n"
    )
    assert _all_findings("services/safe.ts", safe_ts) == []


def test_go_rules_positive_and_counterexamples():
    bad_go = (
        "package worker\n"
        "import (\"fmt\"; \"os/exec\")\n"
        "func Process(cmd string, id string, items []func(), fn func() error) {\n"
        "\texec.Command(\"sh\", \"-c\", cmd)\n"
        "\tfmt.Sprintf(\"SELECT * FROM users WHERE id = %s\", id)\n"
        "\tfor _, cb := range items {\n"
        "\t\tdefer cb()\n"
        "\t\tgo func() { cb() }()\n"
        "\t}\n"
        "\terr := fn()\n"
        "\t_ = err\n"
        "}\n"
    )
    bad_rules = {f.rule_id for f in _all_findings("services/worker.go", bad_go)}
    assert {
        "go.command-injection",
        "go.sql-injection",
        "go.defer-in-loop",
        "go.goroutine-loop-capture",
        "go.ignored-error",
    } <= bad_rules

    safe_go = (
        "package worker\n"
        "import (\"fmt\"; \"os/exec\")\n"
        "func Safe(name string, items []int, cleanup func()) {\n"
        "\texec.Command(\"echo\", name)\n"
        "\tfmt.Sprintf(\"hello %s\", name)\n"
        "\tdefer cleanup()\n"
        "\t_ = len(items)\n"
        "}\n"
    )
    assert _all_findings("services/safe.go", safe_go) == []


def test_java_rules_positive_and_counterexamples():
    bad_java = (
        "public class Repo {\n"
        "  public void run(java.sql.Statement stmt, String u, java.io.ObjectInputStream ois) throws Exception {\n"
        "    stmt.executeQuery(\"SELECT * FROM users WHERE name = '\" + u + \"'\");\n"
        "    Runtime.getRuntime().exec(u);\n"
        "    try { ois.readObject(); } catch (Exception e) {}\n"
        "  }\n"
        "}\n"
    )
    bad_rules = {f.rule_id for f in _all_findings("services/Repo.java", bad_java)}
    assert {
        "java.sql-injection",
        "java.command-injection",
        "java.unsafe-deserialization",
        "anti-bloat.empty-catch",
    } <= bad_rules

    safe_java = (
        "public class SafeRepo {\n"
        "  public void run(java.sql.Statement stmt) throws Exception {\n"
        "    try {\n"
        "      stmt.executeQuery(\"SELECT 1\");\n"
        "    } catch (Exception e) {\n"
        "      throw new RuntimeException(e);\n"
        "    }\n"
        "  }\n"
        "}\n"
    )
    assert _all_findings("services/SafeRepo.java", safe_java) == []


def test_rust_rules_positive_perimeter_and_counterexamples():
    perimeter_rust = (
        "use std::process::Command;\n"
        "#[get(\"/users\")]\n"
        "pub fn handle(raw: &str, name: &str) {\n"
        "    unsafe { do_ptr(); }\n"
        "    let _id = raw.parse::<i32>().unwrap();\n"
        "    Command::new(\"sh\").arg(\"-c\").arg(name);\n"
        "    let _q = format!(\"SELECT * FROM users WHERE name = '{}'\", name);\n"
        "}\n"
    )
    perim_rules = {f.rule_id for f in _all_findings("routes/users.rs", perimeter_rust)}
    assert {
        "rust.unsafe-block",
        "rust.perimeter-unwrap",
        "rust.command-injection",
        "rust.sql-injection",
    } <= perim_rules

    internal_rust = (
        "use std::process::Command;\n"
        "pub fn safe_internal(val: Option<i32>, name: &str) -> i32 {\n"
        "    Command::new(\"ls\").arg(\"-la\");\n"
        "    let _msg = format!(\"hello {}\", name);\n"
        "    val.unwrap()\n"
        "}\n"
    )
    assert _all_findings("domain/core.rs", internal_rust) == []


def test_universal_empty_catch_csharp_php_and_universal_secrets():
    cs = "public class C { public void M() { try { Work(); } catch (Exception e) {} } }\n"
    assert "anti-bloat.empty-catch" in {f.rule_id for f in _all_findings("src/C.cs", cs)}

    php = "<?php\nfunction f() { try { work(); } catch (Exception $e) {} }\n"
    assert "anti-bloat.empty-catch" in {f.rule_id for f in _all_findings("src/f.php", php)}

    gh_tok = "ghp_" + "A" * 38
    slack_tok = "xoxb-" + "1234567890-abcdefghi-jklmnopqrst"
    pk_hdr = "-----BEGIN " + "PRIVATE KEY-----"
    ts_secret = (
        f"export const GH = '{gh_tok}';\n"
        f"export const SL = '{slack_tok}';\n"
        f"export const KEY = '{pk_hdr}';\n"
    )
    sec_rules = {f.rule_id for f in _all_findings("src/secrets.ts", ts_secret)}
    assert {"security.github-token", "security.slack-token", "security.private-key"} <= sec_rules


def test_polyglot_critic_evidence_ceiling_and_perimeter_protection():
    ts_after = (
        "export function getUser(db: any, id: string, a: unknown, b: unknown) {\n"
        "  if (a == b) {\n"
        "    return db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
        "  }\n"
        "  return null;\n"
        "}\n"
    )
    state = review_pr(
        _diff("api/users.ts", "", ts_after),
        {"api/users.ts": ts_after},
        config=SentinelConfig(provider="heuristics"),
    )
    report = state["consolidated_report"]
    assert report.review_outcome == ReviewOutcome.CHANGES_REQUIRED
    by_rule = {f.rule_id: f for f in state["verified_findings"]}
    assert by_rule["ts.sql-injection"].severity == Severity.CRITICAL
    assert by_rule["ts.sql-injection"].proof_status == ProofStatus.STATIC_VERIFIED
    # Hypothesis findings remain downgraded/non-blocking via the critic Evidence Ceiling.
    assert by_rule["ts.loose-equality"].hypothesis is True
    assert by_rule["ts.loose-equality"].critic_decision in {CriticDecision.DOWNGRADE, CriticDecision.ACCEPT}

    # Verify PERIMETER rust unwrap is retained (LOGIC, not flagged as ANTI_BLOAT).
    rust_code = "pub fn ep(s: &str) -> i32 {\n    s.parse::<i32>().unwrap()\n}\n"
    rust_findings = _all_findings("api/ep.rs", rust_code)
    with review_runtime(SentinelConfig(provider="heuristics")):
        audited = critic_agent_node({"candidate_findings": rust_findings, "head_files": {"api/ep.rs": rust_code}})
    assert any(f.rule_id == "rust.perimeter-unwrap" for f in audited["verified_findings"])


def test_conventions_and_cache_hash_cover_polyglot_and_scm(tmp_path, monkeypatch):
    templates = select_rule_templates(
        ["api/users.ts", "pkg/run.go", "src/Repo.java", "src/lib.rs"],
        {TrustZone.PERIMETER},
    )
    assert "TypeScript/JS checks" in templates
    assert "Go checks" in templates
    assert "Java checks" in templates
    assert "Rust checks" in templates

    # Verify reviewer_implementation_hash covers .scm files.
    reviewer_implementation_hash.cache_clear()
    before = reviewer_implementation_hash()
    from pathlib import Path
    import sentinel.llm as llm_mod

    fake_pkg = tmp_path / "sentinel"
    fake_pkg.mkdir()
    (fake_pkg / "a.py").write_text("x = 1\n", encoding="utf-8")
    (fake_pkg / "q.scm").write_text("(identifier) @id\n", encoding="utf-8")
    monkeypatch.setattr(llm_mod, "__file__", str(fake_pkg / "llm.py"))
    reviewer_implementation_hash.cache_clear()
    h1 = reviewer_implementation_hash()
    (fake_pkg / "q.scm").write_text("(string) @str\n", encoding="utf-8")
    reviewer_implementation_hash.cache_clear()
    h2 = reviewer_implementation_hash()
    assert h1 != h2
    assert isinstance(before, str)
    # Silence unused Path import warning if any
    assert Path(fake_pkg).exists()


def test_tier_b_rules_c_cpp_csharp_ruby_php_positive_and_counterexamples():
    bad_c = (
        "void handle(char *dst, char *src, char *cmd) {\n"
        "  strcpy(dst, src);\n"
        "  system(cmd);\n"
        "  printf(cmd);\n"
        "}\n"
    )
    assert {"c.unsafe-buffer-func", "c.command-injection", "c.format-string"} <= {
        f.rule_id for f in _all_findings("src/net.c", bad_c)
    }
    safe_c = (
        "void handle(char *dst, const char *src, int n) {\n"
        "  snprintf(dst, n, \"%s\", src);\n"
        "  printf(\"%s\", src);\n"
        "}\n"
    )
    assert _all_findings("src/safe.c", safe_c) == []

    bad_cs = (
        "public class Svc {\n"
        "  public void Run(string u, SqlConnection conn) {\n"
        "    var cmd = new SqlCommand(\"SELECT * FROM t WHERE id=\" + u, conn);\n"
        "    System.Diagnostics.Process.Start(u);\n"
        "    var bf = new BinaryFormatter();\n"
        "  }\n"
        "}\n"
    )
    assert {"csharp.sql-injection", "csharp.command-injection", "csharp.unsafe-deserialization"} <= {
        f.rule_id for f in _all_findings("Services/Svc.cs", bad_cs)
    }

    bad_rb = (
        "def run(code, cmd, data)\n"
        "  eval(code)\n"
        "  system(\"ls #{cmd}\")\n"
        "  YAML.load(data)\n"
        "end\n"
    )
    assert {"ruby.dynamic-eval", "ruby.command-injection", "ruby.unsafe-deserialization"} <= {
        f.rule_id for f in _all_findings("app/run.rb", bad_rb)
    }
    safe_rb = (
        "def run(data)\n"
        "  system('echo ok')\n"
        "  YAML.safe_load(data)\n"
        "end\n"
    )
    assert _all_findings("app/safe.rb", safe_rb) == []

    bad_php = (
        "<?php\n"
        "function run($cmd, $code, $data) {\n"
        "  shell_exec($cmd);\n"
        "  eval($code);\n"
        "  unserialize($data);\n"
        "}\n"
    )
    assert {"php.command-injection", "php.dynamic-eval", "php.unsafe-deserialization"} <= {
        f.rule_id for f in _all_findings("api/run.php", bad_php)
    }
    safe_php = (
        "<?php\n"
        "function run($data) {\n"
        "  return unserialize($data, ['allowed_classes' => false]);\n"
        "}\n"
    )
    assert _all_findings("api/safe.php", safe_php) == []

    tier_b_tpl = select_rule_templates(
        ["src/net.c", "Services/Svc.cs", "app/run.rb", "api/run.php"],
        {TrustZone.PERIMETER},
    )
    assert "C/C++ checks" in tier_b_tpl
    assert "C# checks" in tier_b_tpl
    assert "Ruby checks" in tier_b_tpl
    assert "PHP checks" in tier_b_tpl
