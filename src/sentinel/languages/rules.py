"""Declarative Tree-sitter .scm rule catalog and structural match predicates."""

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import re
from typing import Callable, Optional

from tree_sitter import Node

from sentinel.state import FindingCategory, ProofStatus, Severity, TrustZone

_QUERIES_DIR = Path(__file__).parent / "queries"
_SQL_KEYWORD_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE)\b", re.IGNORECASE)
_GO_FORMAT_VERB_RE = re.compile(r"%[svqxXdfo]")
_GO_IGNORED_IO_CALL_RE = re.compile(
    r"\.(?:Close|Write|WriteString|Remove|RemoveAll|Exec|ExecContext|Flush|Unmarshal|Decode|Encode|Save|Set)\s*\("
)
_TS_LITERAL_TYPES = frozenset({"string", "number", "true", "false", "null", "undefined"})
_COMMENT_TYPES = frozenset({"comment", "line_comment", "block_comment"})
_GO_FUNC_BOUNDARIES = frozenset({"func_literal", "function_declaration", "method_declaration"})
_SHELL_NAMES = frozenset({"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "/bin/sh", "/bin/bash"})


@dataclass(frozen=True)
class DeclarativeRuleSpec:
    """Metadata and optional AST predicate binding a .scm query capture to a Finding."""

    rule_id: str
    languages: tuple[str, ...]
    query_path: str
    capture_name: str
    category: FindingCategory
    severity: Severity
    title: str
    explanation: str
    suggested_fix: str
    proof_status: ProofStatus = ProofStatus.STATIC_VERIFIED
    hypothesis: bool = False
    only_trust_zones: Optional[tuple[TrustZone, ...]] = None
    skip_trust_zones: tuple[TrustZone, ...] = ()
    predicate: Optional[Callable[[Node, bytes], bool]] = None


def _text(node: Node, raw: bytes) -> str:
    return raw[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _has_dynamic_interpolation(node: Node) -> bool:
    """Return True if subtree contains template substitution or binary concatenation."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in {"template_substitution", "binary_expression"}:
            return True
        stack.extend(cur.children)
    return False


def _has_sql_and_dynamic_expr(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None:
        return False
    arg_text = _text(args, raw)
    return bool(_SQL_KEYWORD_RE.search(arg_text)) and _has_dynamic_interpolation(args)


def _is_dynamic_exec_call(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None or not args.named_children:
        return False
    first = args.named_children[0]
    return _has_dynamic_interpolation(first)


def _is_non_literal_rhs(node: Node, raw: bytes) -> bool:
    rhs = node.child_by_field_name("right")
    if rhs is None:
        return False
    if rhs.type in _TS_LITERAL_TYPES:
        return False
    if rhs.type == "template_string":
        return any(c.type == "template_substitution" for c in rhs.children)
    return True


def _is_non_null_loose_equality(node: Node, raw: bytes) -> bool:
    lhs = node.child_by_field_name("left")
    rhs = node.child_by_field_name("right")
    if lhs is None or rhs is None:
        return False
    nullish = {"null", "undefined"}
    return _text(lhs, raw).strip() not in nullish and _text(rhs, raw).strip() not in nullish


def _has_empty_catch_body(node: Node, raw: bytes) -> bool:
    body = node.child_by_field_name("body")
    if body is None:
        return False
    statements = [c for c in body.named_children if c.type not in _COMMENT_TYPES]
    return len(statements) == 0


def _is_go_shell_command(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None:
        return False
    items = list(args.named_children)
    # Handle CommandContext(ctx, shell, "-c", cmd) as well as Command(shell, "-c", cmd)
    if items and _text(items[0], raw).strip().strip('"').lower() not in _SHELL_NAMES and len(items) >= 4:
        items = items[1:]
    if len(items) < 3:
        return False
    shell_arg = _text(items[0], raw).strip().strip('"').lower()
    flag_arg = _text(items[1], raw).strip().strip('"')
    cmd_arg = items[2]
    return shell_arg in _SHELL_NAMES and flag_arg in {"-c", "/c"} and cmd_arg.type != "interpreted_string_literal"


def _is_go_sql_sprintf(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None or len(args.named_children) < 2:
        return False
    # fmt.Fprintf takes writer as arg 0, format string as arg 1; fmt.Sprintf takes format string as arg 0.
    for cand in args.named_children[:2]:
        txt = _text(cand, raw)
        if _SQL_KEYWORD_RE.search(txt) and _GO_FORMAT_VERB_RE.search(txt):
            return True
    return False


def _is_inside_go_loop(node: Node, raw: bytes) -> bool:
    cur = node.parent
    while cur is not None:
        if cur.type in _GO_FUNC_BOUNDARIES:
            return False
        if cur.type == "for_statement":
            return True
        cur = cur.parent
    return False


def _is_go_ignored_error(node: Node, raw: bytes) -> bool:
    lhs = node.child_by_field_name("left")
    rhs = node.child_by_field_name("right")
    if lhs is None or rhs is None:
        return False
    lhs_parts = [part.strip() for part in _text(lhs, raw).split(",")]
    if "_" not in lhs_parts:
        return False
    rhs_txt = _text(rhs, raw).strip()
    if rhs_txt == "err" or rhs_txt.endswith("Err"):
        return True
    if len(lhs_parts) >= 2 and lhs_parts[-1] == "_" and "(" in rhs_txt:
        return True
    return bool(_GO_IGNORED_IO_CALL_RE.search(rhs_txt))


def _is_rust_shell_command(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None:
        return False
    shell_txt = _text(args, raw).strip("() \t\n\"'").lower()
    if shell_txt not in _SHELL_NAMES:
        return False
    # Inspect the enclosing chained call expression for `.arg("-c")` and a dynamic argument.
    cur = node
    while cur.parent is not None and cur.parent.type in {"field_expression", "call_expression"}:
        cur = cur.parent
    chain_text = _text(cur, raw)
    return '"-c"' in chain_text or "' -c '" in chain_text


def _is_rust_sql_format(node: Node, raw: bytes) -> bool:
    txt = _text(node, raw)
    return bool(_SQL_KEYWORD_RE.search(txt)) and ("{" in txt)


def _contains_node_type(node: Node, types: frozenset[str]) -> bool:
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in types:
            return True
        stack.extend(cur.children)
    return False


def _is_c_dynamic_first_arg(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None or not args.named_children:
        return False
    return args.named_children[0].type != "string_literal"


def _is_c_format_string_vuln(node: Node, raw: bytes) -> bool:
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None:
        return False
    fn_name = _text(fn, raw).strip()
    idx = 2 if fn_name == "snprintf" else (1 if fn_name == "fprintf" else 0)
    if len(args.named_children) <= idx:
        return False
    return args.named_children[idx].type != "string_literal"


def _is_csharp_sql_concat(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None or not args.named_children:
        return False
    first = args.named_children[0]
    txt = _text(first, raw)
    return bool(_SQL_KEYWORD_RE.search(txt)) and _contains_node_type(
        first, frozenset({"binary_expression", "interpolated_string_expression"})
    )


def _is_csharp_process_start(node: Node, raw: bytes) -> bool:
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None or not args.named_children:
        return False
    if "Process.Start" not in _text(fn, raw):
        return False
    return not _contains_node_type(args.named_children[0], frozenset({"string_literal"})) or _contains_node_type(
        args.named_children[0], frozenset({"binary_expression", "interpolated_string_expression", "identifier"})
    )


def _is_ruby_dynamic_arg(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None or not args.named_children:
        return False
    first = args.named_children[0]
    if first.type == "string":
        return _contains_node_type(first, frozenset({"interpolation"}))
    return True


def _is_php_dynamic_arg(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None or not args.named_children:
        return False
    first = args.named_children[0]
    return _contains_node_type(first, frozenset({"variable_name", "binary_expression", "encapsed_string", "function_call_expression"}))


def _is_php_unsafe_unserialize(node: Node, raw: bytes) -> bool:
    args = node.child_by_field_name("arguments")
    if args is None or not args.named_children:
        return False
    txt = _text(args, raw).lower().replace(" ", "")
    return not ("'allowed_classes'=>false" in txt or '"allowed_classes"=>false' in txt)


RULE_CATALOG: tuple[DeclarativeRuleSpec, ...] = (
    # TypeScript / JavaScript / TSX
    DeclarativeRuleSpec(
        rule_id="ts.dynamic-eval",
        languages=("typescript", "tsx", "javascript"),
        query_path="typescript/eval.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Arbitrary Code Execution Risk (eval / new Function)",
        explanation="Dynamic evaluation compiles and executes strings as JavaScript/TypeScript code at runtime.",
        suggested_fix="Avoid eval() and new Function(); replace with structured data parsing or static dispatch.",
    ),
    DeclarativeRuleSpec(
        rule_id="ts.command-injection",
        languages=("typescript", "tsx", "javascript"),
        query_path="typescript/exec_injection.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Vector (exec)",
        explanation="Shell command string is constructed via template interpolation or concatenation and passed to exec/execSync.",
        suggested_fix="Use execFile/spawn with an explicit argument array and shell=false.",
        predicate=_is_dynamic_exec_call,
    ),
    DeclarativeRuleSpec(
        rule_id="ts.xss-sink",
        languages=("typescript", "tsx", "javascript"),
        query_path="typescript/xss_sink.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="DOM XSS Sink Assignment (innerHTML / outerHTML)",
        explanation="Assigning dynamic content to innerHTML/outerHTML can execute injected scripts.",
        suggested_fix="Use textContent or sanitize HTML with a strict allowlist sanitizer before insertion.",
        predicate=_is_non_literal_rhs,
    ),
    DeclarativeRuleSpec(
        rule_id="ts.xss-sink",
        languages=("tsx", "javascript"),
        query_path="typescript/xss_jsx.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="React XSS Sink (dangerouslySetInnerHTML)",
        explanation="dangerouslySetInnerHTML bypasses React's built-in XSS escaping.",
        suggested_fix="Render structured JSX elements or sanitize HTML explicitly with DOMPurify.",
    ),
    DeclarativeRuleSpec(
        rule_id="ts.sql-injection",
        languages=("typescript", "tsx", "javascript"),
        query_path="typescript/sql_template.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="SQL Injection via Template/String Concatenation",
        explanation="SQL statement is assembled with string interpolation or '+' concatenation instead of bind parameters.",
        suggested_fix="Use parameterized queries or prepared statement placeholders.",
        predicate=_has_sql_and_dynamic_expr,
    ),
    DeclarativeRuleSpec(
        rule_id="ts.loose-equality",
        languages=("typescript", "tsx", "javascript"),
        query_path="typescript/loose_equality.scm",
        capture_name="match",
        category=FindingCategory.LOGIC,
        severity=Severity.LOW,
        title="Loose Equality Comparison (== / !=)",
        explanation="Loose equality performs implicit type coercion which can mask type mismatches.",
        suggested_fix="Use strict equality ('===' / '!==') unless intentional nullish coercion is required.",
        proof_status=ProofStatus.UNTESTED,
        hypothesis=True,
        predicate=_is_non_null_loose_equality,
    ),
    DeclarativeRuleSpec(
        rule_id="anti-bloat.empty-catch",
        languages=("typescript", "tsx", "javascript"),
        query_path="typescript/empty_catch.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.HIGH,
        title="Silent Error Swallowing (Empty Catch Block)",
        explanation="Catching an error with an empty catch block silently suppresses failures and violates Fail-Fast.",
        suggested_fix="Handle, log with context, or rethrow the error instead of silently swallowing it.",
        predicate=_has_empty_catch_body,
    ),
    # Go
    DeclarativeRuleSpec(
        rule_id="go.command-injection",
        languages=("go",),
        query_path="go/exec_shell.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Vector (exec.Command shell)",
        explanation="Invoking a shell via exec.Command(\"sh\", \"-c\", ...) with a dynamic argument enables command injection.",
        suggested_fix="Invoke the target binary directly with discrete argument strings instead of a shell wrapper.",
        predicate=_is_go_shell_command,
    ),
    DeclarativeRuleSpec(
        rule_id="go.sql-injection",
        languages=("go",),
        query_path="go/sql_sprintf.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="SQL Injection via fmt.Sprintf",
        explanation="SQL query is formatted with fmt.Sprintf/Fprintf instead of database/sql parameterized placeholders.",
        suggested_fix="Pass query arguments via db.Query/Exec bind placeholders ($1, ?).",
        predicate=_is_go_sql_sprintf,
    ),
    DeclarativeRuleSpec(
        rule_id="go.defer-in-loop",
        languages=("go",),
        query_path="go/defer_in_loop.scm",
        capture_name="match",
        category=FindingCategory.LOGIC,
        severity=Severity.HIGH,
        title="Deferred Call Inside Loop",
        explanation="Defer statements execute when the enclosing function returns, not at loop iteration end, risking resource/lock exhaustion.",
        suggested_fix="Extract the loop body into a helper function or close resources explicitly per iteration.",
        proof_status=ProofStatus.UNTESTED,
        hypothesis=True,
        predicate=_is_inside_go_loop,
    ),
    DeclarativeRuleSpec(
        rule_id="go.goroutine-loop-capture",
        languages=("go",),
        query_path="go/goroutine_loop_var.scm",
        capture_name="match",
        category=FindingCategory.LOGIC,
        severity=Severity.HIGH,
        title="Goroutine Closure Launched Inside Loop",
        explanation="Launching a goroutine closure inside a loop may capture shared state or loop variables concurrently across iterations.",
        suggested_fix="Pass loop values explicitly as goroutine function parameters and verify synchronization.",
        proof_status=ProofStatus.UNTESTED,
        hypothesis=True,
        predicate=_is_inside_go_loop,
    ),
    DeclarativeRuleSpec(
        rule_id="go.ignored-error",
        languages=("go",),
        query_path="go/ignored_error.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.HIGH,
        title="Ignored Go Error Return Value",
        explanation="Assigning an error or I/O return value to '_' silently discards failures and violates Fail-Fast.",
        suggested_fix="Check and propagate or explicitly handle the returned error.",
        predicate=_is_go_ignored_error,
    ),
    # Java
    DeclarativeRuleSpec(
        rule_id="java.sql-injection",
        languages=("java",),
        query_path="java/sql_concat.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="SQL Injection via Statement String Concatenation",
        explanation="SQL query passed to Statement.execute* is built using '+' string concatenation.",
        suggested_fix="Use PreparedStatement with '?' bind parameters.",
        predicate=_has_sql_and_dynamic_expr,
    ),
    DeclarativeRuleSpec(
        rule_id="java.command-injection",
        languages=("java",),
        query_path="java/runtime_exec.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Execution Risk (Runtime.getRuntime().exec)",
        explanation="Runtime.getRuntime().exec() can execute arbitrary OS commands if arguments are influenced by untrusted input.",
        suggested_fix="Use ProcessBuilder with fixed command/argument lists and strict input allowlisting.",
    ),
    DeclarativeRuleSpec(
        rule_id="anti-bloat.empty-catch",
        languages=("java",),
        query_path="java/empty_catch.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.HIGH,
        title="Silent Error Swallowing (Empty Catch Block)",
        explanation="An empty catch block silently suppresses exceptions and violates the Fail-Fast Principle.",
        suggested_fix="Handle the specific exception, log context, or wrap and rethrow it.",
        predicate=_has_empty_catch_body,
    ),
    DeclarativeRuleSpec(
        rule_id="java.unsafe-deserialization",
        languages=("java",),
        query_path="java/unsafe_deserialization.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Unsafe Java Deserialization (readObject)",
        explanation="ObjectInputStream.readObject() can trigger gadget-chain RCE if deserializing untrusted streams without an ObjectInputFilter.",
        suggested_fix="Avoid Java serialization for untrusted data or configure a strict ObjectInputFilter.",
        proof_status=ProofStatus.UNTESTED,
        hypothesis=True,
    ),
    # Rust
    DeclarativeRuleSpec(
        rule_id="rust.unsafe-block",
        languages=("rust",),
        query_path="rust/unsafe_block.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.MEDIUM,
        title="Unsafe Rust Block Requires Invariant Audit",
        explanation="unsafe blocks bypass Rust's memory safety guarantees and require documented safety invariants.",
        suggested_fix="Encapsulate unsafe operations minimally with explicit // SAFETY: invariants, or use safe abstractions.",
        proof_status=ProofStatus.UNTESTED,
        hypothesis=True,
    ),
    DeclarativeRuleSpec(
        rule_id="rust.perimeter-unwrap",
        languages=("rust",),
        query_path="rust/perimeter_unwrap.scm",
        capture_name="match",
        category=FindingCategory.LOGIC,
        severity=Severity.MEDIUM,
        title="Unchecked .unwrap()/.expect() in PERIMETER Handler",
        explanation="Calling .unwrap() or .expect() on a perimeter input path can panic the worker/handler on malformed input.",
        suggested_fix="Propagate errors via '?' or return an explicit boundary error response.",
        proof_status=ProofStatus.UNTESTED,
        hypothesis=True,
        only_trust_zones=(TrustZone.PERIMETER,),
    ),
    DeclarativeRuleSpec(
        rule_id="rust.command-injection",
        languages=("rust",),
        query_path="rust/command_shell.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Risk (std::process::Command shell)",
        explanation="Invoking a system shell via Command::new(\"sh\") with '-c' risks command injection if arguments include untrusted input.",
        suggested_fix="Execute the target program directly with Command::new(program).arg(...) without a shell wrapper.",
        predicate=_is_rust_shell_command,
    ),
    DeclarativeRuleSpec(
        rule_id="rust.sql-injection",
        languages=("rust",),
        query_path="rust/sql_format.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="SQL Injection via format! Interpolation",
        explanation="SQL query assembled via format!(...) risks SQL injection instead of bound query parameters.",
        suggested_fix="Use parameterized SQL bindings provided by sqlx/diesel/tokio-postgres.",
        predicate=_is_rust_sql_format,
    ),
    # C# & PHP universal empty catch
    DeclarativeRuleSpec(
        rule_id="anti-bloat.empty-catch",
        languages=("csharp",),
        query_path="csharp/empty_catch.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.HIGH,
        title="Silent Error Swallowing (Empty Catch Block)",
        explanation="An empty catch block silently suppresses exceptions and violates the Fail-Fast Principle.",
        suggested_fix="Handle the specific exception, log context, or rethrow it.",
        predicate=_has_empty_catch_body,
    ),
    DeclarativeRuleSpec(
        rule_id="anti-bloat.empty-catch",
        languages=("php",),
        query_path="php/empty_catch.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.HIGH,
        title="Silent Error Swallowing (Empty Catch Block)",
        explanation="An empty catch block silently suppresses exceptions and violates the Fail-Fast Principle.",
        suggested_fix="Handle the specific exception, log context, or rethrow it.",
        predicate=_has_empty_catch_body,
    ),
    # Tier B: C / C++
    DeclarativeRuleSpec(
        rule_id="c.unsafe-buffer-func",
        languages=("c", "cpp"),
        query_path="c/unsafe_c_func.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Unsafe Unbounded C String/Buffer Function",
        explanation="Functions like gets/strcpy/strcat/sprintf do not enforce destination buffer bounds and risk stack/heap buffer overflow.",
        suggested_fix="Replace with bounded alternatives (fgets, snprintf, strlcpy/memcpy with explicit bounds).",
    ),
    DeclarativeRuleSpec(
        rule_id="c.command-injection",
        languages=("c", "cpp"),
        query_path="c/system_call.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Risk (system / popen)",
        explanation="Passing a non-literal command string to system()/popen() invokes a shell and enables command injection.",
        suggested_fix="Use execve/posix_spawn with explicit argument arrays instead of shell invocation.",
        predicate=_is_c_dynamic_first_arg,
    ),
    DeclarativeRuleSpec(
        rule_id="c.format-string",
        languages=("c", "cpp"),
        query_path="c/format_string.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Uncontrolled Format String Argument",
        explanation="Passing a non-literal format string to printf-family functions risks format-string memory read/write vulnerabilities.",
        suggested_fix="Always pass a compile-time constant format string (e.g. printf(\"%s\", msg)).",
        proof_status=ProofStatus.UNTESTED,
        hypothesis=True,
        predicate=_is_c_format_string_vuln,
    ),
    # Tier B: C#
    DeclarativeRuleSpec(
        rule_id="csharp.sql-injection",
        languages=("csharp",),
        query_path="csharp/sql_concat.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="SQL Injection via String Concatenation/Interpolation",
        explanation="SqlCommand or raw EF SQL method receives concatenated or interpolated SQL instead of SqlParameter bindings.",
        suggested_fix="Use parameterized SqlCommand.Parameters or FormattableString ExecuteSqlInterpolated.",
        predicate=_is_csharp_sql_concat,
    ),
    DeclarativeRuleSpec(
        rule_id="csharp.command-injection",
        languages=("csharp",),
        query_path="csharp/process_start.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Risk (Process.Start)",
        explanation="Invoking Process.Start with dynamic arguments or shell execution can execute arbitrary commands.",
        suggested_fix="Validate inputs strictly, set UseShellExecute = false, and pass discrete ArgumentList entries.",
        predicate=_is_csharp_process_start,
    ),
    DeclarativeRuleSpec(
        rule_id="csharp.unsafe-deserialization",
        languages=("csharp",),
        query_path="csharp/binary_formatter.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Unsafe Deserialization (BinaryFormatter)",
        explanation="BinaryFormatter is insecure on untrusted input and can lead to remote code execution.",
        suggested_fix="Migrate to System.Text.Json or a schema-validated serializer.",
    ),
    # Tier B: Ruby
    DeclarativeRuleSpec(
        rule_id="ruby.dynamic-eval",
        languages=("ruby",),
        query_path="ruby/eval_call.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Arbitrary Code Execution Risk (Ruby eval)",
        explanation="Calling eval/instance_eval/class_eval with dynamic strings executes arbitrary Ruby code.",
        suggested_fix="Replace dynamic eval with explicit method dispatch or static hash lookup.",
        predicate=_is_ruby_dynamic_arg,
    ),
    DeclarativeRuleSpec(
        rule_id="ruby.command-injection",
        languages=("ruby",),
        query_path="ruby/command_exec.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Risk (system / exec)",
        explanation="Passing interpolated or dynamic strings to system/exec invokes a shell and enables command injection.",
        suggested_fix="Pass command and arguments as separate array elements: system('cmd', arg).",
        predicate=_is_ruby_dynamic_arg,
    ),
    DeclarativeRuleSpec(
        rule_id="ruby.unsafe-deserialization",
        languages=("ruby",),
        query_path="ruby/unsafe_deserialization.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Unsafe Deserialization (Marshal.load / YAML.load)",
        explanation="Marshal.load and legacy YAML.load can instantiate arbitrary classes and execute code on untrusted payloads.",
        suggested_fix="Use JSON.parse or YAML.safe_load with permitted_classes.",
    ),
    # Tier B: PHP
    DeclarativeRuleSpec(
        rule_id="php.command-injection",
        languages=("php",),
        query_path="php/command_exec.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Risk (PHP shell execution)",
        explanation="Passing dynamic variables to exec/shell_exec/system/passthru enables OS command injection.",
        suggested_fix="Avoid shell wrappers or strictly escape with escapeshellarg() and allowlists.",
        predicate=_is_php_dynamic_arg,
    ),
    DeclarativeRuleSpec(
        rule_id="php.dynamic-eval",
        languages=("php",),
        query_path="php/eval_call.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Arbitrary Code Execution Risk (PHP eval)",
        explanation="eval() executes arbitrary PHP code from strings.",
        suggested_fix="Eliminate eval() and use structured data or explicit dispatch.",
        predicate=_is_php_dynamic_arg,
    ),
    DeclarativeRuleSpec(
        rule_id="php.unsafe-deserialization",
        languages=("php",),
        query_path="php/unserialize.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Unsafe Deserialization (unserialize)",
        explanation="unserialize() without ['allowed_classes' => false] can trigger PHP object injection gadget chains.",
        suggested_fix="Use json_decode() or pass ['allowed_classes' => false].",
        predicate=_is_php_unsafe_unserialize,
    ),
)


@lru_cache(maxsize=64)
def load_query_source(query_path: str) -> str:
    """Load and cache a declarative Tree-sitter .scm query string."""
    return (_QUERIES_DIR / query_path).read_text(encoding="utf-8")


def rules_for_language(
    language: str,
    categories: Optional[set[FindingCategory]] = None,
) -> list[DeclarativeRuleSpec]:
    """Return declarative rules registered for a language, optionally filtered by category."""
    return [
        rule
        for rule in RULE_CATALOG
        if language in rule.languages and (categories is None or rule.category in categories)
    ]
