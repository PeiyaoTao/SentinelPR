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


def _is_kotlin_dynamic_exec(node: Node, raw: bytes) -> bool:
    txt = _text(node, raw)
    if "Runtime" not in txt and "ProcessBuilder" not in txt:
        return False
    if _contains_node_type(node, frozenset({"simple_identifier", "additive_expression", "string_literal"})):
        return "Runtime.getRuntime" in txt or "ProcessBuilder" in txt
    return False


def _is_kotlin_sql_concat(node: Node, raw: bytes) -> bool:
    txt = _text(node, raw)
    return bool(_SQL_KEYWORD_RE.search(txt)) and (
        _contains_node_type(node, frozenset({"additive_expression", "interpolated_expression", "interpolated_identifier"}))
    )


def _is_empty_kotlin_catch(node: Node, raw: bytes) -> bool:
    return not any(child.type == "statements" and child.named_child_count > 0 for child in node.named_children)


def _is_scala_dynamic_exec(node: Node, raw: bytes) -> bool:
    txt = _text(node, raw)
    return "Runtime" in txt or "getRuntime" in txt


def _is_scala_sql_concat(node: Node, raw: bytes) -> bool:
    txt = _text(node, raw)
    return bool(_SQL_KEYWORD_RE.search(txt)) and (
        _contains_node_type(node, frozenset({"infix_expression", "interpolated_string_expression"}))
    )


def _is_empty_scala_catch(node: Node, raw: bytes) -> bool:
    for case_block in node.named_children:
        for case_clause in case_block.named_children:
            if case_clause.type == "case_clause" and case_clause.child_by_field_name("body") is None:
                return True
    return False


def _enclosing_statement_text(node: Node, raw: bytes) -> str:
    cur: Optional[Node] = node
    while cur is not None and cur.type not in {"expression_statement", "statement", "function_body", "program"}:
        if cur.parent is None:
            break
        cur = cur.parent
    return _text(cur, raw) if cur is not None else _text(node, raw)


def _is_dart_process_exec(node: Node, raw: bytes) -> bool:
    stmt_txt = _enclosing_statement_text(node, raw)
    return "Process." in stmt_txt


def _is_dart_sql_concat(node: Node, raw: bytes) -> bool:
    stmt_txt = _enclosing_statement_text(node, raw)
    return bool(_SQL_KEYWORD_RE.search(stmt_txt)) and ("$" in stmt_txt or "+" in stmt_txt)


def _is_empty_dart_catch(node: Node, raw: bytes) -> bool:
    blocks = [c for c in node.named_children if c.type == "block"]
    if len(blocks) < 2:
        return False
    catch_block = blocks[-1]
    statements = [c for c in catch_block.named_children if c.type not in _COMMENT_TYPES]
    return len(statements) == 0


def _is_zig_empty_catch(node: Node, raw: bytes) -> bool:
    txt = _text(node, raw)
    if "catch" not in txt:
        return False
    rhs = node.child_by_field_name("right")
    if rhs is None or rhs.type != "Block":
        return False
    statements = [c for c in rhs.named_children if c.type not in _COMMENT_TYPES]
    return len(statements) == 0


def _is_sql_delete_without_where(node: Node, raw: bytes) -> bool:
    return not _contains_node_type(node, frozenset({"where"})) and "WHERE" not in _text(node, raw).upper()


def _is_hcl_wildcard_iam(node: Node, raw: bytes) -> bool:
    txt = _text(node, raw)
    return '"*"' in txt or "Action: *" in txt or '"*:*"' in txt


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
    # Kotlin
    DeclarativeRuleSpec(
        rule_id="kotlin.command-injection",
        languages=("kotlin",),
        query_path="kotlin/command_exec.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Risk (Kotlin Runtime.exec / ProcessBuilder)",
        explanation="Executing OS commands via Runtime.exec or ProcessBuilder with dynamic arguments risks command injection.",
        suggested_fix="Pass fixed executable paths and validated argument lists instead of dynamic command strings.",
        predicate=_is_kotlin_dynamic_exec,
    ),
    DeclarativeRuleSpec(
        rule_id="kotlin.sql-injection",
        languages=("kotlin",),
        query_path="kotlin/sql_concat.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="SQL Injection Risk (Kotlin query concatenation)",
        explanation="Constructing raw SQL strings with concatenation or templates allows attacker-controlled query injection.",
        suggested_fix="Use parameterized queries or prepared statement bind arguments.",
        predicate=_is_kotlin_sql_concat,
    ),
    DeclarativeRuleSpec(
        rule_id="kotlin.empty-catch",
        languages=("kotlin",),
        query_path="kotlin/empty_catch.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.MEDIUM,
        title="Silent Exception Swallowing (Empty catch)",
        explanation="Empty catch blocks suppress failures and violate fail-fast invariants.",
        suggested_fix="Propagate the exception, handle explicitly, or log structured error context.",
        skip_trust_zones=(TrustZone.PERIMETER,),
        predicate=_is_empty_kotlin_catch,
    ),
    # Swift
    DeclarativeRuleSpec(
        rule_id="swift.command-injection",
        languages=("swift",),
        query_path="swift/command_exec.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="OS Process Execution Risk (Swift Process / NSTask)",
        explanation="Spawning subprocesses via Foundation Process requires strict executable and argument allowlists.",
        suggested_fix="Validate binary paths and pass fixed argument arrays without shell invocation.",
    ),
    DeclarativeRuleSpec(
        rule_id="swift.force-try",
        languages=("swift",),
        query_path="swift/force_try.scm",
        capture_name="match",
        category=FindingCategory.LOGIC,
        severity=Severity.HIGH,
        title="Unhandled Force-Try Crash Risk (try!)",
        explanation="try! terminates the process immediately with a fatal trap if the called operation throws.",
        suggested_fix="Use do { try ... } catch or propagate throws.",
    ),
    DeclarativeRuleSpec(
        rule_id="swift.unsafe-pointer",
        languages=("swift",),
        query_path="swift/unsafe_pointer.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.MEDIUM,
        title="Unsafe Pointer Rebinding / BitCast",
        explanation="Unsafe pointer rebinding and unsafeBitCast bypass Swift type and bounds safety guarantees.",
        suggested_fix="Audit alignment/lifetime invariants or replace with safe typed decoding.",
    ),
    # Scala
    DeclarativeRuleSpec(
        rule_id="scala.command-injection",
        languages=("scala",),
        query_path="scala/command_exec.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Risk (Scala Runtime.exec)",
        explanation="Passing dynamic strings to Runtime.getRuntime.exec enables OS command injection.",
        suggested_fix="Pass fixed ProcessBuilder argument sequences and validate inputs.",
        predicate=_is_scala_dynamic_exec,
    ),
    DeclarativeRuleSpec(
        rule_id="scala.sql-injection",
        languages=("scala",),
        query_path="scala/sql_concat.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="SQL Injection Risk (Scala SQL concatenation)",
        explanation="String interpolation or concatenation inside JDBC execute/prepareStatement enables SQL injection.",
        suggested_fix="Use PreparedStatement placeholders or Doobie/Slick/Anorm parameterized interpolators.",
        predicate=_is_scala_sql_concat,
    ),
    DeclarativeRuleSpec(
        rule_id="scala.empty-catch",
        languages=("scala",),
        query_path="scala/empty_catch.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.MEDIUM,
        title="Silent Exception Swallowing (Empty catch case)",
        explanation="Empty catch case clauses discard failures silently.",
        suggested_fix="Handle, rethrow, or convert to an explicit domain failure type.",
        skip_trust_zones=(TrustZone.PERIMETER,),
        predicate=_is_empty_scala_catch,
    ),
    # Dart
    DeclarativeRuleSpec(
        rule_id="dart.command-injection",
        languages=("dart",),
        query_path="dart/command_exec.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Command Execution Risk (Dart Process.run / start)",
        explanation="Executing external processes via dart:io Process requires strict command and argument validation.",
        suggested_fix="Pass fixed executables, keep runInShell=false, and validate all arguments.",
        predicate=_is_dart_process_exec,
    ),
    DeclarativeRuleSpec(
        rule_id="dart.sql-injection",
        languages=("dart",),
        query_path="dart/sql_concat.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="SQL Injection Risk (Dart interpolated SQL)",
        explanation="Interpolating or concatenating variables into rawQuery/execute strings risks SQL injection.",
        suggested_fix="Pass positional placeholders (?) and a separate arguments list.",
        predicate=_is_dart_sql_concat,
    ),
    DeclarativeRuleSpec(
        rule_id="dart.empty-catch",
        languages=("dart",),
        query_path="dart/empty_catch.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.MEDIUM,
        title="Silent Exception Swallowing (Empty catch)",
        explanation="Empty catch blocks suppress errors silently.",
        suggested_fix="Rethrow or handle errors explicitly.",
        skip_trust_zones=(TrustZone.PERIMETER,),
        predicate=_is_empty_dart_catch,
    ),
    # Elixir
    DeclarativeRuleSpec(
        rule_id="elixir.command-injection",
        languages=("elixir",),
        query_path="elixir/command_exec.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="OS Command Execution (System.cmd)",
        explanation="System.cmd invokes external OS commands; passing unvalidated shell commands risks injection.",
        suggested_fix="Avoid shell wrappers (`sh -c`) and validate command arguments against allowlists.",
    ),
    DeclarativeRuleSpec(
        rule_id="elixir.code-eval",
        languages=("elixir",),
        query_path="elixir/code_eval.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Arbitrary Code Evaluation (Code.eval_string)",
        explanation="Code.eval_string/eval_quoted executes arbitrary Elixir code and compromises host integrity on untrusted inputs.",
        suggested_fix="Replace dynamic evaluation with explicit pattern matching or structured config.",
    ),
    DeclarativeRuleSpec(
        rule_id="elixir.unsafe-deserialization",
        languages=("elixir",),
        query_path="elixir/unsafe_deserialization.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Unsafe Binary Deserialization (:erlang.binary_to_term)",
        explanation=":erlang.binary_to_term without [:safe] can exhaust atom tables or execute arbitrary function terms.",
        suggested_fix="Use Jason/JSON or pass [:safe] for strictly trusted internal terms.",
    ),
    # Zig
    DeclarativeRuleSpec(
        rule_id="zig.empty-catch",
        languages=("zig",),
        query_path="zig/empty_catch.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.MEDIUM,
        title="Silent Error Swallowing (catch {})",
        explanation="Using `catch {}` ignores Zig error unions silently and violates fail-fast guarantees.",
        suggested_fix="Propagate the error via `try` or handle it inside the catch block.",
        predicate=_is_zig_empty_catch,
    ),
    DeclarativeRuleSpec(
        rule_id="zig.cimport-boundary",
        languages=("zig",),
        query_path="zig/unsafe_cimport.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.LOW,
        title="C FFI Boundary (@cImport)",
        explanation="@cImport introduces raw C ABI headers where Zig slice bounds and safety checks do not apply.",
        suggested_fix="Wrap C ABI calls in bounded Zig helper types at INTER_MODULE boundaries.",
        hypothesis=True,
        proof_status=ProofStatus.UNTESTED,
    ),
    # Lua
    DeclarativeRuleSpec(
        rule_id="lua.os-execute",
        languages=("lua",),
        query_path="lua/os_execute.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Execution Risk (Lua os.execute)",
        explanation="os.execute passes strings directly to the system shell, creating OS command injection risk.",
        suggested_fix="Avoid shell execution or validate/quote parameters strictly.",
    ),
    DeclarativeRuleSpec(
        rule_id="lua.io-popen",
        languages=("lua",),
        query_path="lua/io_popen.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Command Injection Risk (Lua io.popen)",
        explanation="io.popen runs commands through /bin/sh and is unsafe on untrusted inputs.",
        suggested_fix="Avoid io.popen or strictly restrict command construction.",
    ),
    DeclarativeRuleSpec(
        rule_id="lua.dynamic-load",
        languages=("lua",),
        query_path="lua/load_eval.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Dynamic Code Loading (Lua load/loadstring)",
        explanation="Loading and executing dynamic Lua chunks from strings allows arbitrary code execution.",
        suggested_fix="Use structured configuration (JSON) or explicit dispatch tables instead of load().",
    ),
    # Bash / Shell
    DeclarativeRuleSpec(
        rule_id="bash.dynamic-eval",
        languages=("bash",),
        query_path="bash/eval_exec.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Shell Injection Risk (bash eval)",
        explanation="eval re-parses arbitrary shell tokens, enabling command injection via variables or filenames.",
        suggested_fix="Use arrays (`\"${cmd[@]}\"`) or case/function dispatch without eval.",
    ),
    DeclarativeRuleSpec(
        rule_id="bash.curl-pipe-shell",
        languages=("bash",),
        query_path="bash/curl_pipe_sh.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Unverified Remote Script Execution (curl/wget | sh)",
        explanation="Piping remote downloads straight into sh/bash skips checksum verification and risks MITM/tampering.",
        suggested_fix="Download, verify SHA-256 checksum or signature, then execute.",
    ),
    # Vue & Svelte templates
    DeclarativeRuleSpec(
        rule_id="vue.v-html-xss",
        languages=("vue",),
        query_path="vue/v_html_xss.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Potential DOM XSS via Vue v-html",
        explanation="v-html renders unescaped raw HTML into the DOM and exposes XSS if fed untrusted data.",
        suggested_fix="Use text interpolation (`{{ value }}`) or sanitize with DOMPurify first.",
    ),
    DeclarativeRuleSpec(
        rule_id="svelte.raw-html-xss",
        languages=("svelte",),
        query_path="svelte/raw_html_xss.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Potential DOM XSS via Svelte {@html}",
        explanation="{@html} injects raw HTML without escaping and risks XSS if inputs are untrusted.",
        suggested_fix="Render text nodes or sanitize HTML with DOMPurify before {@html}.",
    ),
    # SQL
    DeclarativeRuleSpec(
        rule_id="sql.delete-without-where",
        languages=("sql",),
        query_path="sql/delete_without_where.scm",
        capture_name="match",
        category=FindingCategory.LOGIC,
        severity=Severity.HIGH,
        title="Unqualified DELETE Without WHERE Clause",
        explanation="Executing DELETE without a WHERE filter deletes every row in the target table.",
        suggested_fix="Add an explicit WHERE predicate or use TRUNCATE deliberately with safeguards.",
        predicate=_is_sql_delete_without_where,
    ),
    DeclarativeRuleSpec(
        rule_id="sql.select-star",
        languages=("sql",),
        query_path="sql/select_star.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.LOW,
        title="Broad SELECT * Column Projection",
        explanation="SELECT * couples callers to physical table layout and risks leaking unintended columns.",
        suggested_fix="Enumerate required columns explicitly in SELECT.",
    ),
    # HCL / Terraform
    DeclarativeRuleSpec(
        rule_id="hcl.public-cidr-ingress",
        languages=("hcl",),
        query_path="hcl/public_cidr.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Overly Permissive CIDR (0.0.0.0/0)",
        explanation="Allowing 0.0.0.0/0 in security group or firewall CIDR blocks exposes network surfaces publicly.",
        suggested_fix="Restrict cidr_blocks to approved VPC CIDRs or explicit load balancer security groups.",
    ),
    DeclarativeRuleSpec(
        rule_id="hcl.public-storage-acl",
        languages=("hcl",),
        query_path="hcl/public_acl.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Public Storage Bucket ACL",
        explanation="Setting bucket ACL to public-read or public-read-write exposes storage objects to the internet.",
        suggested_fix="Set acl = 'private' and enforce Block Public Access policies.",
    ),
    DeclarativeRuleSpec(
        rule_id="hcl.wildcard-iam-policy",
        languages=("hcl",),
        query_path="hcl/wildcard_iam.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Wildcard IAM Permissions",
        explanation="Granting wildcard (*) IAM actions violates least privilege.",
        suggested_fix="Scope IAM policy actions to specific least-privilege operations.",
        predicate=_is_hcl_wildcard_iam,
    ),
    # Dockerfile
    DeclarativeRuleSpec(
        rule_id="dockerfile.curl-pipe-shell",
        languages=("dockerfile",),
        query_path="dockerfile/curl_pipe_sh.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Unverified Remote Script Execution in Dockerfile RUN",
        explanation="Piping curl/wget output straight into sh/bash inside image builds risks supply-chain tampering.",
        suggested_fix="Verify file checksums (sha256sum) before executing downloaded scripts.",
    ),
    DeclarativeRuleSpec(
        rule_id="dockerfile.latest-base-tag",
        languages=("dockerfile",),
        query_path="dockerfile/latest_tag.scm",
        capture_name="match",
        category=FindingCategory.ANTI_BLOAT,
        severity=Severity.LOW,
        title="Unpinned :latest Base Image Tag",
        explanation="Using FROM ...:latest makes container builds non-reproducible across builds.",
        suggested_fix="Pin base images to an explicit version tag or immutable SHA-256 digest.",
    ),
    DeclarativeRuleSpec(
        rule_id="dockerfile.root-user",
        languages=("dockerfile",),
        query_path="dockerfile/root_user.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.MEDIUM,
        title="Container Configured to Run as Root User",
        explanation="Explicitly switching to USER root increases blast radius if the container process is compromised.",
        suggested_fix="Drop privileges with a non-root USER (e.g., 65534:65534) before ENTRYPOINT/CMD.",
    ),
    # Solidity
    DeclarativeRuleSpec(
        rule_id="solidity.tx-origin-auth",
        languages=("solidity",),
        query_path="solidity/tx_origin.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.CRITICAL,
        title="Phishing-Vulnerable Authentication Using tx.origin",
        explanation="Authorizing callers with tx.origin enables phishing attacks where malicious contracts forward user transactions.",
        suggested_fix="Use msg.sender instead of tx.origin for authorization checks.",
    ),
    DeclarativeRuleSpec(
        rule_id="solidity.delegatecall-risk",
        languages=("solidity",),
        query_path="solidity/delegatecall.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Arbitrary Storage / Execution Risk via delegatecall",
        explanation="delegatecall executes target bytecode in the caller contract's storage context.",
        suggested_fix="Restrict delegatecall targets to immutable, audited implementation addresses.",
    ),
    DeclarativeRuleSpec(
        rule_id="solidity.selfdestruct-usage",
        languages=("solidity",),
        query_path="solidity/selfdestruct.scm",
        capture_name="match",
        category=FindingCategory.SECURITY,
        severity=Severity.HIGH,
        title="Deprecated Destructive selfdestruct Call",
        explanation="selfdestruct is deprecated (EIP-6049/6780) and introduces irreversible contract state/fund risks.",
        suggested_fix="Remove selfdestruct and use pausable/upgradeable access controls instead.",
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
