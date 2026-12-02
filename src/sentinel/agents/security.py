"""
Security Agent: Taint tracking, boundary threat modeling, and injection/secret vulnerability detection.
"""

import ast
import re
from typing import Any, Dict, List
import uuid

from sentinel.languages import evaluate_declarative_rules_for_symbols, get_language_for_path
from sentinel.state import (
    ASTSymbolScope,
    Finding,
    FindingCategory,
    PRReviewState,
    ProofStatus,
    Severity,
    TrustZone,
    EvidenceSource,
)


SECRET_PATTERNS = [
    (re.compile(r"""(?i)(?:password|secret|api_key|access_token|private_key)\s*:?=\s*['"][a-zA-Z0-9_\-]{16,}['"]"""), "Hardcoded Credential/Secret"),
    (re.compile(r"""AKIA[0-9A-Z]{16}"""), "Hardcoded AWS Access Key"),
    (re.compile(r"""-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"""), "Hardcoded Private Key"),
    (re.compile(r"""\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b"""), "Hardcoded GitHub Token"),
    (re.compile(r"""\bxox[baprs]-[A-Za-z0-9-]{20,200}\b"""), "Hardcoded Slack Token"),
]

_SECRET_RULE_IDS = {
    "Hardcoded Credential/Secret": "security.secret-pattern",
    "Hardcoded AWS Access Key": "security.aws-key",
    "Hardcoded Private Key": "security.private-key",
    "Hardcoded GitHub Token": "security.github-token",
    "Hardcoded Slack Token": "security.slack-token",
}


def synthetic_secret_fixture(finding: Finding, head_files: Dict[str, str]) -> bool:
    """Recognize known dummy assignments inside source literals, regardless of path."""
    if finding.title != "Hardcoded Credential/Secret":
        return False
    if get_language_for_path(finding.file_path) != "python":
        return False
    try:
        tree = ast.parse(head_files.get(finding.file_path, ""))
    except SyntaxError:
        return False
    placeholders = {"abcdefghijklmnop1234", "exampleCredentialValue12345"}
    fixtures = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if not node.lineno <= finding.start_line <= (node.end_lineno or node.lineno):
            continue
        matches = list(SECRET_PATTERNS[0][0].finditer(node.value))
        if not matches:
            continue
        if SECRET_PATTERNS[1][0].search(node.value):
            return False
        try:
            ast.parse(node.value)
        except (SyntaxError, ValueError):
            return False
        if not all(m.group().split("=", 1)[1].strip()[1:-1] in placeholders for m in matches):
            return False
        fixtures.append(node)
    if not fixtures:
        return False
    return not any(
        isinstance(n, (ast.Assign, ast.AnnAssign))
        and n.lineno <= finding.start_line <= (n.end_lineno or n.lineno)
        and isinstance(n.value, ast.Constant)
        and isinstance(n.value.value, str)
        and n.value not in fixtures
        for n in ast.walk(tree)
    )


def _scan_symbol_secrets(symbol: ASTSymbolScope) -> List[Finding]:
    findings: List[Finding] = []
    code = symbol.code_snippet
    for pattern, title in SECRET_PATTERNS:
        for match in pattern.finditer(code):
            line_offset = code[: match.start()].count("\n")
            lineno = symbol.start_line + line_offset
            findings.append(
                Finding(
                    id=f"SEC-{uuid.uuid4().hex[:8]}",
                    rule_id=_SECRET_RULE_IDS.get(title, "security.secret-pattern"),
                    evidence_source=EvidenceSource.STATIC_PATTERN,
                    category=FindingCategory.SECURITY,
                    severity=Severity.CRITICAL,
                    file_path=symbol.file_path,
                    start_line=lineno,
                    end_line=lineno,
                    title=title,
                    explanation="Potential plaintext credential or API secret exposed directly in source code.",
                    suggested_fix="Inject secrets via secure environment variables or a secrets manager (e.g. AWS Secrets Manager, Vault).",
                    trust_zone=symbol.trust_zone,
                    proof_status=ProofStatus.STATIC_VERIFIED,
                )
            )
    return findings


def analyze_symbol_security(symbol: ASTSymbolScope) -> List[Finding]:
    """
    Performs security taint and boundary threat analysis on a symbol scope.
    """
    findings: List[Finding] = _scan_symbol_secrets(symbol)
    code = symbol.code_snippet

    if symbol.language != "python":
        findings.extend(
            evaluate_declarative_rules_for_symbols([symbol], category=FindingCategory.SECURITY)
        )
        return findings

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    # AST-based security checks
    for node in ast.walk(tree):
        # Check 2: Dangerous shell=True in subprocess
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                func_name = node.func.id

            if func_name in ["run", "Popen", "call", "check_output", "system"]:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        lineno = symbol.start_line + (node.lineno - 1)
                        findings.append(
                            Finding(
                                id=f"SEC-{uuid.uuid4().hex[:8]}",
                                category=FindingCategory.SECURITY,
                                severity=Severity.CRITICAL,
                                file_path=symbol.file_path,
                                start_line=lineno,
                                end_line=lineno,
                                title="Command Injection Vector (shell=True)",
                                explanation="Invoking subprocess with shell=True executes commands through the system shell, enabling arbitrary shell injection if parameters contain untrusted input.",
                                suggested_fix="Pass arguments as a list without shell=True, or sanitize with shlex.quote.",
                                trust_zone=symbol.trust_zone,
                                proof_status=ProofStatus.STATIC_VERIFIED,
                            )
                        )

            # Check 3: Raw SQL formatted strings in cursor.execute
            if func_name == "execute" and node.args:
                first_arg = node.args[0]
                if isinstance(first_arg, ast.JoinedStr) or (
                    isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, (ast.Mod, ast.Add))
                ):
                    lineno = symbol.start_line + (node.lineno - 1)
                    findings.append(
                        Finding(
                            id=f"SEC-{uuid.uuid4().hex[:8]}",
                            category=FindingCategory.SECURITY,
                            severity=Severity.CRITICAL,
                            file_path=symbol.file_path,
                            start_line=lineno,
                            end_line=lineno,
                            title="SQL Injection via String Formatting",
                            explanation="SQL query is assembled using dynamic string interpolation/concatenation rather than parameterized placeholders.",
                            suggested_fix="Use parameterized queries (e.g. cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))) to prevent SQL injection.",
                            trust_zone=symbol.trust_zone,
                            proof_status=ProofStatus.STATIC_VERIFIED,
                        )
                    )

            # Check 4: Insecure eval / exec
            if func_name in ["eval", "exec"]:
                lineno = symbol.start_line + (node.lineno - 1)
                findings.append(
                    Finding(
                        id=f"SEC-{uuid.uuid4().hex[:8]}",
                        category=FindingCategory.SECURITY,
                        severity=Severity.HIGH,
                        file_path=symbol.file_path,
                        start_line=lineno,
                        end_line=lineno,
                        title=f"Arbitrary Code Execution Risk ({func_name})",
                        explanation=f"Direct call to '{func_name}' dynamically compiles and executes code, allowing untrusted payload execution.",
                        suggested_fix="Avoid dynamic evaluation; use ast.literal_eval for safe literal parsing or refactor to typed dispatch.",
                        trust_zone=symbol.trust_zone,
                        proof_status=ProofStatus.STATIC_VERIFIED,
                    )
                )

    return findings


def security_agent_node(state: PRReviewState) -> Dict[str, Any]:
    """
    LangGraph node: Ingests AST symbols and flags boundary vulnerabilities.
    Returns candidate findings for parallel accumulation.
    """
    symbols = state.get("symbols", [])
    index = state.get("quality_index")
    units = index.units if index is not None else None
    candidate_findings: List[Finding] = []
    non_python: List[ASTSymbolScope] = []

    for symbol in symbols:
        if symbol.language == "python":
            candidate_findings.extend(analyze_symbol_security(symbol))
        else:
            candidate_findings.extend(_scan_symbol_secrets(symbol))
            non_python.append(symbol)

    if non_python:
        candidate_findings.extend(
            evaluate_declarative_rules_for_symbols(
                non_python,
                category=FindingCategory.SECURITY,
                units=units,
            )
        )

    return {"candidate_findings": candidate_findings}
