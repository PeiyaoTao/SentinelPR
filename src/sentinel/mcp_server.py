"""Local stdio MCP Server exposing SentinelPR as a deterministic quality-gate tool."""
import json
import sys
from typing import Any, Callable, Optional, TextIO

from sentinel.checks.models import CHECK_NAMES
from sentinel.checks.runner import run_checks
from sentinel.config import SentinelConfig, default_config
from sentinel.container import ContainerRunner, DockerContainerRunner
from sentinel.delegate import ReviewPackage, import_response, prepare
from sentinel.delegation_models import DelegatedReview
from sentinel.graph import review_pr, review_repository
from sentinel.quality.index import RepositoryIndex
from sentinel.repository import collect_repository

PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "sentinel_review_diff",
        "description": "Run deterministic static PR review and quality specialists offline on a unified diff.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff": {"type": "string"},
                "head_files": {"type": "object", "additionalProperties": {"type": "string"}},
                "base_files": {"type": "object", "additionalProperties": {"type": "string"}},
                "uninspected_files": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["diff", "head_files"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sentinel_review_repo",
        "description": "Run deterministic static repository review offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string"},
                "baseline_path": {"type": "string"},
            },
            "required": ["repo_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sentinel_prepare_packet",
        "description": "Prepare a tamper-evident bounded delegation packet for external coding agent review.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string"},
                "max_chars": {"type": "integer", "minimum": 8000},
            },
            "required": ["repo_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sentinel_validate_findings",
        "description": "Validate and import delegated findings against package/source hashes and line citations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string"},
                "package": {"type": "object"},
                "response": {"type": "object"},
            },
            "required": ["repo_path", "package", "response"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sentinel_run_checks",
        "description": "Run isolated offline container validation checks (lint, types, tests, build, dependencies, secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string"},
                "checks": {"type": "array", "items": {"type": "string"}},
                "image": {"type": "string"},
                "timeout": {"type": "integer", "minimum": 1},
                "requirements": {"type": "string"},
            },
            "required": ["repo_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sentinel_compare_baseline",
        "description": "Compare repository quality findings against a policy-bound baseline file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string"},
                "baseline_path": {"type": "string"},
            },
            "required": ["repo_path", "baseline_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sentinel_query_symbol_context",
        "description": "Query bounded source excerpts, callers, callees, and related tests for a Python symbol.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string"},
                "symbol_name": {"type": "string"},
                "max_chars": {"type": "integer", "minimum": 1000},
            },
            "required": ["repo_path", "symbol_name"],
            "additionalProperties": False,
        },
    },
]


class SentinelMCPServer:
    """JSON-RPC 2.0 MCP server exposing SentinelPR tools over stdio."""

    def __init__(
        self,
        *,
        config: Optional[SentinelConfig] = None,
        container_runner: Optional[ContainerRunner] = None,
    ):
        self.config = (config or default_config).offline()
        self.container_runner: ContainerRunner = container_runner or DockerContainerRunner()
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "sentinel_review_diff": self._review_diff,
            "sentinel_review_repo": self._review_repo,
            "sentinel_prepare_packet": self._prepare_packet,
            "sentinel_validate_findings": self._validate_findings,
            "sentinel_run_checks": self._run_checks,
            "sentinel_compare_baseline": self._compare_baseline,
            "sentinel_query_symbol_context": self._query_symbol_context,
        }

    def _review_diff(self, args: dict[str, Any]) -> dict[str, Any]:
        result = review_pr(
            diff=args["diff"],
            head_files=args["head_files"],
            base_files=args.get("base_files"),
            uninspected_files=args.get("uninspected_files"),
            config=self.config,
        )
        report = result["consolidated_report"]
        return {
            "outcome": report.review_outcome.value,
            "verified_findings": [f.model_dump(mode="json") for f in result["verified_findings"]],
            "quality_findings": [f.model_dump(mode="json") for f in report.quality_review.findings] if report.quality_review else [],
            "uninspected_files": report.uninspected_files,
            "summary_markdown": report.summary_markdown,
        }

    def _review_repo(self, args: dict[str, Any]) -> dict[str, Any]:
        result = review_repository(
            args["repo_path"],
            baseline_path=args.get("baseline_path"),
            config=self.config,
        )
        report = result["consolidated_report"]
        return {
            "outcome": report.review_outcome.value,
            "verified_findings": [f.model_dump(mode="json") for f in result["verified_findings"]],
            "quality_findings": [f.model_dump(mode="json") for f in report.quality_review.findings] if report.quality_review else [],
            "uninspected_files": report.uninspected_files,
            "summary_markdown": report.summary_markdown,
        }

    def _prepare_packet(self, args: dict[str, Any]) -> dict[str, Any]:
        pkg = prepare(args["repo_path"], max_chars=args.get("max_chars", 48000), config=self.config)
        return pkg.model_dump(mode="json")

    def _validate_findings(self, args: dict[str, Any]) -> dict[str, Any]:
        pkg = ReviewPackage.model_validate(args["package"])
        resp = DelegatedReview.model_validate(args["response"])
        report = import_response(args["repo_path"], pkg, resp, config=self.config)
        return {
            "outcome": report.review_outcome.value,
            "delegated_findings_count": len(resp.findings),
            "summary_markdown": report.summary_markdown,
        }

    def _run_checks(self, args: dict[str, Any]) -> dict[str, Any]:
        checks = args.get("checks") or list(CHECK_NAMES)
        validation = run_checks(
            args["repo_path"],
            checks,
            image=args.get("image", self.config.sandbox_image),
            timeout=args.get("timeout", 300),
            requirements=args.get("requirements", "requirements-audit.txt"),
            runner=self.container_runner,
        )
        return validation.model_dump(mode="json")

    def _compare_baseline(self, args: dict[str, Any]) -> dict[str, Any]:
        result = review_repository(
            args["repo_path"],
            baseline_path=args["baseline_path"],
            config=self.config,
        )
        review = result["consolidated_report"].quality_review
        return {
            "outcome": result["consolidated_report"].review_outcome.value,
            "complete": review.complete if review else False,
            "baseline": review.baseline.model_dump(mode="json") if review and review.baseline else None,
        }

    def _query_symbol_context(self, args: dict[str, Any]) -> dict[str, Any]:
        _, contents = collect_repository(args["repo_path"], self.config)
        index = RepositoryIndex(contents)
        target = args["symbol_name"]
        matches = [
            s for s in index.symbols.values()
            if s.name == target or s.qualified_name == target or s.id == target
        ]
        if not matches:
            return {"matched_symbols": [], "excerpts": [], "complete": False}
        anchors = [(s.location.file_path, s.location.start_line, s.location.end_line) for s in matches[:3]]
        excerpts, complete = index.pack_excerpts(anchors, args.get("max_chars", self.config.llm_quality_context_chars))
        return {
            "matched_symbols": [s.id for s in matches[:3]],
            "excerpts": excerpts,
            "complete": complete,
        }

    def handle_request(self, message: dict[str, Any]) -> Optional[dict[str, Any]]:
        req_id = message.get("id")
        method = message.get("method", "")
        params = message.get("params") or {}

        if method == "notifications/initialized" or req_id is None:
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "sentinel-pr", "version": "0.1.0"},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}
        if method == "tools/call":
            name = params.get("name", "")
            arguments = params.get("arguments") or {}
            handler = self._handlers.get(name)
            if handler is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }
            try:
                payload = handler(arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload)}],
                        "isError": False,
                    },
                }
            except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                reply: Optional[dict[str, Any]] = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            else:
                reply = self.handle_request(request)
            if reply is not None:
                out_stream.write(json.dumps(reply) + "\n")
                out_stream.flush()


def main() -> None:
    SentinelMCPServer().serve_stdio()


if __name__ == "__main__":
    main()
