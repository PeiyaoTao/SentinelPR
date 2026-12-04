"""
Graph Orchestration: Unified parameterized LangGraph workflow compilation for SentinelPR.
"""

import time
from typing import Any, Dict, List, Literal, Optional, Protocol
from langgraph.graph import END, START, StateGraph

from sentinel.agents.anti_bloat import anti_bloat_agent_node
from sentinel.agents.consolidator import consolidator_agent_node
from sentinel.agents.critic import critic_agent_node
from sentinel.agents.discovery import semantic_discovery_node
from sentinel.agents.logic import logic_agent_node
from sentinel.agents.risk import risk_agent_node
from sentinel.agents.security import security_agent_node
from sentinel.agents.test_synthesizer import test_synthesis_node
from sentinel.agents.triage import triage_agent_node
from sentinel.config import SentinelConfig
from sentinel.languages import is_supported_source_file
from sentinel.llm import LLMTransport
from sentinel.llm_budget import bounded_review, set_review_snapshot
from sentinel.quality.contextual import contextual_quality_node
from sentinel.quality.pipeline import quality_review_node
from sentinel.runtime import get_active_config, record_trace_event, review_runtime
from sentinel.state import PRReviewState, TrustZone

_SECURITY_SENSITIVE_TOKENS = (
    "execute",
    "eval",
    "exec",
    "password",
    "secret",
    "api_key",
    "token",
    "akia",
    "subprocess",
    "pickle",
    "yaml.load",
    "os.system",
    "child_process",
    "innerhtml",
    "dangerouslysetinnerhtml",
    "exec.command",
    "runtime.getruntime",
    "processbuilder",
    "unsafe",
    "new function",
    "query(",
    "strcpy",
    "strcat",
    "sprintf",
    "gets(",
    "system(",
    "popen(",
    "printf(",
    "sqlcommand",
    "binaryformatter",
    "process.start",
    "marshal.load",
    "shell_exec",
    "passthru",
    "proc_open",
    "unserialize",
    "processbuilder",
    "try!",
    "unsafebitcast",
    "code.eval_string",
    "binary_to_term",
    "@cimport",
    "os.execute",
    "io.popen",
    "v-html",
    "@html",
    "0.0.0.0/0",
    "public-read",
    "tx.origin",
    "delegatecall",
    "selfdestruct",
    "process.run",
    "process(",
    "system.cmd",
    "loadstring",
    "user root",
    ":latest",
    "| sh",
    "| bash",
    "rawquery",
    "execsql",
    "eval_quoted",
    "eval_file",
)


class _GraphNode(Protocol):
    def __call__(self, state: PRReviewState) -> Dict[str, Any]:
        ...


def _traced(name: str, fn: _GraphNode) -> _GraphNode:
    def _wrapped(state: PRReviewState) -> Dict[str, Any]:
        started = time.monotonic()
        out = fn(state)
        record_trace_event(
            name,
            time.monotonic() - started,
            candidates=len(out.get("candidate_findings", [])) if isinstance(out, dict) else 0,
        )
        return out

    return _wrapped


def _should_skip_security(state: PRReviewState) -> bool:
    symbols = state.get("symbols", [])
    if not symbols:
        return True
    if any(s.trust_zone != TrustZone.INTERNAL_CORE for s in symbols):
        return False
    combined = "\n".join(s.code_snippet.lower() for s in symbols)
    return not any(tok in combined for tok in _SECURITY_SENSITIVE_TOKENS)


def _route_pr_after_triage(state: PRReviewState) -> List[str]:
    if not state.get("symbols"):
        return ["quality"]
    workers = ["logic", "anti_bloat", "risk"] if _should_skip_security(state) else ["logic", "security", "anti_bloat", "risk"]
    config = get_active_config()
    if config.provider != "heuristics" and config.llm_discovery_enabled and state.get("review_profile") != "quick":
        workers.append("discovery")
    return workers


def _route_repo_after_triage(state: PRReviewState) -> List[str]:
    if not state.get("symbols"):
        return ["quality"]
    if _should_skip_security(state):
        return ["logic", "anti_bloat"]
    return ["logic", "security", "anti_bloat"]


def create_review_graph(mode: Literal["pr", "repository"] = "pr"):
    """
    Compiles the parameterized SentinelPR StateGraph for PR or repository reviews.
    Includes deterministic conditional routing to short-circuit empty scopes
    and bypass security scanning on pure non-sensitive internal changes.
    """
    builder = StateGraph(PRReviewState)

    if mode == "pr":
        builder.add_node("triage", _traced("triage", triage_agent_node))
        builder.add_node("logic", _traced("logic", logic_agent_node))
        builder.add_node("security", _traced("security", security_agent_node))
        builder.add_node("anti_bloat", _traced("anti_bloat", anti_bloat_agent_node))
        builder.add_node("risk", _traced("risk", risk_agent_node))
        builder.add_node("discovery", _traced("discovery", semantic_discovery_node))
        builder.add_node("test_synthesizer", _traced("test_synthesizer", test_synthesis_node))
        builder.add_node("critic", _traced("critic", critic_agent_node))
        builder.add_node("quality", _traced("quality", quality_review_node))
        builder.add_node("quality_context", _traced("quality_context", contextual_quality_node))
        builder.add_node("consolidator", _traced("consolidator", consolidator_agent_node))

        builder.add_edge(START, "triage")
        builder.add_conditional_edges(
            "triage",
            _route_pr_after_triage,
            {
                "logic": "logic",
                "security": "security",
                "anti_bloat": "anti_bloat",
                "risk": "risk",
                "discovery": "discovery",
                "quality": "quality",
            },
        )
        for worker in ("logic", "security", "anti_bloat", "risk", "discovery"):
            builder.add_edge(worker, "test_synthesizer")
        builder.add_edge("test_synthesizer", "critic")
        builder.add_edge("critic", "quality")
        builder.add_edge("quality", "quality_context")
        builder.add_edge("quality_context", "consolidator")
        builder.add_edge("consolidator", END)
        return builder.compile()

    from sentinel.agents.project import project_agent_node
    from sentinel.report import repository_consolidator_node
    from sentinel.repository import repository_triage_node

    builder.add_node("triage", _traced("triage", repository_triage_node))
    builder.add_node("logic", _traced("logic", logic_agent_node))
    builder.add_node("security", _traced("security", security_agent_node))
    builder.add_node("anti_bloat", _traced("anti_bloat", anti_bloat_agent_node))
    builder.add_node("critic", _traced("critic", critic_agent_node))
    builder.add_node("quality", _traced("quality", quality_review_node))
    builder.add_node("quality_context", _traced("quality_context", contextual_quality_node))
    builder.add_node("project", _traced("project", project_agent_node))
    builder.add_node("report", _traced("report", repository_consolidator_node))

    builder.add_edge(START, "triage")
    builder.add_conditional_edges(
        "triage",
        _route_repo_after_triage,
        {
            "logic": "logic",
            "security": "security",
            "anti_bloat": "anti_bloat",
            "quality": "quality",
        },
    )
    for worker in ("logic", "security", "anti_bloat"):
        builder.add_edge(worker, "critic")
    builder.add_edge("critic", "quality")
    builder.add_edge("quality", "quality_context")
    builder.add_edge("quality_context", "project")
    builder.add_edge("project", "report")
    builder.add_edge("report", END)
    return builder.compile()


def create_sentinel_graph():
    """Backwards-compatible PR graph factory."""
    return create_review_graph("pr")


def review_pr(
    diff: str,
    head_files: Dict[str, str],
    base_files: Optional[Dict[str, str]] = None,
    uninspected_files: Optional[List[str]] = None,
    *,
    config: Optional[SentinelConfig] = None,
    transport: Optional[LLMTransport] = None,
    mcp_provider: Any = None,
    delta_files: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """High-level entry point to execute SentinelPR on a pull request."""
    if base_files is None:
        base_files = {}
    if uninspected_files is None:
        uninspected_files = []

    active_config = get_active_config(config)
    with review_runtime(active_config, transport=transport, mcp_provider=mcp_provider) as rt:
        @bounded_review
        def _run() -> Dict[str, Any]:
            initial_state: PRReviewState = {
                "diff": diff,
                "base_files": base_files,
                "head_files": head_files,
                "changed_files": [],
                "delta_files": list(delta_files or []),
                "hunks": [],
                "symbols": [],
                "candidate_findings": [],
                "repro_tests": {},
                "verified_findings": [],
                "risk_assessment": None,
                "risk_indicators": [],
                "uninspected_files": uninspected_files,
                "review_outcome": None,
                "consolidated_report": None,
            }
            set_review_snapshot({p: source for p, source in head_files.items() if is_supported_source_file(p)})
            return create_review_graph("pr").invoke(initial_state)

        result = _run()
        result["trace"] = list(rt.trace)
        return result


def review_repository(
    path=".",
    baseline_path=None,
    *,
    config: Optional[SentinelConfig] = None,
    transport: Optional[LLMTransport] = None,
    mcp_provider: Any = None,
) -> Dict[str, Any]:
    """Review a local project, including unchanged Python files and project-wide advice."""
    from sentinel.repository import collect_repository

    active_config = get_active_config(config)
    with review_runtime(active_config, transport=transport, mcp_provider=mcp_provider) as rt:
        @bounded_review
        def _run() -> Dict[str, Any]:
            inventory, contents = collect_repository(path, active_config)
            set_review_snapshot(contents)
            initial_state: PRReviewState = {
                "diff": "",
                "base_files": {},
                "head_files": contents,
                "hunks": [],
                "changed_files": [],
                "symbols": [],
                "candidate_findings": [],
                "verified_findings": [],
                "repro_tests": {},
                "risk_indicators": [],
                "risk_assessment": None,
                "uninspected_files": list(inventory.uninspected_files),
                "repository_inventory": inventory,
                "quality_baseline_path": baseline_path,
            }
            return create_review_graph("repository").invoke(initial_state)

        result = _run()
        result["trace"] = list(rt.trace)
        return result
