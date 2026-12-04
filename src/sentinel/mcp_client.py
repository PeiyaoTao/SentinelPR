"""Read-only external MCP client adapter with strict tool allowlists and untrusted tagging."""
import json
import subprocess
from typing import Any, Iterable, Mapping, Optional, Protocol

from sentinel.languages import get_language_for_path
from sentinel.state import Finding, ProofStatus

LSP_SERVER_PRESETS: dict[str, dict[str, Any]] = {
    "python": {"server": "pyright-langserver", "args": ["--stdio"]},
    "typescript": {"server": "typescript-language-server", "args": ["--stdio"]},
    "tsx": {"server": "typescript-language-server", "args": ["--stdio"]},
    "javascript": {"server": "typescript-language-server", "args": ["--stdio"]},
    "go": {"server": "gopls", "args": ["serve"]},
    "rust": {"server": "rust-analyzer", "args": []},
    "java": {"server": "jdtls", "args": []},
    "c": {"server": "clangd", "args": []},
    "cpp": {"server": "clangd", "args": []},
    "csharp": {"server": "csharp-ls", "args": []},
    "ruby": {"server": "solargraph", "args": ["stdio"]},
    "php": {"server": "intelephense", "args": ["--stdio"]},
    "kotlin": {"server": "kotlin-language-server", "args": []},
    "swift": {"server": "sourcekit-lsp", "args": []},
    "scala": {"server": "metals", "args": []},
    "dart": {"server": "dart", "args": ["language-server", "--protocol=lsp"]},
    "elixir": {"server": "elixir-ls", "args": []},
    "zig": {"server": "zls", "args": []},
    "lua": {"server": "lua-language-server", "args": []},
    "bash": {"server": "bash-language-server", "args": ["start"]},
    "vue": {"server": "vue-language-server", "args": ["--stdio"]},
    "svelte": {"server": "svelteserver", "args": ["--stdio"]},
    "sql": {"server": "sql-language-server", "args": ["up", "--method", "stdio"]},
    "hcl": {"server": "terraform-ls", "args": ["serve"]},
    "dockerfile": {"server": "docker-langserver", "args": ["--stdio"]},
    "solidity": {"server": "nomicfoundation-solidity-language-server", "args": ["--stdio"]},
}


class MCPToolClient(Protocol):
    """Narrow interface for invoking read-only MCP tools."""

    def call_tool(self, tool_name: str, arguments: dict[str, Any], *, timeout: float = 10.0) -> dict[str, Any]:
        ...


def _enforce_allowlist(tool_name: str, allowed_tools: frozenset[str]) -> None:
    if tool_name not in allowed_tools:
        raise PermissionError(f"Tool '{tool_name}' is not in the read-only MCP allowlist")


class StdioMCPClient:
    """Executes single-shot read-only MCP tool calls over stdio with hard allowlist and byte bounds."""

    def __init__(
        self,
        command: list[str],
        allowed_tools: Iterable[str],
        *,
        max_response_bytes: int = 65536,
    ):
        self.command = list(command)
        self.allowed_tools = frozenset(allowed_tools)
        self.max_response_bytes = max_response_bytes

    def call_tool(self, tool_name: str, arguments: dict[str, Any], *, timeout: float = 10.0) -> dict[str, Any]:
        _enforce_allowlist(tool_name, self.allowed_tools)
        requests_payload = "\n".join([
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "sentinel-pr", "version": "0.1.0"}},
            }),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }),
        ]) + "\n"
        proc = subprocess.run(
            self.command,
            input=requests_payload.encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if len(proc.stdout) > self.max_response_bytes:
            raise ValueError("MCP response exceeded maximum byte budget")
        for line in reversed(proc.stdout.decode("utf-8", errors="replace").splitlines()):
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("id") == 2:
                if "error" in msg:
                    raise RuntimeError(f"MCP error: {msg['error'].get('message', 'unknown')}")
                result = msg.get("result", {})
                if result.get("isError"):
                    raise RuntimeError("MCP tool returned an error result")
                return result
        raise RuntimeError("MCP server did not return a tool response")


class FakeMCPClient:
    """In-memory read-only MCP test double enforcing the same allowlist and byte cap."""

    def __init__(
        self,
        responses: dict[str, Any],
        allowed_tools: Iterable[str],
        *,
        max_response_bytes: int = 65536,
    ):
        self.responses = responses
        self.allowed_tools = frozenset(allowed_tools)
        self.max_response_bytes = max_response_bytes
        self.calls: list[tuple[str, dict[str, Any], float]] = []

    def call_tool(self, tool_name: str, arguments: dict[str, Any], *, timeout: float = 10.0) -> dict[str, Any]:
        _enforce_allowlist(tool_name, self.allowed_tools)
        self.calls.append((tool_name, dict(arguments), timeout))
        reply = self.responses.get(tool_name)
        if isinstance(reply, BaseException):
            raise reply
        payload = reply(arguments) if callable(reply) else reply
        if payload is None:
            return {}
        if len(json.dumps(payload).encode("utf-8")) > self.max_response_bytes:
            raise ValueError("MCP response exceeded maximum byte budget")
        return payload


class PolyglotLSPBridge:
    """Routes read-only LSP MCP calls by file language while keeping allowlist and byte isolation."""

    def __init__(self, clients_by_language: Mapping[str, MCPToolClient]):
        self.clients_by_language = {k.lower(): v for k, v in clients_by_language.items()}

    def client_for_path(self, file_path: str) -> Optional[MCPToolClient]:
        lang = get_language_for_path(file_path)
        if lang is None:
            return None
        return self.clients_by_language.get(lang)

    def call_tool(self, tool_name: str, arguments: dict[str, Any], *, timeout: float = 10.0) -> dict[str, Any]:
        file_path = str(arguments.get("file_path", ""))
        client = self.client_for_path(file_path)
        if client is None:
            return {"available": False, "language": get_language_for_path(file_path)}
        return client.call_tool(tool_name, arguments, timeout=timeout)


class ReadOnlyMCPContextProvider:
    """Combines read-only LSP, SAST/SCA, and Issue/ADR MCP sources as untrusted advisory context."""

    def __init__(
        self,
        *,
        lsp_client: Optional[MCPToolClient] = None,
        lsp_clients_by_language: Optional[Mapping[str, MCPToolClient]] = None,
        sast_client: Optional[MCPToolClient] = None,
        intent_client: Optional[MCPToolClient] = None,
        timeout: float = 5.0,
        max_item_chars: int = 1200,
    ):
        self.lsp_client = lsp_client or (PolyglotLSPBridge(lsp_clients_by_language) if lsp_clients_by_language else None)
        self.sast_client = sast_client
        self.intent_client = intent_client
        self.timeout = timeout
        self.max_item_chars = max_item_chars

    def _tag_untrusted(self, kind: str, data: Any) -> dict[str, Any]:
        text = json.dumps(data, ensure_ascii=False) if not isinstance(data, str) else data
        return {
            "source": kind,
            "untrusted": True,
            "advisory": True,
            "proof_status": ProofStatus.UNTESTED.value,
            "hypothesis": True,
            "excerpt": text[: self.max_item_chars],
        }

    def fetch_symbol_context(self, file_path: str, line: int) -> Optional[dict[str, Any]]:
        if self.lsp_client is None:
            return None
        res = self.lsp_client.call_tool("lsp_definition_and_references", {"file_path": file_path, "line": line}, timeout=self.timeout)
        return self._tag_untrusted("lsp", res)

    def fetch_security_leads(self, file_path: str, line: int) -> Optional[dict[str, Any]]:
        if self.sast_client is None:
            return None
        res = self.sast_client.call_tool("sast_scan_location", {"file_path": file_path, "line": line}, timeout=self.timeout)
        return self._tag_untrusted("sast", res)

    def fetch_change_intent(self, file_path: str) -> Optional[dict[str, Any]]:
        if self.intent_client is None:
            return None
        res = self.intent_client.call_tool("intent_lookup", {"file_path": file_path}, timeout=self.timeout)
        return self._tag_untrusted("intent", res)

    def gather_for_finding(self, finding: Finding, limitations: list[str]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for label, fn in (
            ("LSP MCP", lambda: self.fetch_symbol_context(finding.file_path, finding.start_line)),
            ("SAST MCP", lambda: self.fetch_security_leads(finding.file_path, finding.start_line)),
            ("Intent MCP", lambda: self.fetch_change_intent(finding.file_path)),
        ):
            try:
                item = fn()
                if item is not None:
                    items.append(item)
            except (PermissionError, ValueError, RuntimeError, TimeoutError, OSError) as exc:
                limitations.append(f"{label} degraded ({type(exc).__name__}); deterministic evidence unaffected.")
        return items
