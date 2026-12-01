"""Architecture fitness functions, dependency boundaries, and spec-drift checks."""
import ast
from pathlib import Path
import re
import tomllib

from sentinel.config import SentinelConfig
from sentinel.quality.analyzers import architecture
from sentinel.quality.index import RepositoryIndex

ROOT = Path(__file__).parents[1]
SRC_SENTINEL = ROOT / "src" / "sentinel"


def _sentinel_sources() -> dict[str, str]:
    return {
        p.relative_to(ROOT / "src").as_posix(): p.read_text(encoding="utf-8")
        for p in sorted(SRC_SENTINEL.rglob("*.py"))
    }


def test_forbidden_internal_dependencies():
    sources = _sentinel_sources()
    index = RepositoryIndex(sources)
    cfg = SentinelConfig(
        quality_forbidden_dependencies={
            "sentinel.languages": ["sentinel.graph", "sentinel.cli", "sentinel.github", "sentinel.quality", "sentinel.agents"],
            "sentinel.quality": ["sentinel.cli", "sentinel.github", "sentinel.mcp_server"],
            "sentinel.snapshot": ["sentinel.graph", "sentinel.cli", "sentinel.github"],
            "sentinel.container": ["sentinel.graph", "sentinel.cli", "sentinel.github"],
            "sentinel.report": ["sentinel.cli", "sentinel.github"],
        }
    )
    findings = [f for f in architecture(index, cfg) if f.rule_id == "architecture.forbidden-import"]
    assert findings == []


def test_http_requests_isolated_to_transport_and_github():
    allowed = {"sentinel/llm_transport.py", "sentinel/github.py"}
    http_methods = {"get", "post", "patch", "put", "delete", "request"}
    violations = []
    for rel_path, source in _sentinel_sources().items():
        tree = ast.parse(source, filename=rel_path)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "requests"
                and node.func.attr in http_methods
                and rel_path not in allowed
            ):
                violations.append(f"{rel_path}:{node.lineno}")
    assert violations == []


def test_docker_cli_isolated_to_container_module():
    allowed = {"sentinel/container.py"}
    violations = []
    for rel_path, source in _sentinel_sources().items():
        if rel_path in allowed:
            continue
        tree = ast.parse(source, filename=rel_path)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "run"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
                and node.args
                and isinstance(node.args[0], ast.List)
                and node.args[0].elts
                and isinstance(node.args[0].elts[0], ast.Constant)
                and node.args[0].elts[0].value == "docker"
            ):
                violations.append(f"{rel_path}:{node.lineno}")
    assert violations == []


def test_no_dead_sentinel_config_fields():
    sources = {k: v for k, v in _sentinel_sources().items() if k != "sentinel/config.py"}
    corpus = "\n".join(sources.values())
    missing = [field for field in SentinelConfig.model_fields if not re.search(rf"\b{re.escape(field)}\b", corpus)]
    assert missing == []


def test_all_core_dependencies_in_pyproject_are_imported():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = pyproject["project"]["dependencies"]
    pkg_names = {re.split(r"[<>=!~;\s]", dep.strip())[0].lower().replace("-", "_") for dep in deps}
    imported: set[str] = set()
    for source in _sentinel_sources().values():
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0].lower())
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0].lower())
    unused = pkg_names - imported
    assert unused == set()
