"""Tests for the 14 extended languages/IaC DSLs, lockfile parsers, toolchains, and sandboxes."""

import json
import pytest

from sentinel.agents.test_synthesizer import is_language_sandbox_ready
from sentinel.checks.lockfile_audit import (
    FakeVulnerabilityQuerier,
    audit_lockfile,
    parse_gradle_lockfile,
    parse_mix_lock,
    parse_pubspec_lock,
    parse_swift_package_resolved,
)
from sentinel.checks.runner import run_checks
from sentinel.checks.toolchains import detect_toolchain
from sentinel.container import ContainerResult, FakeContainerRunner
from sentinel.harness.sandbox import execute_test_script
from sentinel.languages.profiles import LANGUAGE_PROFILES
from sentinel.languages.registry import (
    evaluate_declarative_rules_for_symbols,
    get_adapter_by_name,
    get_language_for_path,
)
from sentinel.languages.rules import RULE_CATALOG, load_query_source
from sentinel.state import FindingCategory, ProofStatus


def test_extended_registry_and_dockerfile_basename_routing():
    assert len(LANGUAGE_PROFILES) == 26
    assert len(RULE_CATALOG) == 69
    for spec in RULE_CATALOG:
        assert load_query_source(spec.query_path).strip()

    expected_routing = {
        "src/App.kt": "kotlin",
        "build.gradle.kts": "kotlin",
        "Sources/App/Main.swift": "swift",
        "src/Main.scala": "scala",
        "lib/main.dart": "dart",
        "lib/app.ex": "elixir",
        "src/main.zig": "zig",
        "scripts/init.lua": "lua",
        "scripts/deploy.sh": "bash",
        "src/App.vue": "vue",
        "src/App.svelte": "svelte",
        "db/schema.sql": "sql",
        "infra/main.tf": "hcl",
        "Dockerfile": "dockerfile",
        "Dockerfile.checks.go": "dockerfile",
        "contracts/Vault.sol": "solidity",
    }
    for path, expected_lang in expected_routing.items():
        assert get_language_for_path(path) == expected_lang


@pytest.mark.parametrize(
    "lang,path,code,changed_lines,expected_sub",
    [
        ("kotlin", "Main.kt", "fun f() {\n    try { work() } catch (e: Exception) {}\n}\n", {2}, "Catch"),
        ("swift", "Main.swift", "func f() {\n    _ = try! risky()\n}\n", {2}, "try!"),
        ("scala", "Main.scala", "def f(): Unit = {\n  try { work() } catch { case _: Throwable => }\n}\n", {2}, "Catch"),
        ("dart", "main.dart", "void run() {\n  try { work(); } catch (e) {}\n}\n", {2}, "Catch"),
        ("elixir", "app.ex", 'def run(cmd) do\n  System.cmd(cmd, [])\nend\n', {2}, "System.cmd"),
        ("zig", "main.zig", "fn run() void {\n    risky() catch {};\n}\n", {2}, "Catch"),
        ("lua", "app.lua", "function run(s)\n  return loadstring(s)()\nend\n", {2}, "load"),
        ("bash", "deploy.sh", 'run_cmd() {\n  eval "$1"\n}\n', {2}, "eval"),
        ("vue", "App.vue", '<template><div v-html="userHtml"></div></template>\n', {1}, "v-html"),
        ("svelte", "App.svelte", "<script>let x = 1;</script>\n<div>{@html x}</div>\n", {2}, "@html"),
        ("sql", "migrate.sql", "DELETE FROM users;\n", {1}, "WHERE"),
        ("hcl", "iam.tf", 'resource "aws_iam_policy" "p" {\n  actions = ["*"]\n}\n', {2}, "Wildcard"),
        ("dockerfile", "Dockerfile", "FROM python:latest\nUSER root\n", {1, 2}, "Root"),
        ("solidity", "Vault.sol", "contract V { function a() public { require(tx.origin == msg.sender); } }\n", {1}, "tx.origin"),
    ],
)
def test_extended_languages_slice_and_trigger_declarative_rules(lang, path, code, changed_lines, expected_sub):
    adapter = get_adapter_by_name(lang)
    unit = adapter.parse(path, code)
    assert not unit.has_syntax_error, unit.error_message
    syms = adapter.slice_symbols(path, code, changed_lines, unit=unit)
    assert syms
    hits = []
    for cat in FindingCategory:
        hits.extend(evaluate_declarative_rules_for_symbols(syms, category=cat, units={path: unit}))
    assert hits, f"Expected at least one rule hit for {lang}"
    assert any(expected_sub.lower() in h.title.lower() for h in hits), [h.title for h in hits]


def test_vue_sfc_propagates_embedded_typescript_rules():
    code = (
        "<template><div>ok</div></template>\n"
        '<script lang="ts">\n'
        "export function run(v: string) {\n"
        "  return eval(v);\n"
        "}\n"
        "</script>\n"
    )
    adapter = get_adapter_by_name("vue")
    unit = adapter.parse("Component.vue", code)
    syms = adapter.slice_symbols("Component.vue", code, {4}, unit=unit)
    hits = evaluate_declarative_rules_for_symbols(syms, category=FindingCategory.SECURITY, units={"Component.vue": unit})
    assert any("eval" in h.title.lower() for h in hits)


def test_extended_static_lockfile_parsers_and_audits(tmp_path):
    (tmp_path / "gradle.lockfile").write_text(
        "# Gradle lockfile\norg.jetbrains.kotlin:kotlin-stdlib:2.0.21=compileClasspath\nempty=\n",
        encoding="utf-8",
    )
    gradle_pkgs = parse_gradle_lockfile(tmp_path / "gradle.lockfile")
    assert len(gradle_pkgs) == 1
    assert gradle_pkgs[0].ecosystem == "Maven"
    assert gradle_pkgs[0].name == "org.jetbrains.kotlin:kotlin-stdlib"
    assert gradle_pkgs[0].version == "2.0.21"

    resolved = {
        "pins": [
            {"identity": "swift-nio", "location": "https://github.com/apple/swift-nio.git", "state": {"version": "2.65.0"}},
        ]
    }
    (tmp_path / "Package.resolved").write_text(json.dumps(resolved), encoding="utf-8")
    swift_pkgs = parse_swift_package_resolved(tmp_path / "Package.resolved")
    assert len(swift_pkgs) == 1
    assert swift_pkgs[0].ecosystem == "SwiftURL"
    assert swift_pkgs[0].name == "github.com/apple/swift-nio"

    (tmp_path / "pubspec.lock").write_text(
        "packages:\n  http:\n    dependency: \"direct main\"\n    version: \"1.2.1\"\n",
        encoding="utf-8",
    )
    pub_pkgs = parse_pubspec_lock(tmp_path / "pubspec.lock")
    assert len(pub_pkgs) == 1
    assert pub_pkgs[0].ecosystem == "Pub"
    assert pub_pkgs[0].name == "http"

    (tmp_path / "mix.lock").write_text(
        '%{\n  "jason": {:hex, :jason, "1.4.1", "abc", [:mix], [], "hexpm", "def"},\n}\n',
        encoding="utf-8",
    )
    mix_pkgs = parse_mix_lock(tmp_path / "mix.lock")
    assert len(mix_pkgs) == 1
    assert mix_pkgs[0].ecosystem == "Hex"
    assert mix_pkgs[0].version == "1.4.1"

    querier = FakeVulnerabilityQuerier({("jason", "1.4.1"): [("GHSA-hex-001", ("1.4.4",))]})
    res = audit_lockfile(tmp_path, ecosystem="hex", querier=querier)
    assert res.status == "failed"
    assert res.issues[0].rule == "GHSA-hex-001"


@pytest.mark.parametrize(
    "marker,rel_path,content,expected_tool",
    [
        ("gradle.lockfile", "src/Main.kt", "fun main() {}\n", "kotlin"),
        ("Package.swift", "Sources/App/main.swift", 'print("hi")\n', "swift"),
        ("build.sbt", "Main.scala", "@main def hi() = ()\n", "scala"),
        ("pubspec.yaml", "bin/main.dart", "void main() {}\n", "dart"),
        ("mix.exs", "lib/app.ex", "defmodule App do end\n", "elixir"),
        ("build.zig", "src/main.zig", "pub fn main() void {}\n", "zig"),
        ("app.lua", "app.lua", "print(1)\n", "lua"),
        ("run.sh", "run.sh", "#!/usr/bin/env bash\necho ok\n", "shell"),
        ("foundry.toml", "contracts/V.sol", "pragma solidity ^0.8.0;\n", "solidity"),
        ("Dockerfile", "Dockerfile", "FROM alpine:3.20\n", "iac"),
    ],
)
def test_extended_toolchain_detection_and_offline_runner(tmp_path, marker, rel_path, content, expected_tool):
    proj = tmp_path / expected_tool
    proj.mkdir()
    (proj / marker).parent.mkdir(parents=True, exist_ok=True)
    if marker != rel_path:
        (proj / marker).write_text("placeholder\n", encoding="utf-8")
    target = proj / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

    adapter = detect_toolchain(proj)
    assert adapter.name == expected_tool

    if expected_tool == "scala":
        rep = run_checks(proj, ["build"])
        assert rep.results[0].status == "incomplete"
        assert "SBT (build.sbt)" in rep.results[0].summary
    else:
        rep = run_checks(
            proj,
            ["lint"],
            runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=0, stdout=b"ok")),
        )
        assert rep.results[0].status == "passed"


def test_platform_restricted_toolchains_fail_closed_to_incomplete(tmp_path):
    ios_proj = tmp_path / "ios"
    ios_proj.mkdir()
    (ios_proj / "Main.swift").write_text("import SwiftUI\nstruct AppView {}\n", encoding="utf-8")
    swift_rep = run_checks(ios_proj, ["lint"])
    assert swift_rep.results[0].status == "incomplete"
    assert "Apple SDK" in swift_rep.results[0].summary

    flutter_proj = tmp_path / "flut"
    flutter_proj.mkdir()
    (flutter_proj / "pubspec.yaml").write_text("dependencies:\n  flutter:\n    sdk: flutter\n", encoding="utf-8")
    dart_rep = run_checks(flutter_proj, ["lint"])
    assert dart_rep.results[0].status == "incomplete"
    assert "Flutter" in dart_rep.results[0].summary


def test_extended_sandboxes_and_declarative_boundaries():
    for lang in ("kotlin", "swift", "scala", "dart", "elixir", "zig", "lua", "bash"):
        status, _ = execute_test_script(
            f"// sample {lang}\nassertion",
            language=lang,
            runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=0, stdout=b"ok")),
        )
        assert status == ProofStatus.NOT_REPRODUCED

    vue_status, _ = execute_test_script(
        "import assert from 'node:assert'; assert.ok(true);",
        language="vue",
        runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=0, stdout=b"ok")),
    )
    assert vue_status == ProofStatus.NOT_REPRODUCED

    swift_ui_status, swift_msg = execute_test_script("import UIKit\nlet v = UIView()", language="swift")
    assert swift_ui_status == ProofStatus.SANDBOX_UNAVAILABLE
    assert "Apple SDK" in swift_msg

    flutter_status, flutter_msg = execute_test_script("import 'package:flutter/material.dart';", language="dart")
    assert flutter_status == ProofStatus.SANDBOX_UNAVAILABLE
    assert "Flutter SDK" in flutter_msg

    for no_sandbox_lang in ("sql", "hcl", "dockerfile", "solidity"):
        status, msg = execute_test_script("SELECT 1;", language=no_sandbox_lang)
        assert status == ProofStatus.SANDBOX_UNAVAILABLE
        assert not is_language_sandbox_ready(no_sandbox_lang)
        assert "disabled" in msg
