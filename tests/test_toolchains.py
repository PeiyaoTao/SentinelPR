"""Milestone M4 tests: pluggable polyglot check toolchains and test templates."""

import json

import pytest

from sentinel.agents.test_synthesizer import get_test_template, test_synthesis_node as run_test_synthesis_node
from sentinel.checks.runner import run_checks
from sentinel.checks.toolchains import detect_toolchain
from sentinel.container import ContainerResult, FakeContainerRunner
from sentinel.state import Finding, FindingCategory, ProofStatus, Severity


def test_detect_toolchain_auto_and_explicit(tmp_path):
    assert detect_toolchain(tmp_path).name == "python"

    node_dir = tmp_path / "node_app"
    node_dir.mkdir()
    (node_dir / "package.json").write_text('{"name":"app"}', encoding="utf-8")
    assert detect_toolchain(node_dir).name == "node"
    assert detect_toolchain(node_dir, explicit="go").name == "go"

    go_dir = tmp_path / "go_app"
    go_dir.mkdir()
    (go_dir / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    assert detect_toolchain(go_dir).name == "go"

    rust_dir = tmp_path / "rust_app"
    rust_dir.mkdir()
    (rust_dir / "Cargo.toml").write_text('[package]\nname = "app"\nversion = "0.1.0"\n', encoding="utf-8")
    assert detect_toolchain(rust_dir).name == "rust"

    java_dir = tmp_path / "java_app"
    java_dir.mkdir()
    (java_dir / "pom.xml").write_text("<project></project>", encoding="utf-8")
    assert detect_toolchain(java_dir).name == "java"

    ruby_dir = tmp_path / "ruby_app"
    ruby_dir.mkdir()
    (ruby_dir / "Gemfile").write_text("source 'https://rubygems.org'\n", encoding="utf-8")
    assert detect_toolchain(ruby_dir).name == "ruby"

    php_dir = tmp_path / "php_app"
    php_dir.mkdir()
    (php_dir / "composer.json").write_text('{"name":"demo/app"}', encoding="utf-8")
    assert detect_toolchain(php_dir).name == "php"

    cs_dir = tmp_path / "cs_app"
    cs_dir.mkdir()
    (cs_dir / "App.csproj").write_text("<Project Sdk=\"Microsoft.NET.Sdk\"></Project>", encoding="utf-8")
    assert detect_toolchain(cs_dir).name == "csharp"

    cpp_dir = tmp_path / "cpp_app"
    cpp_dir.mkdir()
    (cpp_dir / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.20)\nproject(demo)\n", encoding="utf-8")
    assert detect_toolchain(cpp_dir).name == "cpp"

    with pytest.raises(ValueError):
        detect_toolchain(tmp_path, explicit="cobol")


def test_node_ts_toolchain_lint_types_tests_and_fail_closed_deps(tmp_path):
    (tmp_path / "package.json").write_text('{"name":"web"}', encoding="utf-8")
    eslint_payload = json.dumps([
        {
            "filePath": "/tmp/project/src/app.ts",
            "messages": [{"ruleId": "no-eval", "severity": 2, "line": 4, "message": "secret leak detail"}],
        }
    ]).encode("utf-8")

    def handler(**kwargs):
        assert kwargs["image"] == "sentinel-checks-node:local"
        assert kwargs["entrypoint"] == "sh"
        cmd = " ".join(kwargs["command"])
        if "eslint" in cmd:
            return ContainerResult(returncode=1, stdout=eslint_payload)
        if "tsc" in cmd:
            return ContainerResult(returncode=2, stdout=b"src/app.ts(10,5): error TS2322: secret type info\n")
        if "npm test" in cmd:
            return ContainerResult(returncode=1, stdout=b"FAIL secret assertion output\n")
        return ContainerResult(returncode=0, stdout=b"")

    runner = FakeContainerRunner(handler)
    report = run_checks(tmp_path, ["lint", "types", "tests", "dependencies"], runner=runner)
    by_name = {r.name: r for r in report.results}

    assert by_name["lint"].status == "failed"
    assert by_name["lint"].issues[0].path == "src/app.ts"
    assert by_name["lint"].issues[0].line == 4
    assert by_name["lint"].issues[0].rule == "no-eval"
    assert "secret leak detail" not in report.model_dump_json()

    assert by_name["types"].status == "failed"
    assert by_name["types"].issues[0].rule == "TS2322"
    assert by_name["types"].issues[0].line == 10
    assert "secret type info" not in report.model_dump_json()

    assert by_name["tests"].status == "failed"
    assert "secret assertion output" not in report.model_dump_json()

    # Missing package-lock.json -> fail-closed incomplete
    assert by_name["dependencies"].status == "incomplete"
    assert "package-lock.json" in by_name["dependencies"].summary

    # Missing tool inside container (exit 127) -> incomplete
    missing_runner = FakeContainerRunner(lambda **kw: ContainerResult(returncode=127, stdout=b"sh: eslint: not found"))
    inc = run_checks(tmp_path, ["lint"], runner=missing_runner)
    assert inc.results[0].status == "incomplete"

    # Present package-lock.json without offline advisory DB -> still fail-closed incomplete (never host npm install)
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    dep_with_lock = run_checks(tmp_path, ["dependencies"])
    assert dep_with_lock.results[0].status == "incomplete"


def test_go_toolchain_vet_build_tests_and_fail_closed_deps(tmp_path):
    (tmp_path / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n", encoding="utf-8")

    def handler(**kwargs):
        assert kwargs["image"] == "sentinel-checks-go:local"
        assert kwargs["entrypoint"] == "sh"
        cmd = " ".join(kwargs["command"])
        assert "GOPROXY=off" in cmd
        if "go vet" in cmd:
            return ContainerResult(returncode=1, stdout=b"./pkg/main.go:12:3: secret printf format mismatch\n")
        if "go build ./..." in cmd:
            return ContainerResult(returncode=2, stdout=b"pkg/main.go:8:2: undefined: secretSym\n")
        if "go test" in cmd:
            return ContainerResult(returncode=1, stdout=b"FAIL\texample.com/svc\tsecret panic\n")
        return ContainerResult(returncode=0, stdout=b"")

    runner = FakeContainerRunner(handler)
    report = run_checks(tmp_path, ["lint", "types", "tests", "dependencies"], runner=runner)
    by_name = {r.name: r for r in report.results}

    assert by_name["lint"].status == "failed"
    assert by_name["lint"].issues[0].path == "pkg/main.go"
    assert by_name["lint"].issues[0].line == 12
    assert "secret printf" not in report.model_dump_json()

    assert by_name["types"].status == "failed"
    assert by_name["types"].issues[0].rule == "go-compile"
    assert by_name["types"].issues[0].line == 8

    assert by_name["tests"].status == "failed"
    assert "secret panic" not in report.model_dump_json()

    assert by_name["dependencies"].status == "incomplete"
    assert "go.sum" in by_name["dependencies"].summary


def test_language_test_template_registry_and_non_python_fail_closed():
    py_tpl = get_test_template("python")
    ts_tpl = get_test_template("typescript")
    go_tpl = get_test_template("go")
    assert py_tpl is not None and py_tpl.runner_supported is True and py_tpl.framework == "pytest"
    assert ts_tpl is not None and ts_tpl.runner_supported is False and ts_tpl.framework == "node-test"
    assert go_tpl is not None and go_tpl.runner_supported is False and go_tpl.framework == "go-test"
    assert get_test_template("unknown_lang") is None

    go_finding = Finding(
        id="LOGIC-GO-1",
        category=FindingCategory.LOGIC,
        severity=Severity.HIGH,
        file_path="services/cleanup.go",
        start_line=4,
        end_line=4,
        title="Deferred Call Inside Loop",
        explanation="Defer in loop.",
    )
    out = run_test_synthesis_node({"candidate_findings": [go_finding], "head_files": {"services/cleanup.go": "package s\n"}})
    assert out["repro_tests"] == {}
    assert go_finding.proof_status == ProofStatus.UNTESTED


def test_rust_and_java_toolchains_diagnostics_and_offline_isolation(tmp_path):
    rust_dir = tmp_path / "rust_svc"
    rust_dir.mkdir()
    (rust_dir / "Cargo.toml").write_text('[package]\nname = "svc"\nversion = "0.1.0"\n', encoding="utf-8")
    cargo_msg = json.dumps({
        "reason": "compiler-message",
        "message": {
            "level": "error",
            "code": {"code": "E0425"},
            "spans": [{"file_name": "src/main.rs", "line_start": 7, "is_primary": True}],
            "message": "secret symbol leak",
        },
    }).encode("utf-8")
    rust_runner = FakeContainerRunner(
        lambda **kw: ContainerResult(returncode=101, stdout=cargo_msg) if "clippy" in " ".join(kw["command"]) else ContainerResult(returncode=0, stdout=b"")
    )
    rust_report = run_checks(rust_dir, ["lint", "tests", "dependencies"], runner=rust_runner)
    rust_by_name = {r.name: r for r in rust_report.results}
    assert rust_by_name["lint"].status == "failed"
    assert rust_by_name["lint"].issues[0].rule == "E0425"
    assert rust_by_name["lint"].issues[0].path == "src/main.rs"
    assert rust_by_name["lint"].issues[0].line == 7
    assert "secret symbol leak" not in rust_report.model_dump_json()
    assert rust_by_name["tests"].status == "passed"
    assert rust_by_name["dependencies"].status == "incomplete"

    java_dir = tmp_path / "java_svc"
    java_dir.mkdir()
    (java_dir / "pom.xml").write_text("<project></project>", encoding="utf-8")
    java_runner = FakeContainerRunner(
        lambda **kw: ContainerResult(returncode=1, stdout=b"[ERROR] /tmp/project/src/Main.java:[12,5] secret compile error\n")
    )
    java_report = run_checks(java_dir, ["types"], runner=java_runner)
    assert java_report.results[0].status == "failed"
    assert java_report.results[0].issues[0].path == "src/Main.java"
    assert java_report.results[0].issues[0].line == 12
    assert "secret compile error" not in java_report.model_dump_json()


def test_node_toolchain_missing_config_returns_incomplete(tmp_path):
    (tmp_path / "package.json").write_text('{"name":"plain-js"}', encoding="utf-8")

    def missing_cfg_handler(**kwargs):
        cmd = " ".join(kwargs["command"])
        if "eslint" in cmd:
            return ContainerResult(
                returncode=2,
                stdout=b"Oops! Something went wrong!\nESLint: 8.57.0\nESLint couldn't find a configuration file.\n",
            )
        if "tsc" in cmd:
            return ContainerResult(
                returncode=1,
                stdout=b"Version 5.6.3\ntsc: The TypeScript Compiler - Version 5.6.3\n",
            )
        return ContainerResult(returncode=0, stdout=b"")

    report = run_checks(tmp_path, ["lint", "types", "build", "tests"], runner=FakeContainerRunner(missing_cfg_handler))
    by_name = {r.name: r for r in report.results}
    assert by_name["lint"].status == "incomplete"
    assert by_name["types"].status == "incomplete"
    assert by_name["build"].status == "incomplete"
    assert by_name["tests"].status == "passed"


def test_tier_b_toolchains_ruby_php_csharp_cpp_diagnostics_and_degradation(tmp_path):
    # Ruby
    rb = tmp_path / "rb_proj"
    rb.mkdir()
    (rb / "Gemfile").write_text("source 'https://rubygems.org'\n", encoding="utf-8")
    rb_runner = FakeContainerRunner(
        lambda **kw: (
            ContainerResult(returncode=1, stdout=b"app.rb:9: secret syntax error\n")
            if "-wc" in " ".join(kw["command"])
            else ContainerResult(returncode=0, stdout=b"SENTINEL_NO_TESTS\n")
        )
    )
    rb_rep = run_checks(rb, ["lint", "tests", "dependencies"], runner=rb_runner)
    rb_by = {r.name: r for r in rb_rep.results}
    assert rb_by["lint"].status == "failed" and rb_by["lint"].issues[0].path == "app.rb" and rb_by["lint"].issues[0].line == 9
    assert "secret syntax error" not in rb_rep.model_dump_json()
    assert rb_by["tests"].status == "incomplete"
    assert rb_by["dependencies"].status == "incomplete"

    # PHP
    php_dir = tmp_path / "php_proj"
    php_dir.mkdir()
    (php_dir / "composer.json").write_text('{"name":"demo/php"}', encoding="utf-8")
    php_runner = FakeContainerRunner(
        lambda **kw: (
            ContainerResult(returncode=1, stdout=b"Parse error: secret syntax in src/Index.php on line 14\n")
            if "php -l" in " ".join(kw["command"])
            else ContainerResult(returncode=0, stdout=b"SENTINEL_NO_TESTS\n")
        )
    )
    php_rep = run_checks(php_dir, ["lint", "tests", "dependencies"], runner=php_runner)
    php_by = {r.name: r for r in php_rep.results}
    assert php_by["lint"].status == "failed" and php_by["lint"].issues[0].path == "src/Index.php" and php_by["lint"].issues[0].line == 14
    assert "secret syntax" not in php_rep.model_dump_json()
    assert php_by["tests"].status == "incomplete"
    assert php_by["dependencies"].status == "incomplete"

    # C#
    cs_dir = tmp_path / "cs_proj"
    cs_dir.mkdir()
    (cs_dir / "Demo.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk"></Project>', encoding="utf-8")
    cs_runner = FakeContainerRunner(
        lambda **kw: (
            ContainerResult(returncode=1, stdout=b"Program.cs(6,13): error CS0103: secret token does not exist\n")
            if "dotnet build" in " ".join(kw["command"])
            else ContainerResult(returncode=1, stdout=b"error NU1101: Unable to find package Foo\n")
        )
    )
    cs_rep = run_checks(cs_dir, ["types", "tests", "dependencies"], runner=cs_runner)
    cs_by = {r.name: r for r in cs_rep.results}
    assert cs_by["types"].status == "failed" and cs_by["types"].issues[0].rule == "CS0103" and cs_by["types"].issues[0].line == 6
    assert "secret token" not in cs_rep.model_dump_json()
    assert cs_by["tests"].status == "incomplete"
    assert cs_by["dependencies"].status == "incomplete"

    # C/C++
    cpp_dir = tmp_path / "cpp_proj"
    cpp_dir.mkdir()
    (cpp_dir / "CMakeLists.txt").write_text("project(demo)\n", encoding="utf-8")
    cpp_runner = FakeContainerRunner(
        lambda **kw: (
            ContainerResult(returncode=1, stdout=b"src/main.cpp:11:nullPointer\n")
            if "cppcheck" in " ".join(kw["command"])
            else ContainerResult(returncode=1, stdout=b"src/main.cpp:4:9: error: secret undeclared\n")
            if "-fsyntax-only" in " ".join(kw["command"])
            else ContainerResult(returncode=0, stdout=b"SENTINEL_NO_TESTS\n")
        )
    )
    cpp_rep = run_checks(cpp_dir, ["lint", "types", "tests", "dependencies"], runner=cpp_runner)
    cpp_by = {r.name: r for r in cpp_rep.results}
    assert cpp_by["lint"].status == "failed" and cpp_by["lint"].issues[0].rule == "nullPointer" and cpp_by["lint"].issues[0].line == 11
    assert cpp_by["types"].status == "failed" and cpp_by["types"].issues[0].rule == "clang-error" and cpp_by["types"].issues[0].line == 4
    assert "secret undeclared" not in cpp_rep.model_dump_json()
    assert cpp_by["tests"].status == "incomplete"
    assert cpp_by["dependencies"].status == "incomplete"


def test_explicit_incomplete_reasons_for_missing_offline_deps_and_unsupported_builds(tmp_path):
    # 1. C++ missing third-party library & custom include without compile_commands.json
    cmake_dir = tmp_path / "cpp_deps"
    cmake_dir.mkdir()
    (cmake_dir / "CMakeLists.txt").write_text("project(demo)\n", encoding="utf-8")
    dep_runner = FakeContainerRunner(
        lambda **kw: (
            ContainerResult(returncode=1, stdout=b"CMake Error: Could NOT find OpenSSL (missing: OPENSSL_CRYPTO_LIBRARY)\n")
            if "cmake" in " ".join(kw["command"])
            else ContainerResult(returncode=1, stdout=b"src/a.cpp:2:10: fatal error: 'my_custom_header.h' file not found\n")
        )
    )
    rep = run_checks(cmake_dir, ["build", "types"], runner=dep_runner)
    by_name = {r.name: r for r in rep.results}
    assert by_name["build"].status == "incomplete"
    assert "Dockerfile.checks.cpp" in by_name["build"].summary
    assert by_name["types"].status == "incomplete"
    assert "compile_commands.json" in by_name["types"].summary

    # 2. Supported Meson vs unsupported C/C++ build systems (Autotools & Bazel)
    meson_dir = tmp_path / "meson_app"
    meson_dir.mkdir()
    (meson_dir / "meson.build").write_text("project('demo', 'cpp')\n", encoding="utf-8")
    assert detect_toolchain(meson_dir).name == "cpp"
    meson_rep = run_checks(meson_dir, ["build", "tests"], runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=0, stdout=b"ok\n")))
    assert meson_rep.results[0].status == "passed"
    assert meson_rep.results[1].status == "passed"

    autotools_dir = tmp_path / "autotools_app"
    autotools_dir.mkdir()
    (autotools_dir / "configure.ac").write_text("AC_INIT([demo], [1.0])\n", encoding="utf-8")
    assert detect_toolchain(autotools_dir).name == "cpp"
    auto_rep = run_checks(autotools_dir, ["build", "tests"], runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=0, stdout=b"SENTINEL_NO_BUILD\nSENTINEL_NO_TESTS\n")))
    assert auto_rep.results[0].status == "incomplete" and "Autotools: configure.ac" in auto_rep.results[0].summary
    assert auto_rep.results[1].status == "incomplete" and "Autotools: configure.ac" in auto_rep.results[1].summary

    gradle_dir = tmp_path / "gradle_app"
    gradle_dir.mkdir()
    (gradle_dir / "build.gradle.kts").write_text("plugins { java }\n", encoding="utf-8")
    assert detect_toolchain(gradle_dir).name == "java"
    gradle_rep = run_checks(
        gradle_dir,
        ["build"],
        runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=1, stdout=b"FAILURE: Build failed. No cached version of org.demo:lib:1.0 available for offline mode.\n")),
    )
    assert gradle_rep.results[0].status == "incomplete" and "Gradle" in gradle_rep.results[0].summary

    bazel_dir = tmp_path / "bazel_app"
    bazel_dir.mkdir()
    (bazel_dir / "BUILD.bazel").write_text("cc_binary(name='app', srcs=['main.cc'])\n", encoding="utf-8")
    bazel_rep = run_checks(bazel_dir, ["build"], runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=0, stdout=b"SENTINEL_NO_BUILD\n")))
    assert bazel_rep.results[0].status == "incomplete" and "Bazel: BUILD.bazel" in bazel_rep.results[0].summary

    # 3. Completely unsupported ecosystem (Haskell stack.yaml)
    hs_dir = tmp_path / "haskell_app"
    hs_dir.mkdir()
    (hs_dir / "stack.yaml").write_text("resolver: lts-22.0\n", encoding="utf-8")
    hs_rep = run_checks(hs_dir, ["lint", "dependencies", "secrets"])
    hs_by = {r.name: r for r in hs_rep.results}
    assert hs_by["lint"].status == "incomplete" and "Haskell: stack.yaml" in hs_by["lint"].summary
    assert hs_by["dependencies"].status == "incomplete" and "Haskell: stack.yaml" in hs_by["dependencies"].summary
    assert hs_by["secrets"].status == "passed"

    # 4. Offline missing packages across Go / Rust / Java / SBT / Ruby / PHP
    go_dir = tmp_path / "go_missing"
    go_dir.mkdir()
    (go_dir / "go.mod").write_text("module example.com/m\n", encoding="utf-8")
    go_inc = run_checks(go_dir, ["build"], runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=1, stdout=b"go: example.com/x@v1.0.0: module lookup disabled by GOPROXY=off\n")))
    assert go_inc.results[0].status == "incomplete" and "Dockerfile.checks.go" in go_inc.results[0].summary

    rs_dir = tmp_path / "rs_missing"
    rs_dir.mkdir()
    (rs_dir / "Cargo.toml").write_text('[package]\nname="m"\nversion="0.1.0"\n', encoding="utf-8")
    rs_inc = run_checks(rs_dir, ["build"], runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=101, stdout=b"error: attempting to make an HTTP request, but --offline was specified\n")))
    assert rs_inc.results[0].status == "incomplete" and "Dockerfile.checks.rust" in rs_inc.results[0].summary

    sbt_dir = tmp_path / "sbt_proj"
    sbt_dir.mkdir()
    (sbt_dir / "build.sbt").write_text('name := "app"\n', encoding="utf-8")
    sbt_inc = run_checks(sbt_dir, ["build"])
    assert sbt_inc.results[0].status == "incomplete" and "SBT (build.sbt)" in sbt_inc.results[0].summary

    rb_dir = tmp_path / "rb_missing"
    rb_dir.mkdir()
    (rb_dir / "Gemfile").write_text("source 'https://rubygems.org'\n", encoding="utf-8")
    rb_inc = run_checks(rb_dir, ["tests"], runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=1, stdout=b"cannot load such file -- rspec (LoadError)\n")))
    assert rb_inc.results[0].status == "incomplete" and "Dockerfile.checks.ruby" in rb_inc.results[0].summary

    php_dir = tmp_path / "php_missing"
    php_dir.mkdir()
    (php_dir / "composer.json").write_text('{"name":"demo/x"}', encoding="utf-8")
    php_inc = run_checks(php_dir, ["tests"], runner=FakeContainerRunner(lambda **kw: ContainerResult(returncode=255, stdout=b"Fatal error: Failed opening required '/tmp/project/vendor/autoload.php'\n")))
    assert php_inc.results[0].status == "incomplete" and "Dockerfile.checks.php" in php_inc.results[0].summary


def test_tightened_container_guard_and_pure_cpp_classifier(tmp_path):
    from sentinel.checks.toolchains import _classify_cpp_container_result

    node_dir = tmp_path / "node_fail"
    node_dir.mkdir()
    (node_dir / "package.json").write_text('{"name":"n"}', encoding="utf-8")
    fail_runner = FakeContainerRunner(
        lambda **kw: (
            ContainerResult(returncode=2, stdout=b"src/app.ts(3,1): error TS2307: Cannot find module './missing'\n")
            if "tsc" in " ".join(kw["command"])
            else ContainerResult(returncode=1, stdout=b"AssertionError: expected user not found\n")
        )
    )
    rep = run_checks(node_dir, ["types", "tests"], runner=fail_runner)
    by_name = {r.name: r for r in rep.results}
    assert by_name["types"].status == "failed" and by_name["types"].issues[0].rule == "TS2307"
    assert by_name["tests"].status == "failed"

    cpp_dir = tmp_path / "cpp_cls"
    cpp_dir.mkdir()
    (cpp_dir / "CMakeLists.txt").write_text("project(x)\n", encoding="utf-8")
    inc_dep = _classify_cpp_container_result(
        "build",
        cpp_dir,
        ContainerResult(returncode=1, stdout=b"/usr/bin/ld: cannot find -lssl\n"),
    )
    assert inc_dep.status == "incomplete" and "Dockerfile.checks.cpp" in inc_dep.summary
    fail_build = _classify_cpp_container_result(
        "build",
        cpp_dir,
        ContainerResult(returncode=2, stdout=b"src/main.cpp:5:1: error: expected ';'\n"),
    )
    assert fail_build.status == "failed"
