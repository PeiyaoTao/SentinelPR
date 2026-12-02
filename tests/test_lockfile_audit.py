"""Pure-static lockfile parsers and fail-closed CVE auditing tests."""

import json

from sentinel.checks.lockfile_audit import (
    FakeVulnerabilityQuerier,
    LocalOSVDatabaseQuerier,
    audit_lockfile,
    parse_cargo_lock,
    parse_composer_lock,
    parse_conan_lock,
    parse_gemfile_lock,
    parse_go_sum,
    parse_maven_pom,
    parse_npm_lockfile,
    parse_nuget_packages_lock,
    parse_vcpkg_manifest,
)


def test_static_lockfile_parsers(tmp_path):
    pkg_lock = tmp_path / "package-lock.json"
    pkg_lock.write_text(
        json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "web", "version": "1.0.0"},
                "node_modules/lodash": {"version": "4.17.20"},
                "node_modules/@scope/pkg": {"version": "2.1.0"},
            },
        }),
        encoding="utf-8",
    )
    npm_pins = parse_npm_lockfile(pkg_lock)
    assert [(p.ecosystem, p.name, p.version) for p in npm_pins] == [
        ("npm", "@scope/pkg", "2.1.0"),
        ("npm", "lodash", "4.17.20"),
    ]

    go_sum = tmp_path / "go.sum"
    go_sum.write_text(
        "golang.org/x/net v0.17.0 h1:abc=\n"
        "golang.org/x/net v0.17.0/go.mod h1:def=\n"
        "github.com/pkg/errors v0.9.1+incompatible h1:ghi=\n",
        encoding="utf-8",
    )
    go_pins = parse_go_sum(go_sum)
    assert [(p.ecosystem, p.name, p.version) for p in go_pins] == [
        ("Go", "github.com/pkg/errors", "0.9.1"),
        ("Go", "golang.org/x/net", "0.17.0"),
    ]

    cargo_lock = tmp_path / "Cargo.lock"
    cargo_lock.write_text(
        'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.197"\n',
        encoding="utf-8",
    )
    cargo_pins = parse_cargo_lock(cargo_lock)
    assert [(p.ecosystem, p.name, p.version) for p in cargo_pins] == [("crates.io", "serde", "1.0.197")]

    pom = tmp_path / "pom.xml"
    pom.write_text(
        "<project><properties><jackson.version>2.15.0</jackson.version></properties>"
        "<dependencies>"
        "<dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>${jackson.version}</version></dependency>"
        "<dependency><groupId>org.example</groupId><artifactId>unpinned</artifactId><version>${missing.ver}</version></dependency>"
        "</dependencies></project>",
        encoding="utf-8",
    )
    maven_pins, unresolved = parse_maven_pom(pom)
    assert [(p.ecosystem, p.name, p.version) for p in maven_pins] == [
        ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.15.0"),
    ]
    assert unresolved == ["org.example:unpinned"]


def test_audit_lockfile_with_local_osv_db_and_fake_querier(tmp_path, monkeypatch):
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}),
        encoding="utf-8",
    )
    # Without DB or opt-in online flag -> fail-closed incomplete
    monkeypatch.delenv("SENTINEL_OSV_DB_PATH", raising=False)
    monkeypatch.delenv("SENTINEL_OSV_ONLINE", raising=False)
    no_db = audit_lockfile(tmp_path, ecosystem="npm")
    assert no_db.status == "incomplete"

    # With local offline OSV DB -> detects CVE deterministically
    db_file = tmp_path / "osv.json"
    db_file.write_text(
        json.dumps({
            "npm:lodash": [
                {"id": "GHSA-35jh-r3h4-6jhm", "affected_versions": ["4.17.20"], "fixed_versions": ["4.17.21"]},
            ]
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("SENTINEL_OSV_DB_PATH", str(db_file))
    failed = audit_lockfile(tmp_path, ecosystem="npm")
    assert failed.status == "failed"
    assert failed.issues[0].rule == "GHSA-35jh-r3h4-6jhm"
    assert "4.17.21" in failed.issues[0].message

    # Clean match via FakeVulnerabilityQuerier -> passed
    clean = audit_lockfile(tmp_path, ecosystem="npm", querier=FakeVulnerabilityQuerier({}))
    assert clean.status == "passed"
    assert isinstance(LocalOSVDatabaseQuerier(db_file), LocalOSVDatabaseQuerier)


def test_polyglot_lockfiles_ruby_php_csharp_cpp(tmp_path):
    gemfile_lock = tmp_path / "Gemfile.lock"
    gemfile_lock.write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n    nokogiri (1.16.2-x86_64-linux)\n",
        encoding="utf-8",
    )
    rb_pins = parse_gemfile_lock(gemfile_lock)
    assert [(p.ecosystem, p.name, p.version) for p in rb_pins] == [
        ("RubyGems", "nokogiri", "1.16.2"),
        ("RubyGems", "rack", "2.2.8"),
    ]
    rb_res = audit_lockfile(
        tmp_path,
        ecosystem="rubygems",
        querier=FakeVulnerabilityQuerier({("rack", "2.2.8"): [("GHSA-rack-1", ("2.2.9",))]}),
    )
    assert rb_res.status == "failed" and rb_res.issues[0].rule == "GHSA-rack-1"

    composer_lock = tmp_path / "composer.lock"
    composer_lock.write_text(
        json.dumps({
            "packages": [{"name": "symfony/http-foundation", "version": "v6.4.3"}],
            "packages-dev": [{"name": "phpunit/phpunit", "version": "10.5.0"}],
        }),
        encoding="utf-8",
    )
    php_pins = parse_composer_lock(composer_lock)
    assert [(p.ecosystem, p.name, p.version) for p in php_pins] == [
        ("Packagist", "phpunit/phpunit", "10.5.0"),
        ("Packagist", "symfony/http-foundation", "6.4.3"),
    ]
    assert audit_lockfile(tmp_path, ecosystem="packagist", querier=FakeVulnerabilityQuerier({})).status == "passed"

    nuget_lock = tmp_path / "packages.lock.json"
    nuget_lock.write_text(
        json.dumps({"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"resolved": "13.0.1"}}}}),
        encoding="utf-8",
    )
    nu_pins = parse_nuget_packages_lock(nuget_lock)
    assert [(p.ecosystem, p.name, p.version) for p in nu_pins] == [("NuGet", "Newtonsoft.Json", "13.0.1")]
    nu_res = audit_lockfile(
        tmp_path,
        ecosystem="nuget",
        querier=FakeVulnerabilityQuerier({("Newtonsoft.Json", "13.0.1"): [("GHSA-5crp-9r3c-p9vr", ("13.0.2",))]}),
    )
    assert nu_res.status == "failed" and nu_res.issues[0].path == "packages.lock.json"

    conan_lock = tmp_path / "conan.lock"
    conan_lock.write_text(json.dumps({"requires": ["openssl/3.0.12#abc"]}), encoding="utf-8")
    conan_pins = parse_conan_lock(conan_lock)
    assert [(p.ecosystem, p.name, p.version) for p in conan_pins] == [("ConanCenter", "openssl", "3.0.12")]
    assert audit_lockfile(tmp_path, ecosystem="cpp", querier=FakeVulnerabilityQuerier({})).status == "passed"

    vcpkg = tmp_path / "vcpkg.json"
    vcpkg.write_text(json.dumps({"overrides": [{"name": "zlib", "version-string": "1.3.1"}]}), encoding="utf-8")
    assert [(p.ecosystem, p.name, p.version) for p in parse_vcpkg_manifest(vcpkg)] == [("vcpkg", "zlib", "1.3.1")]
