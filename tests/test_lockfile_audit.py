"""Pure-static lockfile parsers and fail-closed CVE auditing tests."""

import json

from sentinel.checks.lockfile_audit import (
    FakeVulnerabilityQuerier,
    LocalOSVDatabaseQuerier,
    audit_lockfile,
    parse_cargo_lock,
    parse_go_sum,
    parse_maven_pom,
    parse_npm_lockfile,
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
