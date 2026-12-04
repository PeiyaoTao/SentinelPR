# Executable project validation

[Back to README](../README.md) · [Outcome meanings](reports.md) · [GitHub execution](github-actions.md)

Repository review is static by default. `--checks` explicitly runs validation tools and attaches their results to the final report. Locally it requires `--repo`; the GitHub PR entry point runs checks against the full immutable head snapshot. Use `--toolchain auto|python|node|go|rust|java|kotlin|swift|scala|dart|elixir|zig|ruby|php|csharp|cpp|lua|shell|solidity|iac` to select or override the ecosystem adapter (`auto` inspects language manifests such as `pyproject.toml`, `go.mod`, `Cargo.toml`, `gradle.lockfile`, `Package.swift`, `build.sbt`, `pom.xml`, `pubspec.yaml`, `mix.exs`, `build.zig`, `*.csproj`, `Gemfile`, `composer.json`, `package.json`, `foundry.toml`, `CMakeLists.txt`, `Dockerfile`, `*.tf`, `*.sql`).

## Prepare and run

For this SentinelPR checkout, with Docker running:

```sh
python -m pip install -e ".[dev,checks]"
docker build -f Dockerfile.checks -t sentinel-checks:local .
docker build -f Dockerfile.checks.node -t sentinel-checks-node:local .
docker build -f Dockerfile.checks.go -t sentinel-checks-go:local .
docker build -f Dockerfile.checks.rust -t sentinel-checks-rust:local .
docker build -f Dockerfile.checks.java -t sentinel-checks-java:local .
docker build -f Dockerfile.checks.ruby -t sentinel-checks-ruby:local .
docker build -f Dockerfile.checks.php -t sentinel-checks-php:local .
docker build -f Dockerfile.checks.csharp -t sentinel-checks-csharp:local .
docker build -f Dockerfile.checks.cpp -t sentinel-checks-cpp:local .
python -m sentinel.cli --repo . --provider heuristics --checks all --markdown review.md --sarif review.sarif
```

The repository ships 20 hardened offline images (`Dockerfile.checks`, `Dockerfile.checks.{node,go,rust,java,kotlin,swift,scala,dart,elixir,zig,ruby,php,csharp,cpp,lua,shell,solidity,iac}`, plus optional `Dockerfile.checks.flutter`) covering all 26 registered languages/DSLs for offline checks and isolated reproduction sandboxes (`execute_test_script`). Extended adapters fail closed as `incomplete` when platform/external limits apply (e.g., Apple `UIKit`/`SwiftUI`/`AppKit` on Linux Swift containers, Flutter SDK projects without `sentinel-checks-flutter:local`, uncached Gradle/SBT builds, external Solidity imports, or Terraform `plan`/live DB migrations). Supply custom tags with `--check-image YOUR_IMAGE`; the runner never installs packages or runs `postinstall` hooks while executing the target.

```sh
python -m sentinel.cli --repo . --provider heuristics --checks dependencies,secrets
python -m sentinel.cli --repo . --provider heuristics --checks lint,types,tests,build --check-timeout 300
python -m sentinel.cli --repo /path/to/ts-app --toolchain node --checks lint,types,tests
python -m sentinel.cli --repo /path/to/go-mod --toolchain go --checks lint,types,tests,build
python -m sentinel.cli --repo /path/to/rust-crate --toolchain rust --checks lint,types,tests,build
python -m sentinel.cli --repo /path/to/maven-app --toolchain java --checks types,tests,build
python -m sentinel.cli --repo /path/to/ruby-app --toolchain ruby --checks lint,types,tests
python -m sentinel.cli --repo /path/to/php-app --toolchain php --checks lint,tests
python -m sentinel.cli --repo /path/to/dotnet-app --toolchain csharp --checks lint,types,tests,build
python -m sentinel.cli --repo /path/to/cpp-app --toolchain cpp --checks lint,types,tests,build
```

| Check | Python (`python`) | Node / TS (`node`) | Go (`go`) | Rust (`rust`) | Java (`java`) | Ruby (`ruby`) | PHP (`php`) | C# (`csharp`) | C / C++ (`cpp`) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `lint` | Ruff | ESLint (`--format json`) | `go vet ./...` | `cargo clippy --offline` | `mvn -B -o` / `gradle --offline` | `ruby -wc` | `php -l` | `dotnet build --source /opt/nuget` | `cppcheck` |
| `types` | mypy | `tsc` / `vue-tsc` / `svelte-check` | `go build ./...` | `cargo check --offline` | `mvn -B -o` / `gradle --offline` | `ruby -c` | `php -l` | `dotnet build --source /opt/nuget` | `clang/clang++ -fsyntax-only` |
| `tests` | pytest | `npm test` (`CI=true`) | `go test -count=1 ./...` | `cargo test --offline` | `mvn -B -o test` / `gradle --offline test` | `ruby -Ilib:test:spec` | `phpunit` / standalone assertions | `dotnet test --source /opt/nuget` | `ctest` / `meson test` / `make test` |
| `build` | `python -m build --no-isolation` | `tsc` / `vue-tsc` / `svelte-check` | `go build ./...` | `cargo build --offline` | `mvn -B -o package` / `gradle --offline assemble` | `ruby -c` | `php -l` | `dotnet build --source /opt/nuget` | `cmake` / `meson+ninja` / `make` |
| `dependencies` | `pip-audit` | Static `package-lock.json` → OSV | Static `go.sum` → OSV | Static `Cargo.lock` → OSV | Static `pom.xml` → OSV | Static `Gemfile.lock` → OSV | Static `composer.lock` → OSV | Static `packages.lock.json` → OSV | Static `conan.lock` / `vcpkg.json` → OSV |
| `secrets` | Universal | Universal | Universal | Universal | Universal | Universal | Universal | Universal | Universal |

Extended toolchains (`kotlin`, `swift`, `scala`, `dart`, `elixir`, `zig`, `lua`, `shell`, `solidity`, `iac`):
- Compilers / linters in offline containers: `kotlinc` + JUnit 5 / Gradle offline, `swift build` / `swiftc` (non-Apple SDK targets), `scalac` + JUnit 5 (with SBT `build.sbt` fail-closed boundary), `dart analyze` / `dart test` (or `flutter analyze` / `flutter test --no-pub` with optional `Dockerfile.checks.flutter`), `mix` / `elixirc`, `zig ast-check` / `zig build` / `zig test`, `luac -p` / `lua`, `shellcheck` / `bash -n`, Foundry `forge build`/`forge test --offline` + `solcjs`, and `hadolint` + `tflint` + `sqlfluff` (ANSI/PostgreSQL/MySQL).
- Pure-static lockfile CVE parsers also cover `gradle.lockfile` (`Maven`), `Package.resolved` (`SwiftURL`), `pubspec.lock` (`Pub`), `mix.lock` (`Hex`), and `build.zig.zon` (`Zig`).

## Execution boundaries

Lint, types, tests, and build run as an unprivileged user in disposable, network-disabled containers. A snapshot is streamed through standard input, with no host mounts. The runner applies a read-only root filesystem, temporary storage, resource limits, and a timeout. It uses an existing local image rather than pulling one during the check.

Image preparation is a separate operation that installs dependencies and can use the network. Build the image from trusted inputs. Before executing tools, the container checks installed versions against supplied pins and declared runtime/build requirements. Missing or mismatched dependencies produce an incomplete result.

The runner withholds raw tool output because tests and build hooks can print source or credentials. It exports supported diagnostic codes and locations. Run a tool directly only in a checkout you trust when you need its full output.

Validation snapshots are limited to 5,000 files, 2 MB per file, and 32 MB total. They omit dependency/build/VCS directories and do not follow links. Relevant linked, unreadable, or over-budget files make otherwise passing checks incomplete. Git-tracked files are included even when ignored; ignored untracked files are excluded.

## Dependency and secret scanning

Dependency scanning runs without Docker. It sends package names and versions from a sanitized temporary requirements file to the vulnerability service. `--requirements PATH` selects the pins file relative to the target; the default is [requirements-audit.txt](../requirements-audit.txt).

Supported input is exact `name==version` pins and comments. Ranges, URL/VCS requirements, recursive includes, hashes, and environment markers currently produce an incomplete result. Include transitive dependencies: a clean audit of incomplete pins cannot establish that the full dependency graph is clear.

To refresh this project's pins, install `pip-tools` separately, review the regenerated file, then rebuild the image:

```sh
pip-compile --extra dev --extra checks --strip-extras --no-emit-index-url --no-emit-trusted-host --output-file requirements-audit.txt pyproject.toml
```

Secret scanning also needs no Docker or network. It recognizes private-key headers and selected GitHub, AWS, and Slack patterns. It scans the current snapshot, not Git history or every credential format. Results contain locations and rule identifiers without credential values.

## Troubleshooting

| Reported condition | Next step |
| --- | --- |
| Docker unavailable | Start a usable Docker engine; the runner does not fall back to host execution |
| Check image or tool unavailable | Build the prepared image and verify its tag and installed tools |
| Prepared dependencies do not match | Update the trusted image for the target's pins and declared requirements |
| Tests did not complete | Inspect collection/configuration errors or missing offline fixtures; zero collected tests is incomplete |
| Check timed out | Investigate the workload, then adjust `--check-timeout` if appropriate |
| Dependency scan incomplete | Check exact-pin syntax, pin completeness, and network access |
| Source omitted from snapshot | Resolve read/link/budget limitations before treating passing tools as a complete run |
| Unsupported ecosystem / build system / missing third-party libraries | Check the reported `incomplete` reason (e.g. `Meson`/`Bazel`/`Swift` or missing headers/gems/crates); derive a project-specific image from the base Dockerfile and pass `--check-image` |

A test assertion failure or build failure is a failed check. Collection errors, missing environments, and incomplete execution do not establish a code defect. Unsupported programming languages modified in a PR are explicitly listed under **Incomplete Analysis** (`INCOMPLETE_REVIEW`) with their file extensions rather than silently skipped. See [reports](reports.md) for how tool status affects the final outcome.

PR reproduction tests run through the [sandbox harness](../src/sentinel/harness/sandbox.py) backed by the unified hardened [container runner](../src/sentinel/container.py). It streams the minimal reproduction script over standard input (`tar` without host mounts) into a `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges` container and defaults to `sentinel-checks:local` (configurable via `SENTINEL_SANDBOX_IMAGE` or `SentinelConfig.sandbox_image`). It does not install `pytest` at runtime, so reproduction fails setup if the selected image lacks `pytest`. Repository review never invokes this reproduction stage.
