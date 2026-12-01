# Executable project validation

[Back to README](../README.md) · [Outcome meanings](reports.md) · [GitHub execution](github-actions.md)

Repository review is static by default. `--checks` explicitly runs validation tools and attaches their results to the final report. Locally it requires `--repo`; the GitHub PR entry point runs checks against the full immutable head snapshot. Use `--toolchain auto|python|node|go` to select or override the ecosystem adapter (`auto` inspects `pyproject.toml`, `go.mod`, and `package.json`).

## Prepare and run

For this SentinelPR checkout, with Docker running:

```sh
python -m pip install -e ".[dev,checks]"
docker build -f Dockerfile.checks -t sentinel-checks:local .
python -m sentinel.cli --repo . --provider heuristics --checks all --markdown review.md --sarif review.sarif
```

The maintained [Dockerfile.checks](../Dockerfile.checks) prepares this project's pinned Python dependencies. Other ecosystems require their own trusted offline image (`sentinel-checks-node:local` for Node/TS, `sentinel-checks-go:local` for Go) containing pre-installed tools and vendored/cached dependencies; supply custom tags with `--check-image YOUR_IMAGE`. The runner never installs packages or runs `postinstall` hooks while executing the target.

```sh
python -m sentinel.cli --repo . --provider heuristics --checks dependencies,secrets
python -m sentinel.cli --repo . --provider heuristics --checks lint,types,tests,build --check-timeout 300
python -m sentinel.cli --repo /path/to/ts-app --toolchain node --check-image sentinel-checks-node:local --checks lint,types,tests
python -m sentinel.cli --repo /path/to/go-mod --toolchain go --check-image sentinel-checks-go:local --checks lint,types,tests,build
```

| Check | Python (`python`) | Node / TypeScript (`node`) | Go (`go`) |
| --- | --- | --- | --- |
| `lint` | Ruff (`--output-format json`) | ESLint (`--format json`) | `go vet ./...` |
| `types` | mypy (`--no-incremental`) | `tsc --noEmit` | `go build ./...` |
| `tests` | pytest (`--tb=no -q`) | `npm test -- --run` (`CI=true`) | `go test -count=1 ./...` |
| `build` | `python -m build --no-isolation` | `tsc --noEmit` | `go build -o /tmp/sentinel-go-build ./...` |
| `dependencies` | `pip-audit` on exact `==` pins | Requires `package-lock.json`; fail-closed `incomplete` if offline CVE DB absent | Requires `go.sum`; fail-closed `incomplete` if offline CVE DB absent |
| `secrets` | Universal local patterns | Universal local patterns | Universal local patterns |

### Example hardened multi-language offline images

```dockerfile
# Example: Dockerfile.checks.node (prepare dependencies at image-build time, never at runtime)
FROM node:20-slim
WORKDIR /opt/tools
RUN npm install -g eslint typescript
USER 65534:65534
```

```dockerfile
# Example: Dockerfile.checks.go (run with GOPROXY=off GOSUMDB=off inside --network=none)
FROM golang:1.22-alpine
USER 65534:65534
```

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

A test assertion failure or build failure is a failed check. Collection errors, missing environments, and incomplete execution do not establish a code defect. See [reports](reports.md) for how tool status affects the final outcome.

PR reproduction tests run through the [sandbox harness](../src/sentinel/harness/sandbox.py) backed by the unified hardened [container runner](../src/sentinel/container.py). It streams the minimal reproduction script over standard input (`tar` without host mounts) into a `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges` container and defaults to `sentinel-checks:local` (configurable via `SENTINEL_SANDBOX_IMAGE` or `SentinelConfig.sandbox_image`). It does not install `pytest` at runtime, so reproduction fails setup if the selected image lacks `pytest`. Repository review never invokes this reproduction stage.
