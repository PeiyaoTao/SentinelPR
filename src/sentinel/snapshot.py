"""Unified bounded snapshots: working trees, immutable Git blobs, path guards, and test classification."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from typing import Dict, List, Optional, Tuple

EXCLUDED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
}

MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 32_000_000
MAX_SNAPSHOT_FILES = 5000


def is_link(path: Path) -> bool:
    """Detect symlinks and Windows reparse points without following them."""
    if not (path.exists() or path.is_symlink()):
        return False
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def is_test_file(path: str) -> bool:
    """Canonical test-file classifier used across repository indexing and PR risk analysis."""
    norm = path.replace("\\", "/").lower()
    parts = norm.split("/")
    filename = parts[-1]
    in_test_dir = any(p in {"tests", "test", "__tests__"} for p in parts[:-1])
    is_test_filename = filename.startswith("test_") or filename.endswith("_test.py") or filename == "test.py"
    return in_test_dir or is_test_filename


def list_working_tree_files(root: Path, *, require_git_if_marker: bool = True) -> tuple[list[str], list[str]]:
    """Enumerate files honoring .gitignore when Git is available; never follow symlinks."""
    omitted: list[str] = []
    git_bin = shutil.which("git")
    if git_bin:
        proc = subprocess.run(
            [git_bin, "-C", str(root), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if proc.returncode == 0:
            listed = subprocess.run(
                [git_bin, "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."],
                capture_output=True,
                timeout=30,
                check=True,
            )
            paths = sorted(set(os.fsdecode(p) for p in listed.stdout.split(b"\0") if p))
            return paths, omitted
        if "not a git repository" not in proc.stderr.lower():
            raise RuntimeError(f"Git could not enumerate the target; refusing to bypass ignore rules: {proc.stderr.strip()}")
    elif require_git_if_marker and any((parent / ".git").exists() for parent in (root, *root.parents)):
        raise RuntimeError("Git is required to honor this repository's ignore rules.")

    paths = []

    def fail_walk(error: OSError) -> None:
        raise error

    for parent, directories, files in os.walk(root, followlinks=False, onerror=fail_walk):
        omitted.extend(
            (Path(parent) / d).relative_to(root).as_posix()
            for d in directories
            if d not in EXCLUDED_DIRECTORIES and is_link(Path(parent) / d)
        )
        directories[:] = sorted(
            d for d in directories if d not in EXCLUDED_DIRECTORIES and not is_link(Path(parent) / d)
        )
        paths.extend((Path(parent) / f).relative_to(root).as_posix() for f in files)
    paths.sort()
    return paths, omitted


def copy_bounded_snapshot(
    root: Path,
    destination: Path,
    *,
    max_file: int = MAX_FILE_BYTES,
    max_total: int = MAX_TOTAL_BYTES,
    max_files: int = MAX_SNAPSHOT_FILES,
) -> tuple[str, list[str]]:
    """Copy a bounded, link-free snapshot of root into destination and return (sha256, omitted)."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Snapshot target must be a directory")
    paths, omitted = list_working_tree_files(root, require_git_if_marker=False)
    total = 0
    copied = 0
    digest = hashlib.sha256()
    for relative in paths:
        path = Path(relative)
        if any(part in EXCLUDED_DIRECTORIES for part in path.parts):
            continue
        source = root / path
        if (
            path.is_absolute()
            or ".." in path.parts
            or any(is_link(p) for p in [source, *source.parents] if p != root and root in p.parents)
        ):
            omitted.append(relative)
            continue
        try:
            size = source.stat().st_size
            if size > max_file or total + size > max_total or copied >= max_files:
                omitted.append(relative)
                continue
            data = source.read_bytes()
            if len(data) > max_file or total + len(data) > max_total:
                omitted.append(relative)
                continue
        except OSError:
            omitted.append(relative)
            continue
        total += len(data)
        copied += 1
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o755 if source.stat().st_mode & 0o111 else 0o644)
        digest.update(relative.encode("utf-8", errors="surrogateescape") + b"\0" + hashlib.sha256(data).digest())
    return digest.hexdigest(), omitted


def git(root: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, timeout=60).stdout


def commit(root: Path, revision: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", revision):
        raise ValueError("Expected a full immutable commit SHA")
    return git(root, "rev-parse", "--verify", revision + "^{commit}").decode().strip()


def tree(root: Path, sha: str) -> dict[str, tuple[str, str]]:
    entries = {}
    for entry in git(root, "ls-tree", "-r", "-z", sha).split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, kind, oid = metadata.decode().split()
        path = name.decode("utf-8")
        entries[path] = (mode, oid) if kind == "blob" else (mode, "")
    return entries


def read_tree(root: Path, entries: dict[str, tuple[str, str]]) -> tuple[dict[str, bytes], list[str]]:
    contents: dict[str, bytes] = {}
    omitted = []
    total = 0
    for path, (mode, oid) in entries.items():
        relative = Path(path)
        if (
            mode not in ("100644", "100755")
            or relative.is_absolute()
            or ".." in relative.parts
            or any(p.lower() == ".git" for p in relative.parts)
            or "\\" in path
            or ":" in path
        ):
            omitted.append(path)
            continue
        size = int(git(root, "cat-file", "-s", oid))
        if size > MAX_FILE_BYTES or total + size > MAX_TOTAL_BYTES or len(contents) >= MAX_SNAPSHOT_FILES:
            omitted.append(path)
            continue
        data = git(root, "cat-file", "blob", oid)
        total += len(data)
        contents[path] = data
    return contents, omitted


@dataclass
class PRSnapshot:
    head_sha: str
    base_sha: str
    merge_base: str
    diff: str
    head_files: dict[str, str]
    base_files: dict[str, str]
    uninspected: list[str]


def load_pr_snapshot(root: Path, base_sha: str, head_sha: str) -> PRSnapshot:
    head = commit(root, head_sha)
    base = commit(root, base_sha)
    merge_base = git(root, "merge-base", base, head).decode().strip()
    diff = git(root, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", merge_base, head, "--").decode(
        "utf-8", errors="replace"
    )
    changed = [
        p.decode("utf-8")
        for p in git(root, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z", merge_base, head, "--").split(b"\0")
        if p
    ]
    head_tree, base_tree = tree(root, head), tree(root, merge_base)
    heads, head_omitted = read_tree(root, {p: head_tree[p] for p in changed if p in head_tree})
    bases, base_omitted = read_tree(root, {p: base_tree[p] for p in changed if p in base_tree})

    def decode(files: dict[str, bytes]) -> tuple[dict[str, str], list[str]]:
        result = {}
        skipped = []
        for path, data in files.items():
            try:
                if b"\0" in data:
                    raise ValueError("Binary file")
                result[path] = data.decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                skipped.append(path)
        return result, skipped

    head_text, head_binary = decode(heads)
    base_text, base_binary = decode(bases)
    return PRSnapshot(
        head,
        base,
        merge_base,
        diff,
        head_text,
        base_text,
        sorted(set(head_omitted + base_omitted + head_binary + base_binary)),
    )


def load_delta_files(root: Path, before_sha: str, head_sha: str) -> list[str]:
    """Return changed file paths between before_sha and head_sha for incremental synchronize reviews."""
    if not before_sha or set(before_sha) == {"0"}:
        return []
    try:
        before = commit(root, before_sha)
        head = commit(root, head_sha)
        raw = git(root, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z", before, head, "--")
    except (ValueError, subprocess.CalledProcessError, OSError):
        return []
    return [p.decode("utf-8", errors="replace") for p in raw.split(b"\0") if p]


def materialize_commit(root: Path, sha: str, destination: Path) -> list[str]:
    entries = tree(root, commit(root, sha))
    contents, omitted = read_tree(root, entries)
    for relative, data in contents.items():
        path = destination / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o755 if entries[relative][0] == "100755" else 0o644)
    return omitted


def load_cli_git_diff(diff_command: list[str], base_ref: Optional[str] = None) -> Tuple[str, Dict[str, str], Dict[str, str]]:
    """Run a git diff command and load head/base files safely."""
    diff_proc = subprocess.run(
        diff_command,
        capture_output=True,
        text=True,
        check=True,
        encoding="utf-8",
        errors="replace",
    )
    name_proc = subprocess.run(
        [*diff_command, "--name-only"],
        capture_output=True,
        text=True,
        check=True,
        encoding="utf-8",
        errors="replace",
    )
    changed_paths = [p.strip() for p in name_proc.stdout.splitlines() if p.strip()]
    head_files: Dict[str, str] = {}
    base_files: Dict[str, str] = {}
    root = Path.cwd().resolve()

    if base_ref:
        for path in changed_paths:
            h_proc = subprocess.run(["git", "show", f"HEAD:{path}"], capture_output=True, text=True, check=False)
            if h_proc.returncode == 0:
                head_files[path] = h_proc.stdout
            b_proc = subprocess.run(["git", "show", f"{base_ref}:{path}"], capture_output=True, text=True, check=False)
            if b_proc.returncode == 0:
                base_files[path] = b_proc.stdout
    else:
        for path in changed_paths:
            candidate = Path(path)
            if candidate.exists() and candidate.is_file() and not is_link(candidate):
                resolved = candidate.resolve()
                if resolved.is_relative_to(root):
                    head_files[path] = resolved.read_text(encoding="utf-8", errors="replace")
            b_proc = subprocess.run(["git", "show", f"HEAD:{path}"], capture_output=True, text=True, check=False)
            if b_proc.returncode == 0:
                base_files[path] = b_proc.stdout
    return diff_proc.stdout, head_files, base_files
