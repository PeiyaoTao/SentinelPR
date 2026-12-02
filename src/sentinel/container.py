"""Hardened container runner seam: zero host mounts, tar-over-stdin, strict resource/capability limits."""
from dataclasses import dataclass
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
from typing import Mapping, Optional, Protocol
import uuid


@dataclass(frozen=True)
class ContainerResult:
    returncode: int
    stdout: bytes
    timed_out: bool = False
    unavailable: bool = False
    error: Optional[str] = None


def is_docker_available() -> bool:
    """Check whether the Docker daemon is available and accessible."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        res = subprocess.run(
            [docker_bin, "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
        return res.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def is_docker_image_present(image: str) -> bool:
    """Check whether a local prepared Docker image exists without pulling from any registry."""
    if not image or image.startswith("-"):
        return False
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        res = subprocess.run(
            [docker_bin, "image", "inspect", image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False,
        )
        return res.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


class ContainerRunner(Protocol):
    """Port for running untrusted code inside an isolated offline container."""

    def run(
        self,
        *,
        image: str,
        files: Path | Mapping[str, bytes],
        command: list[str],
        timeout: int,
        entrypoint: Optional[str] = None,
        memory: str = "1g",
        cpus: str = "1",
        max_output_bytes: int = 1_000_000,
        tmp_exec: bool = False,
    ) -> ContainerResult:
        ...


def _build_tar_bytes(files: Path | Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        if isinstance(files, Path):
            for path in sorted(files.rglob("*")):
                archive.add(path, arcname=path.relative_to(files).as_posix(), recursive=False)
        else:
            for rel_path, content in sorted(files.items()):
                info = tarfile.TarInfo(name=rel_path)
                info.size = len(content)
                info.mode = 0o644
                archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class DockerContainerRunner:
    """Hardened Docker runner: no host mounts, no network, read-only rootfs, dropped capabilities."""

    def run(
        self,
        *,
        image: str,
        files: Path | Mapping[str, bytes],
        command: list[str],
        timeout: int,
        entrypoint: Optional[str] = None,
        memory: str = "1g",
        cpus: str = "1",
        max_output_bytes: int = 1_000_000,
        tmp_exec: bool = False,
    ) -> ContainerResult:
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return ContainerResult(returncode=125, stdout=b"", unavailable=True, error="Docker binary not installed")

        container_name = "sentinel-exec-" + uuid.uuid4().hex
        tmpfs_opts = "rw,nosuid,nodev,exec,size=512m,mode=1777" if tmp_exec else "rw,nosuid,nodev,noexec,size=512m,mode=1777"
        docker_cmd = [
            docker_bin,
            "run",
            "--rm",
            "-i",
            "--pull=never",
            "--name",
            container_name,
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=128",
            f"--memory={memory}",
            f"--cpus={cpus}",
            "--user=65534:65534",
            f"--tmpfs=/tmp:{tmpfs_opts}",
            "--log-driver=none",
        ]
        if entrypoint:
            docker_cmd.append(f"--entrypoint={entrypoint}")
        docker_cmd.append(image)
        docker_cmd.extend(command)

        tar_payload = _build_tar_bytes(files)
        import tempfile

        try:
            with tempfile.TemporaryFile() as archive_file, tempfile.TemporaryFile() as output:
                archive_file.write(tar_payload)
                archive_file.seek(0)
                proc = subprocess.run(
                    docker_cmd,
                    stdin=archive_file,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    timeout=timeout,
                    check=False,
                )
                output.seek(0)
                raw = output.read(max_output_bytes + 1)
        except FileNotFoundError:
            return ContainerResult(returncode=125, stdout=b"", unavailable=True, error="Docker binary not installed")
        except subprocess.TimeoutExpired:
            subprocess.run([docker_bin, "rm", "-f", container_name], capture_output=True, timeout=30, check=False)
            return ContainerResult(returncode=124, stdout=b"", timed_out=True, error=f"Timed out after {timeout}s")
        except (subprocess.SubprocessError, OSError) as exc:
            return ContainerResult(returncode=125, stdout=b"", error=str(exc))

        text_lower = raw.decode("utf-8", errors="replace").lstrip().lower()
        if proc.returncode != 0 and text_lower.startswith((
            "failed to connect to the docker api",
            "docker: error during connect",
            "error during connect",
            "cannot connect to the docker daemon",
        )):
            return ContainerResult(returncode=proc.returncode, stdout=raw, unavailable=True, error="Docker daemon unavailable")

        return ContainerResult(returncode=proc.returncode, stdout=raw)


class FakeContainerRunner:
    """In-memory adapter for unit tests without spawning Docker."""

    def __init__(self, handler=None):
        self.handler = handler
        self.calls: list[dict] = []

    def run(
        self,
        *,
        image: str,
        files: Path | Mapping[str, bytes],
        command: list[str],
        timeout: int,
        entrypoint: Optional[str] = None,
        memory: str = "1g",
        cpus: str = "1",
        max_output_bytes: int = 1_000_000,
        tmp_exec: bool = False,
    ) -> ContainerResult:
        self.calls.append({
            "image": image,
            "files": files,
            "command": list(command),
            "timeout": timeout,
            "entrypoint": entrypoint,
            "memory": memory,
            "cpus": cpus,
            "max_output_bytes": max_output_bytes,
            "tmp_exec": tmp_exec,
        })
        if self.handler is not None:
            return self.handler(
                image=image,
                files=files,
                command=command,
                timeout=timeout,
                entrypoint=entrypoint,
                memory=memory,
                cpus=cpus,
                max_output_bytes=max_output_bytes,
            )
        return ContainerResult(returncode=0, stdout=b"")
