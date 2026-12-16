"""A fake pyro backend for tests and machines without KVM.

FakePyro has the same surface Firebox uses from pyro_sdk (sandbox.create/get, Sandbox.exec/write_file/read_file/stop,
close). There is no VM: each "guest" is a temp directory and commands run with the host's /bin/sh, with guest paths
(everything under /firebox) mapped into that directory. Every call is recorded in `log` so tests can check, for
example, that no secret ever reached the guest.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from typing import Any

from pyro_sdk import SandboxNotFoundError
from pyro_sdk.models import ExecResult

from .config import GUEST_DIR


@dataclass
class _Info:
    id: str
    image: str
    state: str = "running"


class FakeSandbox:
    def __init__(self, backend: FakePyro, image: str):
        self.backend = backend
        self.id = "fake-" + uuid.uuid4().hex[:10]
        self.info = _Info(self.id, image)
        self.root = tempfile.mkdtemp(prefix="firebox-guest-")
        for path, content in backend.image_files.items():
            self._write(path, content, mode=0o755)

    def _map(self, guest_path: str) -> str:
        return self.root + guest_path if guest_path.startswith("/") else guest_path

    def _write(self, guest_path: str, content: str | bytes, mode: int | None = None) -> None:
        p = self._map(guest_path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(content.encode() if isinstance(content, str) else content)
        if mode:
            os.chmod(p, mode)

    def _alive(self) -> None:
        if self.id not in self.backend.live:
            raise SandboxNotFoundError(f"sandbox {self.id} not found")

    async def exec(self, command: list[str], *, env=None, workdir=None, timeout=None) -> ExecResult:
        self._alive()
        self.backend.log.append({"op": "exec", "id": self.id, "command": list(command), "env": dict(env or {})})
        for pat in self.backend.fail_exec_on:
            if pat in " ".join(command):
                raise RuntimeError(f"simulated guest failure on {pat!r}")
        mapped = {k: (self._map(v) if v.startswith(GUEST_DIR) else v) for k, v in (env or {}).items()}
        path = f"{self.root}/usr/local/bin:{os.environ.get('PATH', '/usr/bin:/bin')}"
        p = subprocess.run(command, env={"PATH": path, **mapped}, capture_output=True, text=True, timeout=timeout or 60)
        return ExecResult(exit_code=p.returncode, stdout=p.stdout, stderr=p.stderr)

    async def write_file(self, path: str, content: str | bytes) -> int:
        self._alive()
        self.backend.log.append({"op": "write", "id": self.id, "path": path,
                                 "content": content if isinstance(content, str) else content.decode(errors="replace")})
        self._write(path, content)
        return len(content)

    async def read_file(self, path: str) -> bytes:
        self._alive()
        with open(self._map(path), "rb") as f:
            return f.read()

    async def stop(self) -> None:
        self.backend.log.append({"op": "stop", "id": self.id})
        if self.backend.fail_stop > 0:
            self.backend.fail_stop -= 1
            raise RuntimeError("simulated DELETE failure")
        self._alive()
        self.backend.live.pop(self.id, None)
        self.info.state = "stopped"
        shutil.rmtree(self.root, ignore_errors=True)


class _Namespace:
    def __init__(self, backend: FakePyro):
        self.backend = backend

    async def create(self, *, image: str = "default", timeout: int = 3600, **_: Any) -> FakeSandbox:
        if self.backend.fail_create:
            raise RuntimeError("simulated create failure")
        sb = FakeSandbox(self.backend, image)
        self.backend.live[sb.id] = sb
        self.backend.created.append(sb.id)
        self.backend.log.append({"op": "create", "id": sb.id, "image": image, "ttl": timeout})
        return sb

    async def get(self, sandbox_id: str) -> FakeSandbox:
        if sandbox_id not in self.backend.live:
            raise SandboxNotFoundError(f"sandbox {sandbox_id} not found")
        return self.backend.live[sandbox_id]


@dataclass
class FakePyro:
    image_files: dict[str, str] = field(default_factory=dict)  # files baked into the fake "image"
    fail_stop: int = 0          # make the next N stop() calls fail
    fail_create: bool = False
    fail_exec_on: list[str] = field(default_factory=list)
    live: dict[str, FakeSandbox] = field(default_factory=dict)
    created: list[str] = field(default_factory=list)
    log: list[dict[str, Any]] = field(default_factory=list)
    closed: int = 0

    def __post_init__(self):
        self.sandbox = _Namespace(self)

    async def close(self) -> None:
        self.closed += 1

    def guest_text(self) -> str:
        """Everything that was sent into any guest: file contents, commands and environment."""
        parts = []
        for e in self.log:
            parts += [str(e.get("content", "")), " ".join(e.get("command", [])), " ".join(f"{k}={v}" for k, v in e.get("env", {}).items())]
        return "\n".join(parts)
