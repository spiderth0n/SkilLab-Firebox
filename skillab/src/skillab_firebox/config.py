"""Firebox settings. Everything has a default; override with FIREBOX_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

GUEST_DIR = "/firebox"  # everything Firebox puts in the guest lives under here


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass
class FireboxConfig:
    pyro_url: str = field(default_factory=lambda: _env("FIREBOX_PYRO_URL", _env("PYRO_BASE_URL", "http://localhost:8080")))
    # The pyro API key authenticates the host to pyro-server. It is a host secret and never enters a guest.
    pyro_api_key: str = field(default_factory=lambda: _env("FIREBOX_PYRO_API_KEY", _env("PYRO_API_KEY", "")))
    image: str = field(default_factory=lambda: _env("FIREBOX_IMAGE", "minimal"))
    ttl: int = field(default_factory=lambda: int(_env("FIREBOX_TTL", "300")))
    exec_timeout: int = field(default_factory=lambda: int(_env("FIREBOX_EXEC_TIMEOUT", "120")))
    # Where the host secret proxy listens and how the guest reaches it. pyro guests sit on bridge fcbr0 and
    # reach the host at the bridge gateway 172.16.0.1 (see internal/sandbox/manager.go).
    proxy_bind: str = field(default_factory=lambda: _env("FIREBOX_PROXY_BIND", "172.16.0.1"))
    proxy_port: int = field(default_factory=lambda: int(_env("FIREBOX_PROXY_PORT", "0")))
    proxy_guest_host: str = field(default_factory=lambda: _env("FIREBOX_PROXY_GUEST_HOST", "172.16.0.1"))
    # MalSkill in the guest: "auto" uses skillab-malskill if the image has it, else uploads the bundled stub;
    # "require" fails if the image lacks the real scanner; "stub" always uses the stub; "off" skips the scan.
    malskill: str = field(default_factory=lambda: _env("FIREBOX_MALSKILL", "auto"))
    # Verdict that blocks the run. "malicious" (default) or "suspicious".
    block_on: str = field(default_factory=lambda: _env("FIREBOX_BLOCK_ON", "malicious"))
