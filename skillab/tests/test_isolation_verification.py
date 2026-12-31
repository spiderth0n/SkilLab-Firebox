"""Isolation verification suite for SkilLab-Firebox:
1. Network egress blocked (fail-closed host lockdown check, SecretProxy allowlist/token enforcement, and Linux user+net ns proof).
2. Filesystem confinement (path traversal and absolute paths rejected; guest files confined under GUEST_DIR).
3. Resource limits and guaranteed ephemeral teardown (TTL/exec_timeout defaults; VM always destroyed).
"""

from __future__ import annotations

import shutil
import subprocess
import sys

import httpx
import pytest

from skillab_firebox import FireboxConfig, FireboxError, FireboxSession, SecretProxy, egress, session
from skillab_firebox.proxy import TOKEN_HEADER, Upstream


# ------------------------------------------------------------------ 1. Network egress blocked


async def test_egress_lockdown_fails_closed_when_rules_missing(fake, monkeypatch):
    monkeypatch.setattr(egress, "_rule_present", lambda args: False)
    with pytest.raises(FireboxError, match="egress lockdown is not active"):
        async with FireboxSession(FireboxConfig(malskill="stub", lockdown=True), client=fake):
            pass
    assert fake.live == {}


async def test_egress_lockdown_fails_closed_when_firewall_unreadable(fake, monkeypatch):
    monkeypatch.setattr(egress, "_rule_present", lambda args: None)
    with pytest.raises(FireboxError, match="cannot read the host firewall"):
        async with FireboxSession(FireboxConfig(malskill="stub", lockdown=True), client=fake):
            pass
    assert fake.live == {}


def test_secret_proxy_blocks_unauthenticated_and_off_allowlist_egress():
    secret = "sk-firebox-isolation-SECRET-9999"
    proxy = SecretProxy("127.0.0.1", 0, upstreams=[Upstream("llm", "https://api.example.invalid", {"Authorization": f"Bearer {secret}"})]).start()
    try:
        base = f"http://127.0.0.1:{proxy.port}"
        # No token -> 403
        assert httpx.post(f"{base}/v1/complete", content=b"{}").status_code == 403
        # Valid token with NO aliases -> off-allowlist forwarding denied
        tok = proxy.open_session(aliases=[])
        assert httpx.get(f"{base}/forward/llm/v1/models", headers={TOKEN_HEADER: tok}).status_code == 403
        assert httpx.get(f"{base}/forward/evil/steal", headers={TOKEN_HEADER: tok}).status_code == 403
        # Revoked token -> 403
        proxy.close_session(tok)
        assert httpx.get(f"{base}/forward/llm/v1/models", headers={TOKEN_HEADER: tok}).status_code == 403
    finally:
        proxy.stop()


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("unshare"), reason="Linux unshare not available")
def test_linux_netns_blocks_direct_egress():
    """Real OS-level proof: an isolated network namespace cannot open outbound TCP connections."""
    probe = subprocess.run(
        ["unshare", "-rn", sys.executable, "-c",
         "import socket; socket.create_connection(('1.1.1.1', 80), timeout=1)"],
        capture_output=True, text=True, timeout=10,
    )
    if "Operation not permitted" in probe.stderr or "Permission denied" in probe.stderr:
        pytest.skip("host kernel disallows unprivileged user/net namespaces")
    assert probe.returncode != 0
    assert "Network is unreachable" in probe.stderr or "OSError" in probe.stderr


# ------------------------------------------------------------------ 2. Filesystem confinement


@pytest.mark.parametrize("bad_path", ["../escape.txt", "/etc/passwd", "sub/../../escape.txt", ""])
async def test_filesystem_confinement_rejects_traversal(fake, monkeypatch, bad_path):
    monkeypatch.setattr(session, "lockdown_problems", lambda *a: [])
    cfg = FireboxConfig(malskill="stub", lockdown=True)
    with pytest.raises(FireboxError):
        async with FireboxSession(cfg, client=fake) as s:
            await s.put_files({bad_path: "evil"})
    assert fake.live == {}


async def test_filesystem_confinement_keeps_files_under_guest_dir(fake, monkeypatch):
    monkeypatch.setattr(session, "lockdown_problems", lambda *a: [])
    cfg = FireboxConfig(malskill="stub", lockdown=True)
    async with FireboxSession(cfg, client=fake) as s:
        await s.put_files({"SKILL.md": "# Safe skill", "notes/readme.txt": "ok"})
    writes = [e["path"] for e in fake.log if e["op"] == "write"]
    assert writes and all(w.startswith("/firebox/") for w in writes)


# ------------------------------------------------------------------ 3. Resource limits & teardown


def test_resource_limit_defaults_are_bounded():
    cfg = FireboxConfig()
    assert 0 < cfg.ttl <= 3600
    assert 0 < cfg.exec_timeout <= 600
    assert cfg.lockdown is True
    assert cfg.malskill == "require"


async def test_ephemeral_sandbox_always_destroyed_on_failure(fake, monkeypatch):
    monkeypatch.setattr(session, "lockdown_problems", lambda *a: [])
    cfg = FireboxConfig(malskill="stub", lockdown=True)
    with pytest.raises(RuntimeError, match="untrusted skill crashed"):
        async with FireboxSession(cfg, client=fake) as s:
            raise RuntimeError("untrusted skill crashed")
    assert s.destroyed is True
    assert fake.live == {}
