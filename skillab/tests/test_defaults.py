"""Secure defaults: the real MalSkill scanner is required, and guest egress must be locked down."""

import pytest

from skillab_firebox import FireboxConfig, FireboxError, FireboxSession
from skillab_firebox import egress, session

from .test_session import GOOD, REAL


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("FIREBOX_MALSKILL", "FIREBOX_LOCKDOWN", "FIREBOX_BRIDGE", "FIREBOX_LOCKDOWN_PORT"):
        monkeypatch.delenv(name, raising=False)


def test_secure_defaults():
    cfg = FireboxConfig()
    assert cfg.malskill == "require" and cfg.lockdown is True
    assert cfg.bridge == "fcbr0" and cfg.lockdown_port == 8787


async def test_default_mode_never_falls_back_to_stub(fake, monkeypatch):
    monkeypatch.setattr(session, "lockdown_problems", lambda *a: [])
    cfg = FireboxConfig(proxy_bind="127.0.0.1", proxy_port=0)
    with pytest.raises(FireboxError, match="no skillab-malskill"):
        async with FireboxSession(cfg, client=fake) as s:
            await s.put_files({"SKILL.md": GOOD})
            await s.scan()
    assert not any(e["op"] == "write" and e["path"].endswith("/bin/skillab-malskill") for e in fake.log)
    assert fake.live == {}


async def test_legacy_auto_mode_behaves_as_require(fake):
    cfg = FireboxConfig(malskill="auto", lockdown=False)
    with pytest.raises(FireboxError, match="no skillab-malskill"):
        async with FireboxSession(cfg, client=fake) as s:
            await s.put_files({"SKILL.md": GOOD})
            await s.scan()


async def test_default_mode_uses_real_scanner(monkeypatch):
    from skillab_firebox.testing import FakePyro

    monkeypatch.setattr(session, "lockdown_problems", lambda *a: [])
    fake = FakePyro(image_files={"/usr/local/bin/skillab-malskill": REAL})
    async with FireboxSession(FireboxConfig(), client=fake) as s:
        await s.put_files({"SKILL.md": GOOD})
        res = await s.scan()
    assert res.scanner == "skillab-malskill"


async def test_refuses_to_boot_without_egress_lockdown(fake, monkeypatch):
    monkeypatch.setattr(session, "lockdown_problems", lambda *a: ["no FORWARD drop for bridge fcbr0"])
    with pytest.raises(FireboxError, match="firebox-egress.sh"):
        async with FireboxSession(FireboxConfig(malskill="stub"), client=fake):
            pass
    assert fake.live == {} and not any(e["op"] == "create" for e in fake.log)


async def test_boots_when_lockdown_is_active(fake, monkeypatch):
    monkeypatch.setattr(session, "lockdown_problems", lambda *a: [])
    async with FireboxSession(FireboxConfig(malskill="stub"), client=fake) as s:
        assert s.sandbox_id
    assert s.destroyed


def test_lockdown_problems_reports_missing_rules(monkeypatch):
    monkeypatch.setattr(egress, "_rule_present", lambda args: args[0] != "FORWARD")
    assert egress.lockdown_problems() == ["no FORWARD drop for bridge fcbr0 (guest internet egress is open)"]
    monkeypatch.setattr(egress, "_rule_present", lambda args: None)
    assert egress.lockdown_problems() == ["cannot read the host firewall (iptables missing or not permitted)"]
    monkeypatch.setattr(egress, "_rule_present", lambda args: True)
    assert egress.lockdown_problems() == []
