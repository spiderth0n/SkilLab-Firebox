"""Egress lockdown check: guest internet egress is denied by default.

scripts/firebox-egress.sh makes the pyro bridge deny-by-default: nothing from the bridge is forwarded (no internet,
no LAN), and guests may reach the host only on the secret-proxy port. Before booting a VM, FireboxSession verifies
that those rules are in place on the host and refuses to start if they are not (or cannot be verified).
"""

from __future__ import annotations

import shutil
import subprocess


def _rule_present(args: list[str]) -> bool | None:
    """True/False if the rule is present/absent; None if iptables cannot be read (missing or no permission)."""
    iptables = shutil.which("iptables") or "/usr/sbin/iptables"
    for prefix in ([], ["sudo", "-n"]):
        try:
            res = subprocess.run([*prefix, iptables, "-C", *args], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            continue
        if res.returncode == 0:
            return True
        if res.returncode == 1:  # iptables: rule does not exist
            return False
    return None


def lockdown_problems(bridge: str = "fcbr0", port: int = 8787) -> list[str]:
    """Missing pieces of the Firebox egress lockdown; empty when guest egress is denied."""
    checks = [
        (["FORWARD", "-i", bridge, "-j", "DROP"], f"no FORWARD drop for bridge {bridge} (guest internet egress is open)"),
        (["INPUT", "-i", bridge, "-j", "DROP"], f"no INPUT drop for bridge {bridge}"),
        (["INPUT", "-i", bridge, "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"],
         f"guests cannot reach the secret proxy on host port {port}"),
    ]
    problems = []
    for args, why in checks:
        present = _rule_present(args)
        if present is None:
            return ["cannot read the host firewall (iptables missing or not permitted)"]
        if not present:
            problems.append(why)
    return problems
