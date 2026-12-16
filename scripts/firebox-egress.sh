#!/bin/sh
# SkilLab-Firebox egress lockdown for pyro guests (run as root on the KVM host, after the fcbr0 bridge exists).
#
# pyro on its own: guests share bridge fcbr0 with bridge-port isolation (no guest-to-guest traffic), and
# `pyro setup` / deploy/setup-bridge.sh add NAT so guests can reach the internet. pyro's per-sandbox deny-all
# policy code (internal/sandbox/network.go) exists but is not wired into sandbox creation upstream.
#
# This script makes egress deny-by-default for every guest on the bridge:
#   - nothing from the bridge is forwarded anywhere (no internet, no LAN),
#   - guests may reach the host only on the Firebox secret-proxy port (default 8787).
# pyro's control channel is vsock, not the network, so exec/files keep working.
#
#   sudo PORT=8787 scripts/firebox-egress.sh          # apply (idempotent)
#   sudo scripts/firebox-egress.sh --undo             # remove
set -eu
BR="${BRIDGE:-fcbr0}"
PORT="${PORT:-8787}"

rule() { # add (or with --undo delete) one rule, idempotently
  if [ "${UNDO:-0}" = 1 ]; then
    iptables -D "$@" 2>/dev/null || true
  else
    iptables -C "$@" 2>/dev/null || iptables -I "$@"
  fi
}
[ "${1:-}" = "--undo" ] && UNDO=1

rule FORWARD -i "$BR" -j DROP
rule INPUT -i "$BR" -j DROP
rule INPUT -i "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
rule INPUT -i "$BR" -p tcp --dport "$PORT" -j ACCEPT
[ "${UNDO:-0}" = 1 ] && echo "firebox egress lockdown removed from $BR" || echo "firebox egress lockdown on $BR: guests -> host:$PORT only"
