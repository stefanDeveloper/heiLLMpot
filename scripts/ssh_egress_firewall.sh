#!/usr/bin/env bash
# Enforce host-level outbound egress isolation on the SSH honeypot Docker bridge
# (`ssh_ingress`, default subnet 172.30.240.0/24) while preserving inbound TCP/22
# handshakes and real client source IPs.
#
# Usage (Linux Docker host, root):
#   sudo bash scripts/ssh_egress_firewall.sh apply   [SUBNET]
#   sudo bash scripts/ssh_egress_firewall.sh remove  [SUBNET]
#   sudo bash scripts/ssh_egress_firewall.sh status  [SUBNET]

set -euo pipefail

ACTION="${1:-apply}"
SUBNET="${2:-${SSH_INGRESS_SUBNET:-172.30.240.0/24}}"
COMMENT="heillmpot-ssh-egress-lock"

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "[ssh_egress_firewall] Non-Linux host ($(uname -s)); Docker Desktop VM manages iptables."
    echo "[ssh_egress_firewall] On Linux production hosts this script locks DOCKER-USER for ${SUBNET}."
    exit 0
fi

if ! command -v iptables >/dev/null 2>&1; then
    echo "[ssh_egress_firewall] iptables not found; skipping host rule installation." >&2
    exit 0
fi

ensure_chain() {
    iptables -nL DOCKER-USER >/dev/null 2>&1 || iptables -N DOCKER-USER
}

remove_rules() {
    while iptables -C DOCKER-USER -s "${SUBNET}" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "${COMMENT}" -j ACCEPT 2>/dev/null; do
        iptables -D DOCKER-USER -s "${SUBNET}" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "${COMMENT}" -j ACCEPT
    done
    while iptables -C DOCKER-USER -s "${SUBNET}" -m comment --comment "${COMMENT}" -j REJECT --reject-with icmp-net-unreachable 2>/dev/null; do
        iptables -D DOCKER-USER -s "${SUBNET}" -m comment --comment "${COMMENT}" -j REJECT --reject-with icmp-net-unreachable
    done
}

case "${ACTION}" in
    apply)
        ensure_chain
        remove_rules
        # Allow replies to inbound SSH connections ONLY; reject all container-initiated egress
        iptables -I DOCKER-USER 1 -s "${SUBNET}" -m comment --comment "${COMMENT}" -j REJECT --reject-with icmp-net-unreachable
        iptables -I DOCKER-USER 1 -s "${SUBNET}" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "${COMMENT}" -j ACCEPT
        echo "[ssh_egress_firewall] Applied strict outbound egress block for ${SUBNET}."
        ;;
    remove)
        ensure_chain
        remove_rules
        echo "[ssh_egress_firewall] Removed outbound egress rules for ${SUBNET}."
        ;;
    status)
        iptables -S DOCKER-USER | grep "${COMMENT}" || echo "[ssh_egress_firewall] No active rules for ${SUBNET}."
        ;;
    *)
        echo "Usage: $0 {apply|remove|status} [SUBNET]" >&2
        exit 2
        ;;
esac
