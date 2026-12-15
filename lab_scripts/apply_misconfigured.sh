#!/bin/bash
# Phase 3: Apply intended ruleset, then insert 3 realistic planted mistakes (M1, M2, M3)
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash "$SCRIPT_DIR/apply_intended.sh" >/dev/null

# Planted mistakes
iptables -I FORWARD 2 -s 192.168.10.0/24 -d 192.168.20.0/24 -j ACCEPT                 # M1 too broad
iptables -I FORWARD 2 -s 192.168.30.0/24 -d 192.168.20.20 -p tcp --dport 3306 -j ACCEPT # M2 leftover
iptables -I FORWARD 2 -s 192.168.10.0/24 -d 192.168.40.0/24 -p tcp --dport 22 -j ACCEPT   # M3 users->mgmt

echo "[!] Misconfigured firewall ruleset loaded (3 planted mistakes active)."
iptables -L FORWARD -n -v --line-numbers
