#!/bin/bash
# Phase 3 & Phase 7: Apply intended clean firewall ruleset (default DROP)
set -e

iptables -F FORWARD
iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -s 192.168.10.0/24 -d 192.168.20.10 -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A FORWARD -s 192.168.40.0/24 -d 192.168.20.0/24 -p tcp --dport 22 -j ACCEPT
iptables -A FORWARD -s 192.168.40.0/24 -d 192.168.10.0/24 -p tcp --dport 22 -j ACCEPT
iptables -A FORWARD -j LOG --log-prefix 'FW-DROP: '

echo "[+] Intended firewall rules applied cleanly."
iptables -L FORWARD -n -v --line-numbers
