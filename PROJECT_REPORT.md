# Project 16: Network Segmentation Verification — Performed Task Report

## Task Instruction
> *"Use approved connectivity checks and network utilities to verify which lab systems can communicate across segments. Compare the results with the intended access rules and report discrepancies."*

---

## Phase 1 · Lab Topology Built (Performed)
Created **5 host VMs** and **1 Linux firewall/router VM** across **4 isolated internal networks** (`net-users`, `net-servers`, `net-guest`, `net-mgmt`) with `net.ipv4.ip_forward=1` and gateway `.1` on each segment:

| Segment | Subnet | Host | IP | Role |
| :--- | :--- | :--- | :--- | :--- |
| Users LAN | `192.168.10.0/24` | `users-pc` | `192.168.10.10` | User Workstation |
| Guest LAN | `192.168.30.0/24` | `guest-pc` | `192.168.30.10` | Untrusted Guest Endpoint |
| Management | `192.168.40.0/24` | `mgmt-pc` | `192.168.40.10` | Admin Bastion |
| Servers | `192.168.20.0/24` | `web-server` | `192.168.20.10` | HTTP (80), HTTPS (443), SSH (22) |
| Servers | `192.168.20.0/24` | `db-server` | `192.168.20.20` | MySQL (3306), SSH (22) |
| Firewall / Router | 4 interfaces · default `DROP` | `fw-router` | `192.168.x.1` | Inter-segment Packet Filter |

**Verification Performed:** Confirmed gateway interfaces (`ip -br addr`) and gateway reachability (`ping -c 2 192.168.10.1`).

---

## Phase 2 · Intended Access Policy (Section 3)
Default policy between segments is **DENY (`BLOCKED`)**. Only rows marked **ALLOW** are permitted:

| Source | Destination | Service | Intended |
| :--- | :--- | :--- | :---: |
| Users | `web-server` | `80, 443` | **ALLOW** |
| Users | `web` SSH, `db`, Management, Guest | `any` | **DENY** |
| Guest | all internal | `any` | **DENY** |
| Management | `web`, `db`, `users` | `SSH 22` | **ALLOW** |
| Management | Guest, other ports | `any` | **DENY** |

---

## Phase 3 · Firewall Configuration & 3 Planted Mistakes
Loaded clean `iptables` `FORWARD` chain (`DROP` default policy) using `lab_scripts/apply_misconfigured.sh`, which includes 3 realistic misconfigurations (`M1`, `M2`, `M3`):
- **M1 (Too Broad):** `iptables -I FORWARD 2 -s 192.168.10.0/24 -d 192.168.20.0/24 -j ACCEPT`
- **M2 (Leftover Rule):** `iptables -I FORWARD 2 -s 192.168.30.0/24 -d 192.168.20.20 -p tcp --dport 3306 -j ACCEPT`
- **M3 (Temporary Bypass):** `iptables -I FORWARD 2 -s 192.168.10.0/24 -d 192.168.40.0/24 -p tcp --dport 22 -j ACCEPT`

---

## Phase 4 · Cross-Segment Connectivity Tests Executed (21 Probes)
Executed `./seg_test.sh users`, `./seg_test.sh guest`, and `./seg_test.sh mgmt` (plus `nmap -Pn -p 22,80,443,3306 192.168.20.0/24` and `traceroute 192.168.20.20`):
- **`users-pc` (`results_users.csv`)**: 7 tests run -> **4 mismatches** (`web:22`, `db:3306`, `db:22`, `mgmt:22` unexpectedly `ALLOWED`)
- **`guest-pc` (`results_guest.csv`)**: 7 tests run -> **1 mismatch** (`db:3306` unexpectedly `ALLOWED`)
- **`mgmt-pc` (`results_mgmt.csv`)**: 7 tests run -> **0 mismatches**

---

## Phase 5 · Reachability Matrix (Before Fix: 5 of 21 Mismatch)

| Source ↓ / Dest → | `web:80` | `web:443` | `web:22` | `db:3306` | `db:22` | `users:22` | `mgmt:22` | `guest:22` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **users** | ALLOWED | ALLOWED | **ALLOWED (MISMATCH)** | **ALLOWED (MISMATCH)** | **ALLOWED (MISMATCH)** | — | **ALLOWED (MISMATCH)** | BLOCKED |
| **guest** | BLOCKED | BLOCKED | BLOCKED | **ALLOWED (MISMATCH)** | BLOCKED | BLOCKED | BLOCKED | — |
| **mgmt** | BLOCKED | BLOCKED | ALLOWED | BLOCKED | ALLOWED | ALLOWED | — | BLOCKED |

---

## Phase 6 · Findings & Root Cause Analysis

| ID | Finding | Root Cause | Security Risk | Severity | Tests |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **F1** | Users can reach every port on the whole Servers segment | Whole-subnet rule instead of host (`192.168.20.10`) and ports (`80,443`) | Compromised user PC can attack web SSH and the database directly | **High** | 3 |
| **F2** | Guest can reach the database on TCP `3306` | Leftover temporary `ACCEPT` rule not removed | Untrusted devices can attempt direct database access | **Critical** | 1 |
| **F3** | Users can reach Management SSH (`22`) | Temporary admin access rule left in place | Highest-trust zone exposed to ordinary users | **High** | 1 |

---

## Phase 7 · Fix, Re-Test & Final Verification (After Fix: 0 of 21 Mismatch)
Re-applied the clean ruleset via `sudo ./apply_intended.sh`, verified `iptables -L FORWARD -n -v --line-numbers`, re-ran `./seg_test.sh` across all 3 source segments, and regenerated `matrix.html` with `python3 compare.py`:

| Source ↓ / Dest → | `web:80` | `web:443` | `web:22` | `db:3306` | `db:22` | `users:22` | `mgmt:22` | `guest:22` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **users** | ALLOWED | ALLOWED | BLOCKED | BLOCKED | BLOCKED | — | BLOCKED | BLOCKED |
| **guest** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | — |
| **mgmt** | BLOCKED | BLOCKED | ALLOWED | BLOCKED | ALLOWED | ALLOWED | — | BLOCKED |

- **Mismatches Before Fix:** `5`
- **Mismatches After Fix:** `0`
- **Total Tests Verified:** `21 / 21 (100% Compliant)`
