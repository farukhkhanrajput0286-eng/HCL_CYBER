
NAME- FARUKH KHAN
ROLL NO. 2500320100493
BRANCH-CSE

# Project 16: Network Segmentation Verification (7-Phase Walkthrough & Performed Task Suite)

## Overview
This project implements the complete **7-Phase Network Segmentation Verification** lab and generates a submission-ready **Performed Task Report**:

- **Phase 1 · Topology**: 4 internal segments (`Users 192.168.10.0/24`, `Servers 192.168.20.0/24`, `Guest 192.168.30.0/24`, `Management 192.168.40.0/24`), 5 host VMs + 1 firewall router (`.1`).
- **Phase 2 · Policy**: Intended `ALLOW` / `DENY` matrix (21 cross-segment test cases).
- **Phase 3 · Firewall**: Clean `iptables` ruleset (`lab_scripts/apply_intended.sh`) and misconfigured ruleset with 3 planted mistakes (`lab_scripts/apply_misconfigured.sh`).
- **Phase 4 · Tests**: Per-source test runner (`lab_scripts/seg_test.sh`) & Python verification engine (`src/verify_segmentation.py`).
- **Phase 5 · Matrix**: 3×8 reachability grid (`lab_scripts/compare.py` -> `matrix.html`).
- **Phase 6 · Findings**: Maps the 5 mismatches to `F1` (High, 3 tests), `F2` (Critical, 1 test), and `F3` (High, 1 test).
- **Phase 7 · Fix & Retest**: Before (`5/21` mismatches) vs After (`0/21` mismatches) comparison + full **Performed Task Report** (`reports/performed_task_report.html` and `PROJECT_REPORT.md`).

## Quick Start

### 1. Interactive 7-Phase Walkthrough + Performed Task Report UI
```powershell
py src/dashboard_server.py
```
Open **http://127.0.0.1:8765** to step through Phases 1–7, run live probes, switch between **Misconfigured FW** and **Corrected FW**, and download/print the **Performed Task Report**.

### 2. CLI Verification & Report Generation
```powershell
# Before fix (5 mismatches across 21 tests -> F1, F2, F3)
py src/verify_segmentation.py --mode sim --profile misconfigured

# After fix (0 mismatches across 21 tests -> 100% compliant)
py src/verify_segmentation.py --mode sim --profile corrected

# Generate matrix.html from results_*.csv
py lab_scripts/compare.py
```

### 3. Automated Tests
```powershell
py tests/test_verification.py
```
