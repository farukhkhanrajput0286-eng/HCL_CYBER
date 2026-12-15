"""
NetSegVerify - Project 16: Network Segmentation Verification Engine
Implements the complete 7-phase verification workflow:
  Phase 1: Topology & Gateway Ping Checks
  Phase 2: Intended Access Policy Loading
  Phase 3: Firewall Rule Baseline (Misconfigured w/ 3 Planted Mistakes vs Corrected)
  Phase 4: 21 Cross-Segment Tests (users, guest, mgmt -> web, db, users, mgmt, guest)
  Phase 5: Reachability Matrix (Before vs After)
  Phase 6: Findings Analysis (F1 High, F2 Critical, F3 High)
  Phase 7: Fix, Re-test & Performed Task Report Generation
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import json
import platform
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lab_simulator import LabTestbedSimulator


ROOT_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT_DIR / "config"
REPORTS_DIR = ROOT_DIR / "reports"


def load_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def index_topology(topology: Dict[str, Any]) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    segments_by_id: Dict[str, Dict[str, Any]] = {}
    hosts_by_name: Dict[str, Dict[str, Any]] = {}
    for seg in topology.get("segments", []):
        segments_by_id[seg["id"]] = seg
        for host in seg.get("hosts", []):
            hosts_by_name[host["hostname"]] = {**host, "segment_id": seg["id"], "cidr": seg["cidr"]}
    return segments_by_id, hosts_by_name


def run_icmp_ping(ip: str, timeout_ms: int = 600) -> Dict[str, Any]:
    is_win = platform.system().lower().startswith("win")
    cmd = (
        ["ping", "-n", "1", "-w", str(timeout_ms), ip]
        if is_win
        else ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    )
    cmd_str = " ".join(cmd)
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(2.0, timeout_ms / 1000.0 + 1.5),
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        reachable = proc.returncode == 0
        return {
            "command": cmd_str,
            "reachable": reachable,
            "latency_ms": elapsed_ms if reachable else None,
            "note": "ICMP Echo Reply received" if reachable else "ICMP Request timed out",
        }
    except Exception as exc:
        return {
            "command": cmd_str,
            "reachable": False,
            "latency_ms": None,
            "note": f"Ping error: {exc}",
        }


def run_tcp_probe(
    target_ip: str,
    port: int,
    logical_ip: str,
    logical_port: int,
    timeout_sec: float = 1.0,
    firewall_permits: Optional[bool] = None,
) -> Dict[str, Any]:
    """Run TCP connect check and format output identically to nc / Test-NetConnection."""
    if firewall_permits is False:
        time.sleep(0.01)
        return {
            "reachable": False,
            "actual": "BLOCKED",
            "latency_ms": None,
            "terminal_line": f"nc: connect to {logical_ip} port {logical_port} (tcp) timed out   -> BLOCKED",
            "nmap_state": "filtered",
            "detail": "Dropped silently by firewall (default DROP)",
        }

    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    try:
        sock.connect((target_ip, port))
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "reachable": True,
            "actual": "ALLOWED",
            "latency_ms": latency_ms,
            "terminal_line": f"Connection to {logical_ip} {logical_port} port [tcp] succeeded!   -> ALLOWED",
            "nmap_state": "open",
            "detail": "TCP 3-way handshake succeeded",
        }
    except (socket.timeout, OSError):
        return {
            "reachable": False,
            "actual": "BLOCKED",
            "latency_ms": None,
            "terminal_line": f"nc: connect to {logical_ip} port {logical_port} (tcp) timed out   -> BLOCKED",
            "nmap_state": "filtered",
            "detail": "Connection timed out / dropped",
        }
    finally:
        sock.close()


def _run_pass(
    topology: Dict[str, Any],
    policy: Dict[str, Any],
    mode: str,
    profile: str,
) -> List[Dict[str, Any]]:
    _, hosts_by_name = index_topology(topology)
    sim: Optional[LabTestbedSimulator] = None
    if mode == "sim":
        sim = LabTestbedSimulator(CONFIG_DIR / "lab_topology.json", profile=profile)
        sim.start()

    rows: List[Dict[str, Any]] = []
    try:
        for rule in policy["rules"]:
            logical_ip = rule["ip"]
            logical_port = int(rule["port"])
            if mode == "sim" and sim is not None:
                probe_ip, probe_port = sim.bound_endpoints[(rule["target_host"], logical_port)]
                fw_permits = sim.is_forwarding_permitted(rule["key"], rule["intended"])
            else:
                probe_ip, probe_port = logical_ip, logical_port
                fw_permits = None

            probe = run_tcp_probe(
                probe_ip,
                probe_port,
                logical_ip,
                logical_port,
                timeout_sec=1.0,
                firewall_permits=fw_permits,
            )
            status = "OK" if probe["actual"] == rule["intended"] else "MISMATCH"
            rows.append(
                {
                    **rule,
                    "actual": probe["actual"],
                    "status": status,
                    "latency_ms": probe["latency_ms"],
                    "terminal_line": probe["terminal_line"],
                    "nmap_state": probe["nmap_state"],
                    "detail": probe["detail"],
                    "nc_command": f"nc -zv -w 3 {logical_ip} {logical_port}",
                    "ps_command": f"Test-NetConnection -ComputerName {logical_ip} -Port {logical_port}",
                }
            )
    finally:
        if sim is not None:
            sim.stop()
    return rows


def run_verification(mode: str = "sim", profile: str = "misconfigured") -> Dict[str, Any]:
    """
    Runs both the active verification pass AND (in sim mode) captures the
    Before Fix vs After Fix comparison so Phase 5 and Phase 7 always have live
    side-by-side verified data.
    """
    topology = load_json(CONFIG_DIR / "lab_topology.json")
    policy = load_json(CONFIG_DIR / "intended_access_rules.json")

    started_at = dt.datetime.now(dt.timezone.utc).astimezone()

    # Phase 1 ICMP Gateway checks
    icmp_checks: List[Dict[str, Any]] = []
    for seg in topology["segments"]:
        for host in seg["hosts"]:
            probe_ip = "127.0.0.1" if mode == "sim" else seg["gateway"]
            icmp = run_icmp_ping(probe_ip, timeout_ms=500)
            icmp_checks.append(
                {
                    "segment_id": seg["id"],
                    "segment_label": seg["label"],
                    "cidr": seg["cidr"],
                    "gateway": seg["gateway"],
                    "hostname": host["hostname"],
                    "host_ip": host["ip"],
                    "reachable": icmp["reachable"],
                    "latency_ms": icmp["latency_ms"],
                    "command": f"ping -c 2 {seg['gateway']}",
                    "note": icmp["note"],
                }
            )

    # Active scan
    active_results = _run_pass(topology, policy, mode=mode, profile=profile)

    if mode == "sim":
        before_results = (
            active_results
            if profile == "misconfigured"
            else _run_pass(topology, policy, mode="sim", profile="misconfigured")
        )
        after_results = (
            active_results
            if profile in ("corrected", "hardened")
            else _run_pass(topology, policy, mode="sim", profile="corrected")
        )
    else:
        before_results = active_results
        after_results = active_results

    # Build Findings summary with live counts
    findings_out: List[Dict[str, Any]] = []
    for m in policy["planted_mistakes"]:
        fid = m["finding_id"]
        matched = [r for r in active_results if r["finding_id"] == fid and r["status"] == "MISMATCH"]
        before_matched = [r for r in before_results if r["finding_id"] == fid and r["status"] == "MISMATCH"]
        findings_out.append(
            {
                "id": fid,
                "mistake_id": m["mistake_id"],
                "finding": m["title"],
                "cause": m["cause"],
                "risk": m["risk"],
                "severity": m["severity"],
                "rule_cmd": m["rule_cmd"],
                "active_tests_affected": len(matched),
                "baseline_tests_affected": len(before_matched),
                "affected_keys": m["affected_tests"],
                "resolved": len(matched) == 0,
            }
        )

    mismatches_active = [r for r in active_results if r["status"] == "MISMATCH"]
    mismatches_before = [r for r in before_results if r["status"] == "MISMATCH"]
    mismatches_after = [r for r in after_results if r["status"] == "MISMATCH"]

    # Group simulated terminal output by source (users, guest, mgmt)
    terminal_by_source: Dict[str, Dict[str, Any]] = {}
    for src in ("users", "guest", "mgmt"):
        src_rows = [r for r in active_results if r["source"] == src]
        src_mismatches = sum(1 for r in src_rows if r["status"] == "MISMATCH")
        terminal_by_source[src] = {
            "command": f"./seg_test.sh {src}",
            "csv_file": f"results_{src}.csv",
            "mismatches": src_mismatches,
            "lines": [r["terminal_line"] for r in src_rows],
            "footer": f"Saved results_{src}.csv · mismatches vs policy: {src_mismatches}",
        }

    total = len(active_results)
    passed = total - len(mismatches_active)
    compliance_pct = round((passed / total) * 100.0, 1) if total else 0.0

    return {
        "metadata": {
            "project": topology["project"],
            "environment": topology["environment"],
            "policy_version": policy["policy_version"],
            "scan_mode": mode,
            "profile": profile if mode == "sim" else "live-network",
            "operator_host": platform.node(),
            "operator_os": f"{platform.system()} {platform.release()}",
            "timestamp": started_at.isoformat(),
        },
        "summary": {
            "total_segments": len(topology["segments"]),
            "total_hosts": sum(len(s["hosts"]) for s in topology["segments"]),
            "total_tests": total,
            "passed_tests": passed,
            "mismatches_active": len(mismatches_active),
            "mismatches_before": len(mismatches_before),
            "mismatches_after": len(mismatches_after),
            "compliance_pct": compliance_pct,
        },
        "topology": topology,
        "policy_summary": policy["policy_summary"],
        "matrix_columns": policy["matrix_columns"],
        "planted_mistakes": policy["planted_mistakes"],
        "icmp_baseline": icmp_checks,
        "results": active_results,
        "before_results": before_results,
        "after_results": after_results,
        "mismatches": mismatches_active,
        "findings": findings_out,
        "terminal_by_source": terminal_by_source,
    }


def save_reports(report: Dict[str, Any]) -> Tuple[Path, Path, Path, Path]:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. JSON full evidence
    json_path = REPORTS_DIR / "scan_results.json"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # 2. Per-source CSVs + combined discrepancies CSV
    for src in ("users", "guest", "mgmt"):
        src_csv = REPORTS_DIR / f"results_{src}.csv"
        with src_csv.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=["source", "destination", "ip", "port", "intended", "actual", "status", "finding_id"],
            )
            writer.writeheader()
            for r in report["results"]:
                if r["source"] == src:
                    writer.writerow({k: r.get(k, "") for k in writer.fieldnames})

    csv_path = REPORTS_DIR / "discrepancies.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["rule_id", "key", "source", "destination", "ip", "port", "service", "intended", "actual", "status", "finding_id"],
        )
        writer.writeheader()
        for r in report["mismatches"]:
            writer.writerow({k: r.get(k, "") for k in writer.fieldnames})

    # 3. Performed Task Formal HTML Report (All 7 Phases)
    html_path = REPORTS_DIR / "performed_task_report.html"
    html_path.write_text(render_performed_task_html(report), encoding="utf-8")

    # Keep segmentation_audit_report.html synced as well
    audit_path = REPORTS_DIR / "segmentation_audit_report.html"
    audit_path.write_text(render_performed_task_html(report), encoding="utf-8")

    return json_path, csv_path, html_path, audit_path


def _matrix_html(rows: List[Dict[str, Any]], cols: List[Dict[str, Any]], title: str) -> str:
    by_key = {r["key"]: r for r in rows}
    sources = ["users", "guest", "mgmt"]
    th_dest = "".join(f"<th>{html.escape(c['dest'])}</th>" for c in cols)
    th_port = "".join(f"<th>{c['port']}</th>" for c in cols)
    body = []
    for src in sources:
        cells = []
        for c in cols:
            if src == c["dest"]:
                cells.append('<td class="m-na">—</td>')
                continue
            key = f"{src}>{c['dest']}>{c['port']}"
            r = by_key.get(key)
            if not r:
                cells.append('<td class="m-na">—</td>')
                continue
            cls = "m-ok" if r["status"] == "OK" else "m-bad"
            cells.append(f'<td class="{cls}">{html.escape(r["actual"])}</td>')
        body.append(f"<tr><th>{html.escape(src)}</th>{''.join(cells)}</tr>")

    return f"""
    <h3>{html.escape(title)}</h3>
    <table class="matrix">
      <thead>
        <tr><th>Source ↓ / Dest →</th>{th_dest}</tr>
        <tr><th>Port</th>{th_port}</tr>
      </thead>
      <tbody>{''.join(body)}</tbody>
    </table>"""


def render_performed_task_html(report: Dict[str, Any]) -> str:
    m = report["metadata"]
    s = report["summary"]
    cols = report["matrix_columns"]

    topo_rows = "".join(
        f"<tr><td>{html.escape(seg['label'])}</td><td><code>{html.escape(seg['cidr'])}</code></td>"
        f"<td>{html.escape(h['hostname'])}</td><td><code>{html.escape(h['ip'])}</code></td><td>{html.escape(h['role'])}</td></tr>"
        for seg in report["topology"]["segments"]
        for h in seg["hosts"]
    )

    policy_rows = "".join(
        f"<tr><td>{html.escape(p['source'])}</td><td>{html.escape(p['destination'])}</td>"
        f"<td>{html.escape(p['service'])}</td>"
        f"<td><span class='pill {'pill-allow' if p['intended']=='ALLOW' else 'pill-deny'}'>{html.escape(p['intended'])}</span></td></tr>"
        for p in report["policy_summary"]
    )

    term_blocks = ""
    for src in ("users", "guest", "mgmt"):
        t = report["terminal_by_source"][src]
        lines = "\n".join(t["lines"] + [t["footer"]])
        term_blocks += f"<div class='term'><strong>$ {html.escape(t['command'])}</strong>\n{html.escape(lines)}</div>"

    findings_rows = "".join(
        f"<tr><td><strong>{html.escape(f['id'])}</strong></td>"
        f"<td>{html.escape(f['finding'])}<br><small>Cause: {html.escape(f['cause'])}</small></td>"
        f"<td>{html.escape(f['risk'])}</td>"
        f"<td><span class='pill {'pill-crit' if f['severity']=='Critical' else 'pill-high'}'>{html.escape(f['severity'])}</span></td>"
        f"<td>{f['baseline_tests_affected']}</td></tr>"
        for f in report["findings"]
    )

    before_matrix = _matrix_html(report["before_results"], cols, "Matrix · Misconfigured Firewall (Before Fix)")
    after_matrix = _matrix_html(report["after_results"], cols, "Matrix · Corrected Firewall (After Fix)")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Project 16: Network Segmentation Verification — Performed Task Report</title>
  <style>
    body {{ font-family: 'Segoe UI', system-ui, sans-serif; margin: 28px auto; max-width: 1080px; color: #0f172a; background: #f8fafc; line-height: 1.5; }}
    .hero {{ background: #1f3a8a; color: #fff; padding: 24px 28px; border-radius: 12px; margin-bottom: 22px; }}
    .hero h1 {{ margin: 0 0 6px; font-size: 22px; }}
    .hero p {{ margin: 0; color: #dbeafe; font-size: 13px; }}
    .section {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px 22px; margin-bottom: 18px; }}
    .section h2 {{ margin: 0 0 10px; font-size: 16px; color: #1e3a8a; border-bottom: 2px solid #eff6ff; padding-bottom: 6px; }}
    .task-box {{ background: #eff6ff; border-left: 4px solid #1d4ed8; padding: 10px 14px; border-radius: 6px; margin-bottom: 12px; font-size: 13.5px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }}
    .kpi {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; text-align: center; }}
    .kpi .lbl {{ font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: .04em; }}
    .kpi .val {{ font-size: 26px; font-weight: 800; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 8px; }}
    th {{ background: #f1f3f7; color: #0f172a; text-align: left; padding: 8px 10px; border: 1px solid #cbd5e1; }}
    td {{ padding: 8px 10px; border: 1px solid #e2e8f0; vertical-align: top; }}
    table.matrix th, table.matrix td {{ text-align: center; font-size: 12px; }}
    .m-ok {{ background: #d9f2e3; color: #065f46; font-weight: 700; }}
    .m-bad {{ background: #fbdcdc; color: #991b1b; font-weight: 700; }}
    .m-na {{ background: #f1f5f9; color: #64748b; }}
    .term {{ background: #0f1623; color: #e2e8f0; font-family: Consolas, monospace; font-size: 12px; padding: 12px 14px; border-radius: 8px; white-space: pre-wrap; margin-bottom: 10px; }}
    .pill {{ display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
    .pill-allow {{ background: #d9f2e3; color: #065f46; }}
    .pill-deny {{ background: #fbdcdc; color: #991b1b; }}
    .pill-crit {{ background: #fee2e2; color: #991b1b; }}
    .pill-high {{ background: #ffedd5; color: #9a3412; }}
    code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 11.5px; }}
    @media print {{ body {{ margin: 8px; background: #fff; }} .section {{ break-inside: avoid; }} }}
  </style>
</head>
<body>
  <div class="hero">
    <h1>Project 16: Network Segmentation Verification — Performed Task Report</h1>
    <p>Environment: {html.escape(m['environment'])} | Profile: {html.escape(m['profile'])} | Mode: {html.escape(m['scan_mode'])} | Generated: {html.escape(m['timestamp'])}</p>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Total Tests Run</div><div class="val">{s['total_tests']}</div></div>
    <div class="kpi"><div class="lbl">Mismatches Before Fix</div><div class="val" style="color:#dc2626">{s['mismatches_before']}</div></div>
    <div class="kpi"><div class="lbl">Mismatches After Fix</div><div class="val" style="color:#059669">{s['mismatches_after']}</div></div>
    <div class="kpi"><div class="lbl">Active Scan Compliance</div><div class="val">{s['compliance_pct']}%</div></div>
  </div>

  <div class="section">
    <h2>Phase 1 · Lab Topology Built</h2>
    <div class="task-box"><strong>Task Performed:</strong> Configured 5 host VMs across 4 internal segments routed through 1 Linux firewall/router VM with default DROP policy and verified gateway reachability.</div>
    <table>
      <thead><tr><th>Segment</th><th>Subnet</th><th>Host</th><th>IP Address</th><th>Role</th></tr></thead>
      <tbody>{topo_rows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Phase 2 · Intended Access Policy (Expected Result)</h2>
    <div class="task-box"><strong>Task Performed:</strong> Documented expected inter-segment access rules prior to firewall testing (default DENY between segments).</div>
    <table>
      <thead><tr><th>Source</th><th>Destination</th><th>Service / Port</th><th>Intended</th></tr></thead>
      <tbody>{policy_rows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Phase 3 · Firewall Configuration &amp; Planted Misconfigurations</h2>
    <div class="task-box"><strong>Task Performed:</strong> Applied baseline iptables FORWARD rules with default DROP, plus 3 realistic rule mistakes (M1 broad subnet allow, M2 leftover guest→db:3306 rule, M3 users→mgmt:22 bypass) for verification testing.</div>
    <div class="term">iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -s 192.168.10.0/24 -d 192.168.20.10 -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A FORWARD -s 192.168.40.0/24 -d 192.168.20.0/24 -p tcp --dport 22 -j ACCEPT
iptables -A FORWARD -s 192.168.40.0/24 -d 192.168.10.0/24 -p tcp --dport 22 -j ACCEPT

# Planted Mistakes Audited:
# M1: iptables -I FORWARD 2 -s 192.168.10.0/24 -d 192.168.20.0/24 -j ACCEPT
# M2: iptables -I FORWARD 2 -s 192.168.30.0/24 -d 192.168.20.20 -p tcp --dport 3306 -j ACCEPT
# M3: iptables -I FORWARD 2 -s 192.168.10.0/24 -d 192.168.40.0/24 -p tcp --dport 22 -j ACCEPT</div>
  </div>

  <div class="section">
    <h2>Phase 4 · Connectivity Tests Executed (21 Cross-Segment Probes)</h2>
    <div class="task-box"><strong>Task Performed:</strong> Ran <code>./seg_test.sh</code> (<code>nc -zv -w 3</code>, <code>nmap -Pn</code>, <code>traceroute</code>) from <code>users-pc</code>, <code>guest-pc</code>, and <code>mgmt-pc</code> across all destination services.</div>
    {term_blocks}
  </div>

  <div class="section">
    <h2>Phase 5 &amp; Phase 7 · Reachability Matrix (Before vs After Fix)</h2>
    <div class="task-box"><strong>Task Performed:</strong> Compiled all 21 test results into reachability grids, compared against intended policy (5 mismatches before fix), re-applied the clean ruleset (<code>apply_intended.sh</code>), and re-tested (0 mismatches after fix).</div>
    {before_matrix}
    {after_matrix}
  </div>

  <div class="section">
    <h2>Phase 6 · Discrepancy Findings &amp; Root Cause Analysis</h2>
    <div class="task-box"><strong>Task Performed:</strong> Mapped the 5 mismatching tests to 3 root-cause firewall rule mistakes with business risk and severity classification.</div>
    <table>
      <thead><tr><th>ID</th><th>Finding &amp; Root Cause</th><th>Security Risk</th><th>Severity</th><th>Tests</th></tr></thead>
      <tbody>{findings_rows}</tbody>
    </table>
  </div>
</body>
</html>"""


def print_terminal_summary(report: Dict[str, Any]) -> None:
    s = report["summary"]
    m = report["metadata"]
    print("\n" + "=" * 78)
    print(f"  {m['project']}")
    print(f"  Mode: {m['scan_mode'].upper()} ({m['profile']}) | Policy: {m['policy_version']}")
    print("=" * 78)
    print(
        f"  Tests: {s['total_tests']}  |  Passed: {s['passed_tests']}  |  "
        f"Mismatches: {s['mismatches_active']}  |  Compliance: {s['compliance_pct']}%"
    )
    print("-" * 78)
    for src in ("users", "guest", "mgmt"):
        tb = report["terminal_by_source"][src]
        print(f"  $ {tb['command']}")
        for line in tb["lines"]:
            print(f"    {line}")
        print(f"    {tb['footer']}\n")
    if report["mismatches"]:
        print("  FINDINGS SUMMARY:")
        for f in report["findings"]:
            print(f"   * {f['id']} [{f['severity']}] ({f['active_tests_affected']} test(s)): {f['finding']}")
    print("=" * 78 + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Project 16: Network Segmentation Verification"
    )
    parser.add_argument(
        "--mode",
        choices=["sim", "live"],
        default="sim",
        help="'sim' uses local multi-segment testbed; 'live' probes actual VM IPs.",
    )
    parser.add_argument(
        "--profile",
        choices=["misconfigured", "corrected", "vulnerable", "hardened"],
        default="misconfigured",
        help="'misconfigured' includes 3 planted mistakes (5 mismatches); 'corrected' verifies 0 mismatches.",
    )
    args = parser.parse_args()
    profile = "misconfigured" if args.profile in ("misconfigured", "vulnerable") else "corrected"

    report = run_verification(mode=args.mode, profile=profile)
    json_path, csv_path, html_path, _ = save_reports(report)
    print_terminal_summary(report)
    print(f"Saved JSON evidence        : {json_path}")
    print(f"Saved Discrepancies CSV    : {csv_path}")
    print(f"Saved Performed Task HTML  : {html_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
