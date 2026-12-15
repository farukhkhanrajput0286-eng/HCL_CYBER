"""
Phase 5 & Phase 7: Reads results_*.csv (from seg_test.sh or reports/) and writes matrix.html.
"""

from __future__ import annotations

import csv
import glob
import html
from pathlib import Path
from typing import Dict, List


COLUMNS = [
    ("web", "80"),
    ("web", "443"),
    ("web", "22"),
    ("db", "3306"),
    ("db", "22"),
    ("users", "22"),
    ("mgmt", "22"),
    ("guest", "22"),
]
SOURCES = ["users", "guest", "mgmt"]


def load_results(search_dirs: List[Path]) -> Dict[str, Dict[str, str]]:
    records: Dict[str, Dict[str, str]] = {}
    for folder in search_dirs:
        for csv_file in sorted(glob.glob(str(folder / "results_*.csv"))):
            with open(csv_file, newline="", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    key = f"{row['source']}>{row['destination']}>{row['port']}"
                    records[key] = row
    return records


def generate_matrix_html(records: Dict[str, Dict[str, str]], out_path: Path) -> None:
    mismatches = sum(1 for r in records.values() if r["status"] == "MISMATCH")
    total = len(records)

    header_dest = "".join(f"<th>{dest}</th>" for dest, _ in COLUMNS)
    header_port = "".join(f"<th>{port}</th>" for _, port in COLUMNS)

    body_rows = []
    for src in SOURCES:
        cells = []
        for dest, port in COLUMNS:
            if src == dest:
                cells.append('<td class="na">—</td>')
                continue
            r = records.get(f"{src}>{dest}>{port}")
            if not r:
                cells.append('<td class="na">—</td>')
                continue
            cls = "ok" if r["status"] == "OK" else "mismatch"
            cells.append(f'<td class="{cls}">{html.escape(r["actual"])}</td>')
        body_rows.append(f"<tr><th>{src}</th>{''.join(cells)}</tr>")

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Reachability Matrix (compare.py)</title>
  <style>
    body {{ font-family: 'Segoe UI', system-ui, sans-serif; margin: 28px; background: #f8fafc; color: #0f172a; }}
    h1 {{ font-size: 20px; color: #1f3a8a; }}
    table {{ border-collapse: collapse; width: 100%; max-width: 900px; background: #fff; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 10px 12px; text-align: center; font-size: 13px; }}
    th {{ background: #f1f3f7; }}
    .ok {{ background: #d9f2e3; color: #065f46; font-weight: 700; }}
    .mismatch {{ background: #fbdcdc; color: #991b1b; font-weight: 700; }}
    .na {{ background: #f1f5f9; color: #64748b; }}
  </style>
</head>
<body>
  <h1>Project 16 — Reachability Matrix ({mismatches} of {total} tests mismatch)</h1>
  <table>
    <thead>
      <tr><th>Source ↓ / Destination →</th>{header_dest}</tr>
      <tr><th>Port</th>{header_port}</tr>
    </thead>
    <tbody>
      {''.join(body_rows)}
    </tbody>
  </table>
  <p>Green = matches policy · Red = mismatch with intended policy.</p>
</body>
</html>"""
    out_path.write_text(doc, encoding="utf-8")


def main() -> None:
    cwd = Path.cwd()
    reports = Path(__file__).resolve().parent.parent / "reports"
    records = load_results([cwd, reports])
    out = cwd / "matrix.html"
    generate_matrix_html(records, out)
    mismatches = sum(1 for r in records.values() if r["status"] == "MISMATCH")
    print(f"Wrote {out} ({mismatches} of {len(records)} tests mismatch)")


if __name__ == "__main__":
    main()
