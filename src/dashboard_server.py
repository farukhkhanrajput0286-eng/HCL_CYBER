"""
NetSegVerify Interactive 7-Phase Walkthrough & Performed Task Server (Project #16)
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import sys
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from verify_segmentation import REPORTS_DIR, ROOT_DIR, run_verification, save_reports


WEB_DIR = ROOT_DIR / "web"


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        sys.stdout.write(f"[NetSegVerify] {self.address_string()} - {format % args}\n")

    def _send_json(self, payload: object, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path, download_name: str | None = None) -> None:
        if not path.exists() or not path.is_file():
            self.send_error(404, "File not found")
            return
        data = path.read_bytes()
        ctype, _ = mimetypes.guess_type(str(path))
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        if download_name:
            self.send_header(
                "Content-Disposition", f'attachment; filename="{download_name}"'
            )
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._send_file(WEB_DIR / "index.html")
            return

        if path == "/api/report":
            report_file = REPORTS_DIR / "scan_results.json"
            if not report_file.exists():
                report = run_verification(mode="sim", profile="misconfigured")
                save_reports(report)
            else:
                report = json.loads(report_file.read_text(encoding="utf-8"))
                # Regenerate if legacy schema detected
                if "terminal_by_source" not in report:
                    report = run_verification(mode="sim", profile="misconfigured")
                    save_reports(report)
            self._send_json(report)
            return

        if path == "/api/scan":
            mode = qs.get("mode", ["sim"])[0]
            profile = qs.get("profile", ["misconfigured"])[0]
            if mode not in ("sim", "live"):
                mode = "sim"
            if profile not in ("misconfigured", "corrected", "vulnerable", "hardened"):
                profile = "misconfigured"
            norm_profile = (
                "misconfigured" if profile in ("misconfigured", "vulnerable") else "corrected"
            )
            report = run_verification(mode=mode, profile=norm_profile)
            save_reports(report)
            self._send_json(report)
            return

        if path == "/api/export/csv":
            csv_file = REPORTS_DIR / "discrepancies.csv"
            if not csv_file.exists():
                save_reports(run_verification(mode="sim", profile="misconfigured"))
            self._send_file(csv_file, download_name="segmentation_discrepancies.csv")
            return

        if path in ("/api/export/html", "/api/export/report"):
            html_file = REPORTS_DIR / "performed_task_report.html"
            if not html_file.exists():
                save_reports(run_verification(mode="sim", profile="misconfigured"))
            self._send_file(html_file, download_name="performed_task_report.html")
            return

        if path == "/api/export/json":
            json_file = REPORTS_DIR / "scan_results.json"
            if not json_file.exists():
                save_reports(run_verification(mode="sim", profile="misconfigured"))
            self._send_file(json_file, download_name="segmentation_scan_results.json")
            return

        rel = path.lstrip("/")
        candidate = (WEB_DIR / rel).resolve()
        if candidate.is_relative_to(WEB_DIR.resolve()) and candidate.is_file():
            self._send_file(candidate)
            return

        self.send_error(404, "Endpoint not found")


def main() -> int:
    parser = argparse.ArgumentParser(description="NetSegVerify 7-Phase Walkthrough Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    save_reports(run_verification(mode="sim", profile="misconfigured"))

    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    url = f"http://{args.host}:{args.port}"
    print(f"Project 16 Walkthrough & Performed Task Report running at {url}")
    print("Press Ctrl+C to stop.")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
