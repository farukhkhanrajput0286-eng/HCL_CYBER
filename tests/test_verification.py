"""Automated tests for Project 16: 7-Phase Network Segmentation Verification."""

import json
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "src"))
sys.path.insert(0, str(ROOT_DIR / "lab_scripts"))

from verify_segmentation import REPORTS_DIR, run_verification, save_reports
from compare import generate_matrix_html, load_results


class TestProject16Walkthrough(unittest.TestCase):
    def test_misconfigured_firewall_finds_exact_5_mismatches(self) -> None:
        report = run_verification(mode="sim", profile="misconfigured")
        s = report["summary"]
        self.assertEqual(s["total_segments"], 4)
        self.assertEqual(s["total_hosts"], 5)
        self.assertEqual(s["total_tests"], 21)
        self.assertEqual(s["mismatches_active"], 5)
        self.assertEqual(s["mismatches_before"], 5)
        self.assertEqual(s["mismatches_after"], 0)

        mismatch_keys = {r["key"] for r in report["mismatches"]}
        self.assertEqual(
            mismatch_keys,
            {"users>web>22", "users>db>3306", "users>db>22", "users>mgmt>22", "guest>db>3306"},
        )
        self.assertEqual(report["terminal_by_source"]["users"]["mismatches"], 4)
        self.assertEqual(report["terminal_by_source"]["guest"]["mismatches"], 1)
        self.assertEqual(report["terminal_by_source"]["mgmt"]["mismatches"], 0)

    def test_corrected_firewall_achieves_zero_mismatches(self) -> None:
        report = run_verification(mode="sim", profile="corrected")
        s = report["summary"]
        self.assertEqual(s["total_tests"], 21)
        self.assertEqual(s["mismatches_active"], 0)
        self.assertEqual(s["compliance_pct"], 100.0)

    def test_reports_and_compare_matrix_generation(self) -> None:
        report = run_verification(mode="sim", profile="misconfigured")
        json_p, csv_p, html_p, _ = save_reports(report)
        self.assertTrue(json_p.exists())
        self.assertTrue(csv_p.exists())
        self.assertTrue(html_p.exists())
        self.assertIn("Performed Task Report", html_p.read_text(encoding="utf-8"))

        records = load_results([REPORTS_DIR])
        self.assertEqual(len(records), 21)
        matrix_out = REPORTS_DIR / "matrix.html"
        generate_matrix_html(records, matrix_out)
        self.assertTrue(matrix_out.exists())
        self.assertIn("5 of 21 tests mismatch", matrix_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
