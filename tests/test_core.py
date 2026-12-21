import json
import tempfile
import unittest
from pathlib import Path
from sessionboundary.core import analyze_snapshot, compare_accounts, compare_snapshots, init_lab, make_snapshot, write_report
from sessionboundary.server import check_session


class SessionBoundaryTests(unittest.TestCase):
    def test_lab_canary_detected_and_redacted(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "lab"
            init_lab(root)
            findings = analyze_snapshot(root, ["SB-LAB-CANARY-ALICE-001"])
            self.assertTrue(any(f.id == "SB-RESIDUAL-CANARY" for f in findings))
            self.assertFalse(any("ALICE-001" in f.evidence for f in findings))

    def test_snapshot_and_compare(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            before = base / "before"; after = base / "after"
            before.mkdir(); after.mkdir()
            (before / "prefs.xml").write_text("<map><string name='x'>old</string></map>")
            (after / "prefs.xml").write_text("<map><string name='x'>SB-CANARY-42</string></map>")
            result = compare_snapshots(before, after, ["SB-CANARY-42"])
            self.assertEqual(result["changed"], ["prefs.xml"])
            self.assertTrue(any(f["id"] == "SB-RESIDUAL-CANARY" for f in result["findings"]))

    def test_report_json_written(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.json"
            write_report({"findings": [], "added": [], "removed": [], "changed": [], "unchanged": [], "limitations": []}, out, "json")
            self.assertEqual(json.loads(out.read_text())["findings"], [])

    def test_snapshot_permissions_and_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td); src = base / "src"; src.mkdir(); (src / "x.txt").write_text("safe")
            snap = make_snapshot(src, None, base / "out", "before")
            meta = json.loads((snap / "snapshot.json").read_text())
            self.assertEqual(meta["collection_method"], "evidence-directory")
            self.assertEqual((snap / "data" / "x.txt").read_text(), "safe")

    def test_cross_account_detects_and_redacts_canary(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            account_a = base / "a"; account_b = base / "b"
            account_a.mkdir(); account_b.mkdir()
            (account_b / "cache.txt").write_text("A-CANARY-UNIQUE-001")
            result = compare_accounts(account_a, account_b, ["A-CANARY-UNIQUE-001"])
            self.assertEqual(result["assessment"], "POTENTIAL_CROSS_ACCOUNT_EXPOSURE")
            self.assertEqual(len(result["cross_account_indicators"]), 1)
            self.assertNotIn("A-CANARY-UNIQUE-001", json.dumps(result))

    def test_cross_account_no_indicator(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            account_a = base / "a"; account_b = base / "b"
            account_a.mkdir(); account_b.mkdir()
            (account_b / "cache.txt").write_text("nothing interesting here")
            result = compare_accounts(account_a, account_b, ["A-CANARY-UNIQUE-001"])
            self.assertEqual(result["assessment"], "NO_CONFIGURED_CANARY_FOUND")
            self.assertEqual(result["cross_account_indicators"], [])

    def test_server_check_requires_https(self):
        with self.assertRaises(ValueError):
            check_session("http://test-api.example.invalid/me", "fake-token")

    def test_server_check_rejects_unsupported_method(self):
        with self.assertRaises(ValueError):
            check_session("https://test-api.example.invalid/me", "fake-token", method="DELETE")


if __name__ == "__main__":
    unittest.main()
