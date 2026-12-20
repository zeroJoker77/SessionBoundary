import json
import tempfile
import unittest
from pathlib import Path
from sessionboundary.core import analyze_snapshot, compare_snapshots, init_lab, make_snapshot, write_report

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

if __name__ == "__main__":
    unittest.main()
