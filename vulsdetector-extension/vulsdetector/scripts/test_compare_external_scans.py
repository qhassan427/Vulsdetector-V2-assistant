"""Regression tests for comparing saved external scans without dropping observations."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("compare_external_scans.py")


def report(findings, commit="abc123", errors=None):
    return {
        "summary": {"findings": len(findings), "decisiveEvidenceCoverage": 0,
                    "evidenceOutcomes": {}, "propertyPacks": {}},
        "repositories": [{"repository": "demo", "origin": "local/demo", "commit": commit,
                          "findings": findings, "scannerErrors": errors or {}}],
    }


def finding(outcome="unresolved", digest="one"):
    return {"file": "src/a.c", "startLine": 2, "endLine": 2, "ruleId": "r",
            "engine": "semgrep", "evidenceOutcome": outcome,
            "evidenceSha256": digest, "propertyPack": "extent-range"}


class ScanComparisonTests(unittest.TestCase):
    def compare(self, old, new, expect_failure=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "evaluation" / "results"
            inputs.mkdir(parents=True)
            for tag, data in (("old", old), ("new", new)):
                (inputs / f"external-repository-scan-{tag}.json").write_text(json.dumps(data))
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "old", "new", "--churn-json", "changes.json"],
                cwd=root, capture_output=True, text=True)
            if expect_failure:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root / "changes.json").exists())
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            self.console = result.stdout
            return json.loads((root / "changes.json").read_text())

    def test_changed_outcome_and_evidence_only_are_separate(self):
        old = [finding(), dict(finding(), startLine=3, endLine=3)]
        new = [finding("violation-supported"), dict(old[1], evidenceSha256="two")]
        rows = self.compare(report(old), report(new))["groups"]
        self.assertEqual([row["status"] for row in rows], ["outcome_changed", "evidence_changed"])
        self.assertEqual(rows[0]["before"][0]["evidenceOutcome"], "unresolved")

    def test_duplicates_preserve_all_observations_and_do_not_invent_a_pair(self):
        old = [finding(), finding("violation-supported")]
        result = self.compare(report(old), report(old[::-1]))
        row, = result["groups"]
        self.assertEqual(row["status"], "ambiguous")
        self.assertEqual(len(row["before"]), 2)
        self.assertEqual(len(row["after"]), 2)

    def test_revision_change_and_partial_scan_remain_visible(self):
        result = self.compare(report([finding()]), report([finding()], "newrev", {"semgrep": ["timeout"]}))
        self.assertCountEqual([row["status"] for row in result["groups"]], ["added", "removed"])
        self.assertEqual(result["after"]["repositories"][0]["scannerErrors"], {"semgrep": 1})

    def test_unidentified_input_rejected(self):
        self.compare(report([dict(finding(), file="")]), report([]), expect_failure=True)

    def test_partial_engine_is_visible_in_console_and_absent_alert(self):
        original = dict(finding(), message="Review sink", missingEvidence=["capacity"])
        result = self.compare(report([original]), report([], errors={"semgrep": ["timeout"]}))
        self.assertIn("semgrep", self.console)
        self.assertIn("scanner issues", self.console)
        row, = result["groups"]
        self.assertEqual(row["status"], "not_seen_after_scanner_issues")
        self.assertEqual(row["before"][0]["missingEvidence"], ["capacity"])
        self.assertEqual(row["before"][0]["message"], "Review sink")


if __name__ == "__main__":
    unittest.main()
