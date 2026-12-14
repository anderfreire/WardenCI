import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import wardenci


class TestWardenCI(unittest.TestCase):
    def test_valid_ec_cedula_modulo_10(self) -> None:
        self.assertTrue(wardenci.is_valid_ec_cedula("1710034065"))
        # Invalid check digit
        self.assertFalse(wardenci.is_valid_ec_cedula("1710034069"))
        # Invalid province (99)
        self.assertFalse(wardenci.is_valid_ec_cedula("9910034065"))
        # Invalid 3rd digit (>= 6)
        self.assertFalse(wardenci.is_valid_ec_cedula("1760034065"))
        # Random 10 digits
        self.assertFalse(wardenci.is_valid_ec_cedula("1234567890"))

    def test_mask_value(self) -> None:
        self.assertEqual(wardenci.mask_value("1710034065"), "1710****65")
        self.assertEqual(wardenci.mask_value("abc"), "***")

    def test_dlp_sast_docker_on_examples(self) -> None:
        examples_dir = Path(__file__).resolve().parent.parent / "examples"
        cfg = wardenci.load_config(Path(__file__).resolve().parent.parent / "wardenci.yml")
        findings = wardenci.run_scan(examples_dir, cfg, offline=True)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("DLP-EC-001", rule_ids)
        self.assertIn("DLP-PII-002", rule_ids)
        self.assertIn("DLP-SEC-003", rule_ids)
        self.assertIn("SAST-002", rule_ids)
        self.assertIn("SAST-003", rule_ids)
        self.assertIn("SAST-004", rule_ids)
        self.assertIn("DOCKER-001", rule_ids)
        self.assertIn("DOCKER-002", rule_ids)
        self.assertTrue(wardenci.evaluate_gate(findings, "HIGH"))

    def test_sca_with_mocked_osv(self) -> None:
        examples_dir = Path(__file__).resolve().parent.parent / "examples"
        cfg = wardenci.load_config(None)
        mock_batch = {"results": [{"vulns": [{"id": "GHSA-test-1234"}]}, {"vulns": []}, {"vulns": []}]}
        mock_vuln = {
            "id": "GHSA-test-1234",
            "aliases": ["CVE-2023-32681"],
            "database_specific": {"severity": "HIGH"},
        }
        with patch("wardenci._osv_post", return_value=mock_batch), patch(
            "wardenci._osv_get_vuln", return_value=mock_vuln
        ):
            findings = wardenci.run_scan(examples_dir, cfg, offline=False)
        sca_findings = [f for f in findings if f.rule_id == "SCA-OSV-001"]
        self.assertTrue(len(sca_findings) >= 1)
        self.assertIn("CVE-2023-32681", sca_findings[0].evidence)

    def test_report_generation_formats(self) -> None:
        finding = wardenci.make_finding("DLP-EC-001", "app.py", 10, "1710****65")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            failed = wardenci.write_reports([finding], "HIGH", out, ["report.md", "report.json", "report.sarif"])
            self.assertTrue(failed)
            self.assertIn("FAIL", (out / "report.md").read_text(encoding="utf-8"))
            data = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["lopdp_findings"], 1)
            sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "DLP-EC-001")


if __name__ == "__main__":
    unittest.main()
