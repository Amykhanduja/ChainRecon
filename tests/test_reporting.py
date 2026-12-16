import json
import os
import tempfile
import unittest

from backend.reporting.report import build_report
from backend.reporting.output import save_report, save_html_report
from backend.reporting.html import render_html_report


class TestReporting(unittest.TestCase):

    def test_empty_report_has_complete_schema_and_zero_counts(self):
        report = build_report([], [], [])

        self.assertEqual(report["metadata"]["schema_version"], 1)
        self.assertEqual(report["metadata"]["asset_count"], 0)
        self.assertEqual(report["metadata"]["finding_count"], 0)
        self.assertEqual(report["metadata"]["correlation_count"], 0)

        self.assertEqual(report["assets"], [])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["correlations"], [])

        self.assertTrue(report["metadata"]["scan_timestamp"])

    def test_report_builder_rejects_invalid_collection_types(self):
        with self.assertRaises(TypeError):
            build_report({}, [], [])

        with self.assertRaises(TypeError):
            build_report([], None, [])

    def test_report_builder_rejects_invalid_collection_items(self):
        with self.assertRaises(TypeError):
            build_report(["invalid"], [], [])

        with self.assertRaises(TypeError):
            build_report([], ["invalid"], [])

        with self.assertRaises(TypeError):
            build_report([], [], ["invalid"])

    def test_json_report_is_saved_and_read_back(self):
        report = build_report([], [], [])

        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = os.path.join(tmpdir, "nested", "report.json")

            self.assertTrue(save_report(report, report_path))
            self.assertTrue(os.path.isfile(report_path))

            with open(report_path, encoding="utf-8") as file:
                saved_report = json.load(file)

            self.assertEqual(saved_report, report)

    def test_html_report_is_saved_and_read_back(self):
        report = build_report([], [], [])
        html_content = render_html_report(report)

        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = os.path.join(tmpdir, "nested", "report.html")

            self.assertTrue(save_html_report(html_content, report_path))
            self.assertTrue(os.path.isfile(report_path))

            with open(report_path, encoding="utf-8") as file:
                saved_html = file.read()

            self.assertEqual(saved_html, html_content)
            self.assertIn("<!DOCTYPE html>", saved_html)
            self.assertIn("ChainRecon Security Report", saved_html)

    def test_html_renderer_escapes_untrusted_metadata_and_asset_values(self):
        payload = "<script>alert('xss')</script>"

        report = {
            "metadata": {
                "scan_timestamp": payload,
                "asset_count": 1,
                "finding_count": 0,
                "correlation_count": 0,
            },
            "assets": [{
                "domain": payload,
                "ip_address": "",
                "status": "unknown",
                "web_technologies": [],
            }],
            "findings": [],
            "correlations": [],
        }

        rendered = render_html_report(report)

        self.assertNotIn(payload, rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("&lt;/script&gt;", rendered)

    def test_html_renderer_rejects_invalid_report_structure(self):
        with self.assertRaises(TypeError):
            render_html_report([])

        with self.assertRaises(ValueError):
            render_html_report({"metadata": [], "assets": [],
                                "findings": [], "correlations": []})

        with self.assertRaises(ValueError):
            render_html_report({"metadata": {}, "assets": {},
                                "findings": [], "correlations": []})


if __name__ == "__main__":
    unittest.main()
