import json
import os
import tempfile
import unittest
from argparse import Namespace

from backend.config import AppConfig
from backend.main import build_config, resolve_output_path

class TestMainConfig(unittest.TestCase):

    def make_args(self, **overrides):
        values = {
            "config": None,
            "target": "example.com",
            "authorized_domains": ["example.com"],
            "authorized_ips": [],
            "local_lab": False,
            "disable_crtsh": False,
            "disable_wayback": False,
            "local_lab_networks": [],
            "log_level": "INFO",
            "subfinder_path": None,
            "nmap_path": None,
            "assets_output": None,
            "findings_output": None,
            "correlations_output": None,
            "report_output": None,
            "html_report_output": None,
        }
        values.update(overrides)
        return Namespace(**values)

    def test_relative_output_path_uses_current_working_directory(self):
        expected = os.path.abspath("custom/report.json")
        self.assertEqual(
            resolve_output_path("custom/report.json"),
            expected,
        )

    def test_absolute_output_path_remains_unchanged(self):
        absolute_path = os.path.abspath("/tmp/chainrecon/report.json")
        self.assertEqual(
            resolve_output_path(absolute_path),
            absolute_path,
        )

    def test_default_report_output_paths(self):
        config = build_config(self.make_args())

        self.assertEqual(
            config.report_output,
            "data/reports/report.json",
        )
        self.assertEqual(
            config.html_report_output,
            "data/reports/report.html",
        )

    def test_cli_report_output_paths_are_applied(self):
        config = build_config(self.make_args(
            report_output="custom/output.json",
            html_report_output="custom/output.html",
        ))

        self.assertEqual(config.report_output, "custom/output.json")
        self.assertEqual(config.html_report_output, "custom/output.html")

    def test_osint_sources_enabled_by_default(self):
        config = build_config(self.make_args())

        self.assertTrue(config.enable_crtsh)
        self.assertTrue(config.enable_wayback)

    def test_cli_can_disable_crtsh_only(self):
        config = build_config(self.make_args(disable_crtsh=True))

        self.assertFalse(config.enable_crtsh)
        self.assertTrue(config.enable_wayback)

    def test_cli_can_disable_wayback_only(self):
        config = build_config(self.make_args(disable_wayback=True))

        self.assertTrue(config.enable_crtsh)
        self.assertFalse(config.enable_wayback)
    def test_config_file_report_paths_take_precedence(self):
        source_config = AppConfig(
            target_domain="example.com",
            authorized_domains=("example.com",),
            report_output="config/report.json",
            html_report_output="config/report.html",
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = os.path.join(temp_dir, "config.json")

            with open(config_path, "w", encoding="utf-8") as file:
                json.dump(source_config.to_dict(), file)

            args = self.make_args(
                config=config_path,
                report_output="cli/ignored.json",
                html_report_output="cli/ignored.html",
            )

            loaded_config = build_config(args)

        self.assertEqual(
            loaded_config.report_output,
            "config/report.json",
        )
        self.assertEqual(
            loaded_config.html_report_output,
            "config/report.html",
        )

    def test_cli_can_disable_both_osint_sources(self):
        config = build_config(self.make_args(
            disable_crtsh=True,
            disable_wayback=True,
        ))

        self.assertFalse(config.enable_crtsh)
        self.assertFalse(config.enable_wayback)

if __name__ == "__main__":
    unittest.main()
