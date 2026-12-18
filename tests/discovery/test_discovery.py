import json
import os
import tempfile
import unittest

from backend.config import AppConfig
from backend.discovery.discovery import AssetDiscovery, classify_environment
from backend.discovery.models import Asset
from backend.discovery.output import save_assets


class TestDiscovery(unittest.TestCase):
    def test_environment_classification(self):
        root = "example.com"
        self.assertEqual(classify_environment("example.com", root), "production")
        self.assertEqual(classify_environment("www.example.com", root), "production")
        self.assertEqual(classify_environment("prod.example.com", root), "production")
        self.assertEqual(classify_environment("dev.example.com", root), "development")
        self.assertEqual(classify_environment("development.example.com", root), "development")
        self.assertEqual(classify_environment("test.example.com", root), "testing")
        self.assertEqual(classify_environment("qa.example.com", root), "testing")
        self.assertEqual(classify_environment("staging.example.com", root), "staging")
        self.assertEqual(classify_environment("stage.example.com", root), "staging")
        self.assertEqual(classify_environment("api.example.com", root), "unknown")
        self.assertEqual(classify_environment("mail.example.com", root), "unknown")

    def test_discovery_flow_real_localhost_and_unresolvable(self):
        config = AppConfig(
            target_domain="localhost",
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
        )
        engine = AssetDiscovery("localhost", config=config)
        assets = engine.run_discovery()

        self.assertGreaterEqual(len(assets), 1)
        domains = {a.domain: a for a in assets}
        self.assertIn("localhost", domains)
        local_asset = domains["localhost"]
        self.assertEqual(local_asset.ip_address, "127.0.0.1")
        self.assertEqual(local_asset.environment, "production")
        self.assertEqual(local_asset.status, "active")
        self.assertIn("base_domain", local_asset.discovery_sources)

        # Unresolvable .invalid domain is dropped after real DNS resolution fails
        invalid_config = AppConfig(
            target_domain="nonexistent-chainrecon-test.invalid",
            authorized_domains=("nonexistent-chainrecon-test.invalid",),
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
        )
        invalid_engine = AssetDiscovery("nonexistent-chainrecon-test.invalid", config=invalid_config)
        invalid_assets = invalid_engine.run_discovery()
        self.assertEqual(invalid_assets, [])

    def test_json_output(self):
        assets = [
            Asset(
                domain="test.com",
                ip_address="1.1.1.1",
                environment="testing",
                status="active",
                discovery_sources=["subfinder", "crt.sh"],
            )
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "nested", "asset_list.json")
            result = save_assets(assets, output_path)
            self.assertTrue(result)
            self.assertTrue(os.path.exists(output_path))

            with open(output_path, "r", encoding="utf-8") as f:
                parsed_json = json.load(f)

        self.assertIn("metadata", parsed_json)
        self.assertEqual(parsed_json["metadata"]["count"], 1)
        self.assertEqual(parsed_json["assets"][0]["domain"], "test.com")
        self.assertIn("subfinder", parsed_json["assets"][0]["discovery_sources"])

    def test_disabled_osint_sources_are_not_recorded(self):
        config = AppConfig(
            target_domain="localhost",
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
            enable_crtsh=False,
            enable_wayback=False,
        )

        engine = AssetDiscovery("localhost", config=config)
        assets = engine.run_discovery()

        localhost_asset = next(
            asset for asset in assets if asset.domain == "localhost"
        )

        self.assertNotIn("crt.sh", localhost_asset.discovery_sources)
        self.assertNotIn("wayback", localhost_asset.discovery_sources)
        self.assertIn("base_domain", localhost_asset.discovery_sources)

if __name__ == "__main__":
    unittest.main()
