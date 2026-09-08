import unittest
from unittest.mock import patch, mock_open
import json

from backend.discovery.discovery import AssetDiscovery, classify_environment
from backend.discovery.models import Asset
from backend.discovery.output import save_assets
from backend.discovery.http_probe import probe_http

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

    @patch('backend.discovery.discovery.query_wayback')
    @patch('backend.discovery.discovery.query_crtsh')
    @patch('backend.discovery.discovery.run_subfinder')
    @patch('backend.discovery.discovery.probe_http')
    @patch('backend.discovery.discovery.resolve_domain')
    def test_discovery_flow(self, mock_resolve, mock_probe, mock_subfinder, mock_crtsh, mock_wayback):
        mock_probe.return_value = {"available": False}
        
        # Mock external sources
        mock_subfinder.return_value = ["www.example.com", "api.example.com"]
        mock_crtsh.return_value = ["api.example.com", "dev.example.com"]
        mock_wayback.return_value = ["old.example.com"]
        
        def mock_dns(domain):
            responses = {
                "example.com": "192.168.1.1",
                "www.example.com": "192.168.1.2",
                "api.example.com": "192.168.1.3",
                "dev.example.com": "192.168.1.4"
                # old.example.com will fail resolution
            }
            return responses.get(domain)

        mock_resolve.side_effect = mock_dns

        engine = AssetDiscovery("example.com")
        assets = engine.run_discovery()

        # Should find exactly 4 assets (old.example.com fails DNS)
        self.assertEqual(len(assets), 4)

        domains = {a.domain: a for a in assets}
        self.assertIn("example.com", domains)
        self.assertIn("www.example.com", domains)
        self.assertIn("api.example.com", domains)
        self.assertIn("dev.example.com", domains)
        self.assertNotIn("old.example.com", domains)
        
        # Verify deduplication and merging of discovery_sources
        api_asset = domains["api.example.com"]
        self.assertIn("subfinder", api_asset.discovery_sources)
        self.assertIn("crt.sh", api_asset.discovery_sources)
        
        # Verify DNS runs once per unique hostname
        self.assertEqual(mock_resolve.call_count, 5) # example, www, api, dev, old

    @patch('builtins.open', new_callable=mock_open)
    @patch('os.makedirs')
    def test_json_output(self, mock_makedirs, mock_file):
        assets = [
            Asset(domain="test.com", ip_address="1.1.1.1", environment="testing", status="active", discovery_sources=["subfinder", "crt.sh"])
        ]
        
        result = save_assets(assets, "/fake/path.json")
        self.assertTrue(result)
        
        mock_makedirs.assert_called_once_with("/fake", exist_ok=True)
        
        written_content = "".join([call.args[0] for call in mock_file().write.call_args_list])
        parsed_json = json.loads(written_content)
        
        self.assertIn("metadata", parsed_json)
        self.assertEqual(parsed_json["metadata"]["count"], 1)
        self.assertEqual(parsed_json["assets"][0]["domain"], "test.com")
        self.assertIn("subfinder", parsed_json["assets"][0]["discovery_sources"])

if __name__ == '__main__':
    unittest.main()
