import unittest
from unittest.mock import patch, MagicMock
import socket
import ssl
from backend.discovery.models import Asset
from backend.discovery.tls_checker import fetch_tls_info, enrich_asset_with_tls

class TestTLSChecker(unittest.TestCase):
    
    def test_enrich_asset_http_only(self):
        # HTTP-only asset remains unaffected
        asset = Asset(domain="example.com")
        asset.web = {"available": True, "url": "http://example.com"}
        asset.tls_info = {}
        
        enrich_asset_with_tls(asset)
        
        self.assertEqual(asset.tls_info, {})

    def test_enrich_asset_web_unavailable(self):
        asset = Asset(domain="example.com")
        asset.web = {"available": False}
        asset.tls_info = {}
        
        enrich_asset_with_tls(asset)
        
        self.assertEqual(asset.tls_info, {})

    @patch('backend.discovery.tls_checker.socket.create_connection')
    def test_tls_connection_failure(self, mock_socket):
        # Simulate a connection refused error
        mock_socket.side_effect = ConnectionRefusedError("Connection refused")
        
        info = fetch_tls_info("example.com")
        self.assertEqual(info, {"available": False})
        
    @patch('backend.discovery.tls_checker.socket.create_connection')
    def test_tls_timeout(self, mock_socket):
        mock_socket.side_effect = socket.timeout("timeout")
        
        info = fetch_tls_info("example.com")
        self.assertEqual(info, {"available": False})

    @patch('backend.discovery.tls_checker.socket.create_connection')
    @patch('backend.discovery.tls_checker.ssl.create_default_context')
    def test_tls_ssl_error(self, mock_context, mock_socket):
        mock_ctx = MagicMock()
        mock_context.return_value = mock_ctx
        
        mock_ssock = MagicMock()
        mock_ssock.__enter__.side_effect = ssl.SSLError("SSL Handshake failed")
        mock_ctx.wrap_socket.return_value = mock_ssock
        
        info = fetch_tls_info("example.com")
        self.assertEqual(info, {"available": False})

if __name__ == '__main__':
    unittest.main()
