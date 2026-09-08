import unittest
from unittest.mock import patch, MagicMock
import urllib.error
from backend.discovery.http_probe import probe_http, _make_request

class TestHttpProbe(unittest.TestCase):

    @patch('urllib.request.build_opener')
    def test_make_request_success(self, mock_build_opener):
        # Setup mock response
        mock_response = MagicMock()
        mock_response.getcode.return_value = 200
        mock_response.headers = {
            "Server": "nginx/1.18.0",
            "Content-Type": "text/html"
        }
        
        mock_opener = MagicMock()
        mock_opener.open.return_value.__enter__.return_value = mock_response
        mock_build_opener.return_value = mock_opener

        result = _make_request("https://example.com")
        
        self.assertIsNotNone(result)
        self.assertTrue(result["available"])
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["server"], "nginx/1.18.0")
        self.assertEqual(result["content_type"], "text/html")
        self.assertEqual(result["protocol"], "https")
        self.assertIsNone(result["redirect_location"])

    @patch('urllib.request.build_opener')
    def test_make_request_redirect(self, mock_build_opener):
        # We simulate our NoRedirectHandler throwing HTTPError for a redirect
        mock_opener = MagicMock()
        error = urllib.error.HTTPError(
            url="http://example.com",
            code=301,
            msg="Moved Permanently",
            hdrs={"Location": "https://example.com", "Server": "Apache"},
            fp=None
        )
        mock_opener.open.side_effect = error
        mock_build_opener.return_value = mock_opener

        result = _make_request("http://example.com")
        
        self.assertIsNotNone(result)
        self.assertTrue(result["available"])
        self.assertEqual(result["status_code"], 301)
        self.assertEqual(result["redirect_location"], "https://example.com")
        self.assertEqual(result["server"], "Apache")
        self.assertEqual(result["protocol"], "http")

    @patch('urllib.request.build_opener')
    def test_make_request_connection_error(self, mock_build_opener):
        mock_opener = MagicMock()
        mock_opener.open.side_effect = urllib.error.URLError("Connection refused")
        mock_build_opener.return_value = mock_opener

        result = _make_request("https://example.com")
        self.assertIsNone(result)

    @patch('backend.discovery.http_probe._make_request')
    def test_probe_http_https_success(self, mock_make_request):
        mock_make_request.return_value = {"available": True, "protocol": "https"}
        
        result = probe_http("example.com")
        
        self.assertTrue(result["available"])
        self.assertEqual(result["protocol"], "https")
        # Should only be called once for HTTPS
        mock_make_request.assert_called_once_with("https://example.com")

    @patch('backend.discovery.http_probe._make_request')
    def test_probe_http_http_fallback(self, mock_make_request):
        # HTTPS fails (returns None), HTTP succeeds
        mock_make_request.side_effect = [
            None, 
            {"available": True, "protocol": "http"}
        ]
        
        result = probe_http("example.com")
        
        self.assertTrue(result["available"])
        self.assertEqual(result["protocol"], "http")
        self.assertEqual(mock_make_request.call_count, 2)
        mock_make_request.assert_any_call("https://example.com")
        mock_make_request.assert_any_call("http://example.com")

    @patch('backend.discovery.http_probe._make_request')
    def test_probe_http_both_fail(self, mock_make_request):
        # Both HTTPS and HTTP fail
        mock_make_request.return_value = None
        
        result = probe_http("example.com")
        
        self.assertFalse(result["available"])
        self.assertEqual(mock_make_request.call_count, 2)

if __name__ == '__main__':
    unittest.main()
