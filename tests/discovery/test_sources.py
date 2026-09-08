import unittest
from unittest.mock import patch, MagicMock
import json
import subprocess
import urllib.error
from backend.discovery.subfinder import run_subfinder
from backend.discovery.crtsh import query_crtsh
from backend.discovery.wayback import query_wayback

class TestSources(unittest.TestCase):
    @patch('subprocess.run')
    def test_subfinder_success(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stdout = "www.example.com\napi.example.com\n"
        results = run_subfinder("example.com")
        self.assertEqual(len(results), 2)
        self.assertIn("www.example.com", results)
        
    @patch('subprocess.run')
    def test_subfinder_fail(self, mock_run):
        mock_run.return_value.returncode = 1
        mock_run.return_value.stderr = "error"
        results = run_subfinder("example.com")
        self.assertEqual(len(results), 0)
        
    @patch('subprocess.run')
    def test_subfinder_not_installed(self, mock_run):
        mock_run.side_effect = FileNotFoundError()
        results = run_subfinder("example.com")
        self.assertEqual(len(results), 0)

    @patch('urllib.request.urlopen')
    def test_crtsh_success(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.getcode.return_value = 200
        mock_response.read.return_value = json.dumps([
            {"name_value": "www.example.com\n*.example.com"},
            {"name_value": "api.example.com"}
        ]).encode('utf-8')
        mock_urlopen.return_value.__enter__.return_value = mock_response
        
        results = query_crtsh("example.com")
        self.assertEqual(len(results), 3)
        self.assertIn("www.example.com", results)
        self.assertIn("*.example.com", results)
        self.assertIn("api.example.com", results)

    @patch('urllib.request.urlopen')
    def test_crtsh_fail(self, mock_urlopen):
        mock_urlopen.side_effect = urllib.error.URLError("timeout")
        results = query_crtsh("example.com")
        self.assertEqual(len(results), 0)

    @patch('urllib.request.urlopen')
    def test_wayback_success(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.getcode.return_value = 200
        mock_response.read.return_value = json.dumps([
            ["original"],
            ["http://dev.example.com/login"],
            ["https://test.example.com:8443/"]
        ]).encode('utf-8')
        mock_urlopen.return_value.__enter__.return_value = mock_response
        
        results = query_wayback("example.com")
        self.assertEqual(len(results), 2)
        self.assertIn("dev.example.com", results)
        self.assertIn("test.example.com", results)

    @patch('urllib.request.urlopen')
    def test_wayback_empty(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.getcode.return_value = 200
        mock_response.read.return_value = b'[]'
        mock_urlopen.return_value.__enter__.return_value = mock_response
        
        results = query_wayback("example.com")
        self.assertEqual(len(results), 0)

if __name__ == '__main__':
    unittest.main()
