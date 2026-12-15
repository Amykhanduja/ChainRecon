import http.server
import socket
import threading
import time
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler

from backend.scanner.checks.default_pages import check_default_pages
from backend.scanner.models import Finding
from backend.utils.http import scoped_request_policy


def make_handler_class(paths_to_serve):
    """Factory to create a handler that serves 200 for specific paths."""
    class DynamicHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path in paths_to_serve:
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(b'<html><body><h1>Default Page</h1></body></html>')
            else:
                self.send_response(404)
                self.end_headers()
    return DynamicHandler


class TestDefaultPages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Main server: only /admin/ returns 200
        cls.server = HTTPServer(("127.0.0.1", 0), make_handler_class(['/admin/']))
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.base_url = f"http://127.0.0.1:{self.port}/"

    def _make_web_info(self):
        return {
            "protocol": "http",
            "port": 80,
            "url": self.base_url,
        }

    def test_exposed_admin_page(self):
        """Test that /admin/ returns a finding."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_default_pages(f"127.0.0.1:{self.port}", self._make_web_info())

        # Should find exactly one default page (/admin/)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.url, f"http://127.0.0.1:{self.port}/admin/")
        self.assertEqual(finding.title, "Default page exposed: /admin/")
        self.assertEqual(finding.severity, "LOW")
        self.assertEqual(finding.confidence, "MEDIUM")

    def test_exposed_test_page(self):
        """Test that /test/ returns a finding when it's the only exposed path."""
        # Start a new server where only /test/ returns 200
        server = HTTPServer(("127.0.0.1", 0), make_handler_class(['/test/']))
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.1)

        try:
            web_info = {
                "protocol": "http",
                "port": 80,
                "url": f"http://127.0.0.1:{port}/",
            }
            with scoped_request_policy(allow_local_lab=True):
                findings = check_default_pages(f"127.0.0.1:{port}", web_info)
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual(finding.url, f"http://127.0.0.1:{port}/test/")
        finally:
            server.shutdown()
            thread.join(timeout=1)

    def test_no_findings_for_missing_paths(self):
        """Test that non-listed paths return no findings."""
        # Server where no DEFAULT_PATHS return 200
        server = HTTPServer(("127.0.0.1", 0), make_handler_class([]))
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.1)

        try:
            web_info = {
                "protocol": "http",
                "port": 80,
                "url": f"http://127.0.0.1:{port}/",
            }
            with scoped_request_policy(allow_local_lab=True):
                findings = check_default_pages(f"127.0.0.1:{port}", web_info)
            self.assertEqual(len(findings), 0)
        finally:
            server.shutdown()
            thread.join(timeout=1)

    def test_non_200_responses_are_ignored(self):
        """Test that 404 and other status codes are ignored."""
        # All DEFAULT_PATHS return 404
        server = HTTPServer(("127.0.0.1", 0), make_handler_class([]))
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.1)

        try:
            web_info = {
                "protocol": "http",
                "port": 80,
                "url": f"http://127.0.0.1:{port}/",
            }
            with scoped_request_policy(allow_local_lab=True):
                findings = check_default_pages(f"127.0.0.1:{port}", web_info)
            self.assertEqual(len(findings), 0)
        finally:
            server.shutdown()
            thread.join(timeout=1)

    def test_large_body_threshold(self):
        """Test that small bodies (<=20 bytes) are ignored."""

        class TinyBodyHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path in ['/admin/', '/phpmyadmin/', '/setup/', '/test/', '/login/', '/wp-admin/', '/server-status', '/robots.txt', '/.htaccess', '/index.html', '/index.htm', '/default.aspx']:
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/html')
                    self.end_headers()
                    self.wfile.write(b'x')  # 1 byte
                else:
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/html')
                    self.end_headers()
                    self.wfile.write(b'<html><body><h1>OK</h1></body></html>')

        tiny_server = HTTPServer(("127.0.0.1", 0), TinyBodyHandler)
        tiny_port = tiny_server.server_port
        tiny_thread = threading.Thread(target=tiny_server.serve_forever, daemon=True)
        tiny_thread.start()
        time.sleep(0.1)

        try:
            web_info = {
                "protocol": "http",
                "port": 80,
                "url": f"http://127.0.0.1:{tiny_port}/",
            }
            with scoped_request_policy(allow_local_lab=True):
                findings = check_default_pages(f"127.0.0.1:{tiny_port}", web_info)
            self.assertEqual(len(findings), 0)  # All default paths have body length 1 <= 20
        finally:
            tiny_server.shutdown()
            tiny_thread.join(timeout=1)


if __name__ == '__main__':
    unittest.main()