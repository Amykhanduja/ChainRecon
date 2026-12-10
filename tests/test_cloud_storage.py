import http.server
import socket
import threading
import time
import unittest

from backend.config import AppConfig
from backend.discovery.cloud_storage import (
    _identify_provider_by_domain,
    check_cloud_storage,
)
from backend.discovery.models import Asset


class _S3LocalHandler(http.server.BaseHTTPRequestHandler):
    _lock = threading.Lock()
    received_requests: list = []

    @classmethod
    def clear_requests(cls):
        with cls._lock:
            cls.received_requests.clear()

    @classmethod
    def get_requests(cls):
        with cls._lock:
            return list(cls.received_requests)

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        with self._lock:
            self.received_requests.append((self.command, self.path))
        self.send_response(200)
        self.send_header("Server", "AmazonS3")
        self.end_headers()

    def do_GET(self):
        with self._lock:
            self.received_requests.append((self.command, self.path))
        self.send_response(200)
        self.send_header("Server", "AmazonS3")
        self.end_headers()


class _GCSForbiddenHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        self.send_response(403)
        self.send_header("Server", "UploadServer")
        self.end_headers()


class TestCloudStorage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s3_server = http.server.HTTPServer(("127.0.0.1", 0), _S3LocalHandler)
        cls.s3_port = cls.s3_server.server_port
        threading.Thread(target=cls.s3_server.serve_forever, daemon=True).start()

        cls.gcs_server = http.server.HTTPServer(("127.0.0.1", 0), _GCSForbiddenHandler)
        cls.gcs_port = cls.gcs_server.server_port
        threading.Thread(target=cls.gcs_server.serve_forever, daemon=True).start()

        cls.config = AppConfig(
            allow_local_lab=True,
            local_lab_allowed_hosts=("127.0.0.1", "localhost"),
        )

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.s3_server, cls.gcs_server):
            srv.shutdown()
            srv.server_close()

    def test_domain_provider_identification(self):
        self.assertEqual(
            _identify_provider_by_domain("test-bucket.s3.amazonaws.com"),
            "AWS S3",
        )
        self.assertEqual(
            _identify_provider_by_domain("test.storage.googleapis.com"),
            "Google Cloud Storage",
        )
        self.assertEqual(
            _identify_provider_by_domain("test.blob.core.windows.net"),
            "Azure Blob Storage",
        )
        self.assertIsNone(_identify_provider_by_domain("example.com"))

    def test_aws_s3_detection_and_public(self):
        asset = Asset(domain="127.0.0.1")
        asset.web = {
            "available": True,
            "server": "AmazonS3",
            "url": f"http://127.0.0.1:{self.s3_port}",
        }
        check_cloud_storage(asset, config=self.config)

        self.assertTrue(asset.cloud_storage["detected"])
        self.assertEqual(asset.cloud_storage["provider"], "AWS S3")
        self.assertTrue(asset.cloud_storage["publicly_accessible"])
        self.assertEqual(asset.cloud_storage["status_code"], 200)

    def test_gcs_access_denied(self):
        asset = Asset(domain="127.0.0.1")
        asset.web = {
            "available": True,
            "server": "UploadServer",
            "url": f"http://127.0.0.1:{self.gcs_port}",
        }
        check_cloud_storage(asset, config=self.config)

        self.assertTrue(asset.cloud_storage["detected"])
        self.assertEqual(asset.cloud_storage["provider"], "Google Cloud Storage")
        self.assertFalse(asset.cloud_storage["publicly_accessible"])
        self.assertEqual(asset.cloud_storage["status_code"], 403)
        self.assertIn("Access Denied", asset.cloud_storage["evidence"])

    def test_azure_blob_network_failure(self):
        hold_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        hold_sock.bind(("127.0.0.1", 0))
        hold_sock.listen(1)
        hold_port = hold_sock.getsockname()[1]

        def _hold():
            try:
                conn, _ = hold_sock.accept()
                time.sleep(0.6)
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=_hold, daemon=True)
        t.start()
        try:
            asset = Asset(domain="127.0.0.1")
            asset.web = {
                "available": True,
                "server": "Windows-Azure-Blob",
                "url": f"http://127.0.0.1:{hold_port}",
            }
            check_cloud_storage(asset, timeout=0.2, config=self.config)

            self.assertTrue(asset.cloud_storage["detected"])
            self.assertEqual(asset.cloud_storage["provider"], "Azure Blob Storage")
            self.assertFalse(asset.cloud_storage["publicly_accessible"])
            self.assertIn("Connection failed", asset.cloud_storage["evidence"])
        finally:
            hold_sock.close()
            t.join(timeout=2)

    def test_non_cloud_response(self):
        asset = Asset(domain="example.com")
        asset.web = {"available": True, "server": "nginx/1.18.0"}

        check_cloud_storage(asset, config=self.config)

        self.assertEqual(asset.cloud_storage, {})

    def test_header_based_detection(self):
        asset = Asset(domain="assets.mycustomdomain.com")
        asset.web = {
            "available": True,
            "server": "AmazonS3",
            "url": f"http://127.0.0.1:{self.s3_port}",
        }

        check_cloud_storage(asset, config=self.config)

        self.assertTrue(asset.cloud_storage["detected"])
        self.assertEqual(asset.cloud_storage["provider"], "AWS S3")
        self.assertTrue(asset.cloud_storage["publicly_accessible"])

    def test_no_bruteforce_or_object_access(self):
        _S3LocalHandler.clear_requests()
        asset = Asset(domain="127.0.0.1")
        asset.web = {
            "available": True,
            "server": "AmazonS3",
            "url": f"http://127.0.0.1:{self.s3_port}",
        }
        check_cloud_storage(asset, config=self.config)

        self.assertEqual(_S3LocalHandler.get_requests(), [("HEAD", "/")])


if __name__ == "__main__":
    unittest.main()
