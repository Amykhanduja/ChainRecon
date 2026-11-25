import datetime
import http.server
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend.discovery.models import Asset
from backend.discovery.tls_checker import enrich_asset_with_tls, fetch_tls_info


def _generate_tls_test_certs(tmpdir: str):
    now = datetime.datetime.now(datetime.timezone.utc)

    def _make_self_signed(prefix: str, cn: str, not_before, not_after):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(cn)]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        cert_path = os.path.join(tmpdir, f"{prefix}_cert.pem")
        key_path = os.path.join(tmpdir, f"{prefix}_key.pem")
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as f:
            f.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )
        return cert_path, key_path

    valid_pair = _make_self_signed(
        "valid",
        "localhost",
        now - datetime.timedelta(days=1),
        now + datetime.timedelta(days=30),
    )
    expired_pair = _make_self_signed(
        "expired",
        "localhost",
        now - datetime.timedelta(days=10),
        now - datetime.timedelta(days=1),
    )
    return valid_pair, expired_pair


class _SimpleHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")


def _start_server(cert_pair=None):
    srv = http.server.HTTPServer(("127.0.0.1", 0), _SimpleHandler)
    if cert_pair is not None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert_pair[0], keyfile=cert_pair[1])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, srv.server_port


class TestTLSChecker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir_obj = tempfile.TemporaryDirectory()
        valid_pair, expired_pair = _generate_tls_test_certs(cls.tmpdir_obj.name)
        cls.valid_tls_srv, cls.valid_tls_port = _start_server(valid_pair)
        cls.expired_tls_srv, cls.expired_tls_port = _start_server(expired_pair)
        cls.plain_http_srv, cls.plain_http_port = _start_server(None)

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.valid_tls_srv, cls.expired_tls_srv, cls.plain_http_srv):
            srv.shutdown()
            srv.server_close()
        cls.tmpdir_obj.cleanup()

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

    def test_tls_valid_and_expired_certificate_collection(self):
        valid_info = fetch_tls_info("127.0.0.1", port=self.valid_tls_port)
        self.assertTrue(valid_info["available"])
        self.assertTrue(valid_info["version"].startswith("TLS"))
        self.assertIn("localhost", valid_info["certificate"]["subject"])
        self.assertFalse(valid_info["certificate"]["expired"])

        asset = Asset(domain="localhost")
        asset.web = {
            "available": True,
            "url": f"https://localhost:{self.expired_tls_port}",
        }
        enrich_asset_with_tls(asset)
        self.assertTrue(asset.tls_info["available"])
        self.assertTrue(asset.tls_info["certificate"]["expired"])

    def test_tls_connection_failure(self):
        # Bind and close an ephemeral port to trigger a genuine ConnectionRefusedError
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()

        info = fetch_tls_info("127.0.0.1", port=closed_port)
        self.assertEqual(info, {"available": False})

    def test_tls_timeout(self):
        hold_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        hold_sock.bind(("127.0.0.1", 0))
        hold_sock.listen(1)
        hold_port = hold_sock.getsockname()[1]

        def _hold():
            try:
                conn, _ = hold_sock.accept()
                time.sleep(0.5)
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=_hold, daemon=True)
        t.start()
        try:
            info = fetch_tls_info("127.0.0.1", port=hold_port, timeout=0.1)
            self.assertEqual(info, {"available": False})
        finally:
            hold_sock.close()
            t.join(timeout=2)

    def test_tls_ssl_error(self):
        # Connecting with TLS to a plain HTTP server triggers a genuine SSL handshake error
        info = fetch_tls_info("127.0.0.1", port=self.plain_http_port)
        self.assertEqual(info, {"available": False})


if __name__ == "__main__":
    unittest.main()
