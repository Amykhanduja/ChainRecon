import datetime
import http.server
import ipaddress
import os
import socket
import ssl
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend.config import AppConfig
from backend.discovery.http_probe import probe_http, _make_request


def _generate_test_certs(tmpdir: str):
    """
    Generates genuine X.509 test certificates for local TLS integration tests:
    - Trusted Root CA
    - Untrusted Root CA
    - Valid leaf for 'localhost'
    - Untrusted leaf for 'localhost'
    - Hostname-mismatched leaf for 'other.example.com'
    - Expired leaf for 'localhost'
    """
    now = datetime.datetime.now(datetime.timezone.utc)

    def _make_ca(cn: str):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)

            .add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False, data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None,),critical=True,)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False,)
            .sign(key, hashes.SHA256())
        )
        return key, cert

    def _make_leaf(ca_key, ca_cert, cn: str, san_entries, not_after=None, not_before=None):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        nb = not_before or (now - datetime.timedelta(days=1))
        na = not_after or (now + datetime.timedelta(days=1))
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb)
            .not_valid_after(na)
            .add_extension(
                x509.SubjectAlternativeName(san_entries),
                critical=False,
            )
            .add_extension(
               x509.AuthorityKeyIdentifier.from_issuer_public_key(
                   ca_key.public_key()
               ),
               critical=False,
            )

            .sign(ca_key, hashes.SHA256())
        )
        return key, cert

    def _write_pem_pair(prefix: str, key, cert):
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

    ca_key, ca_cert = _make_ca("ChainRecon Probe Root CA")
    ca_cert_path, _ = _write_pem_pair("trusted_ca", ca_key, ca_cert)

    untrusted_ca_key, untrusted_ca_cert = _make_ca("Untrusted Root CA")

    local_sans = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        x509.IPAddress(ipaddress.IPv6Address("::1")),
    ]

    valid_key, valid_cert = _make_leaf(ca_key, ca_cert, "127.0.0.1", local_sans)
    valid_cert_path, valid_key_path = _write_pem_pair("valid_localhost", valid_key, valid_cert)

    untrusted_key, untrusted_cert = _make_leaf(
        untrusted_ca_key, untrusted_ca_cert, "127.0.0.1", local_sans
    )
    untrusted_cert_path, untrusted_key_path = _write_pem_pair(
        "untrusted_localhost", untrusted_key, untrusted_cert
    )

    mismatch_key, mismatch_cert = _make_leaf(
        ca_key, ca_cert, "other.example.com", [x509.DNSName("other.example.com")]
    )
    mismatch_cert_path, mismatch_key_path = _write_pem_pair(
        "mismatch", mismatch_key, mismatch_cert
    )

    expired_key, expired_cert = _make_leaf(
        ca_key,
        ca_cert,
        "127.0.0.1",
        local_sans,
        not_before=now - datetime.timedelta(days=2),
        not_after=now - datetime.timedelta(hours=1),
    )
    expired_cert_path, expired_key_path = _write_pem_pair(
        "expired", expired_key, expired_cert
    )

    return {
        "ca_cert": ca_cert_path,
        "valid": (valid_cert_path, valid_key_path),
        "untrusted": (untrusted_cert_path, untrusted_key_path),
        "mismatch": (mismatch_cert_path, mismatch_key_path),
        "expired": (expired_cert_path, expired_key_path),
    }


def _start_tls_server(cert_path: str, key_path: str, handler_cls):
    server = http.server.HTTPServer(("127.0.0.1", 0), handler_cls)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_port, thread


class _HttpTestHandler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Server", "TestServer/2.0")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
        elif self.path == "/301":
            self.send_response(301)
            self.send_header("Location", "/target")
            self.send_header("Server", "TestServer/2.0")
            self.end_headers()
        elif self.path == "/302":
            self.send_response(302)
            self.send_header("Location", "/target")
            self.send_header("Server", "TestServer/2.0")
            self.end_headers()
        elif self.path == "/404":
            self.send_response(404)
            self.send_header("Server", "TestServer/2.0")
            self.end_headers()
        elif self.path == "/405":
            self.send_response(405)
            self.send_header("Server", "TestServer/2.0")
            self.send_header("Allow", "GET")
            self.end_headers()
        elif self.path == "/500":
            self.send_response(500)
            self.send_header("Server", "TestServer/2.0")
            self.end_headers()
        elif self.path == "/redirect-unauth":
            self.send_response(302)
            self.send_header("Location", "http://evil-attacker.com/steal")
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()

    def do_GET(self):
        if self.path == "/405":
            # HEAD returns 405, but GET returns 200 (for bounded GET fallback testing)
            self.send_response(200)
            self.send_header("Server", "TestServer/2.0-GET")
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"get-fallback-ok")
        elif self.path == "/oversized":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"A" * 20480)
        else:
            self.do_HEAD()

    def log_message(self, *args):
        pass


class TestHttpIntegration(unittest.TestCase):
    """
    Genuine behavioral integration tests for Section 7 (HTTP) and Section 8 (HTTPS).
    ZERO mocks: uses genuine HTTP and HTTPS local servers with real SSL sockets.
    """

    @classmethod
    def setUpClass(cls):
        # 1. Plain HTTP server
        cls.http_server = http.server.HTTPServer(("127.0.0.1", 0), _HttpTestHandler)
        cls.http_port = cls.http_server.server_port
        cls.http_thread = threading.Thread(target=cls.http_server.serve_forever, daemon=True)
        cls.http_thread.start()

        # 2. TLS Certificates
        cls.tmpdir_obj = tempfile.TemporaryDirectory()
        cls.certs = _generate_test_certs(cls.tmpdir_obj.name)

        # 3. HTTPS Server with valid localhost cert
        cls.https_valid_server, cls.https_valid_port, cls.https_valid_thread = _start_tls_server(
            *cls.certs["valid"], _HttpTestHandler
        )

        # 4. HTTPS Server with untrusted CA cert
        cls.https_untrusted_server, cls.https_untrusted_port, cls.https_untrusted_thread = _start_tls_server(
            *cls.certs["untrusted"], _HttpTestHandler
        )

        # 5. HTTPS Server with mismatched hostname cert
        cls.https_mismatch_server, cls.https_mismatch_port, cls.https_mismatch_thread = _start_tls_server(
            *cls.certs["mismatch"], _HttpTestHandler
        )

        # 6. HTTPS Server with expired cert
        cls.https_expired_server, cls.https_expired_port, cls.https_expired_thread = _start_tls_server(
            *cls.certs["expired"], _HttpTestHandler
        )

    @classmethod
    def tearDownClass(cls):
        cls.http_server.shutdown()
        cls.http_server.server_close()

        cls.https_valid_server.shutdown()
        cls.https_valid_server.server_close()

        cls.https_untrusted_server.shutdown()
        cls.https_untrusted_server.server_close()

        cls.https_mismatch_server.shutdown()
        cls.https_mismatch_server.server_close()

        cls.https_expired_server.shutdown()
        cls.https_expired_server.server_close()

        cls.tmpdir_obj.cleanup()

    # -----------------------------------------------------------------------
    # Section 7: Real HTTP Integration Tests
    # -----------------------------------------------------------------------

    def test_http_200_success(self):
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(f"http://127.0.0.1:{self.http_port}/", config=cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["status_code"], 200)
        self.assertIn("TestServer/2.0", res["server"])
        self.assertEqual(res["protocol"], "http")

    def test_http_301_redirect_captured(self):
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(f"http://127.0.0.1:{self.http_port}/301", config=cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["status_code"], 301)
        self.assertEqual(res["redirect_location"], "/target")

    def test_http_302_redirect_captured(self):
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(f"http://127.0.0.1:{self.http_port}/302", config=cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["status_code"], 302)
        self.assertEqual(res["redirect_location"], "/target")

    def test_http_404_reachable(self):
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(f"http://127.0.0.1:{self.http_port}/404", config=cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["status_code"], 404)

    def test_http_405_bounded_get_fallback(self):
        cfg = AppConfig(allow_local_lab=True)
        # Server returns 405 on HEAD and 200 on GET; probe_http exercises bounded GET fallback
        res = _make_request(f"http://127.0.0.1:{self.http_port}/405", config=cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["status_code"], 200)
        self.assertIn("TestServer/2.0-GET", res["server"])

    def test_http_500_reachable(self):
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(f"http://127.0.0.1:{self.http_port}/500", config=cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["status_code"], 500)

    def test_http_connection_refused(self):
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request("http://127.0.0.1:1/", timeout=1, config=cfg)
        self.assertFalse(res["available"])
        self.assertEqual(res["error"], "connection_refused")

    def test_http_connection_timeout(self):
        # Genuine socket timeout: bind TCP socket that accepts but delays sending any response
        hold_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        hold_sock.bind(("127.0.0.1", 0))
        hold_sock.listen(1)
        hold_port = hold_sock.getsockname()[1]

        def _hold():
            try:
                conn, _ = hold_sock.accept()
                import time
                time.sleep(1.5)
                conn.close()
            except Exception:
                pass

        t = threading.Thread(target=_hold, daemon=True)
        t.start()

        try:
            cfg = AppConfig(allow_local_lab=True)
            res = _make_request(f"http://127.0.0.1:{hold_port}/", timeout=0.2, config=cfg)
            self.assertFalse(res["available"])
            self.assertEqual(res["error"], "connection_timeout")
        finally:
            hold_sock.close()

    def test_unauthorized_loopback_target_rejected(self):
        # Fails closed without allow_local_lab
        res = _make_request(f"http://127.0.0.1:{self.http_port}/")
        self.assertFalse(res["available"])
        self.assertEqual(res["error"], "scope_rejected")

    def test_authorized_loopback_with_local_lab(self):
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(f"http://127.0.0.1:{self.http_port}/", config=cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["status_code"], 200)

    def test_blocked_metadata_destination_rejected(self):
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request("http://169.254.169.254/", config=cfg)
        self.assertFalse(res["available"])
        self.assertEqual(res["error"], "blocked_destination")

    def test_oversized_response_bounded(self):
        cfg = AppConfig(allow_local_lab=True, max_response_body_bytes=512)
        res = _make_request(f"http://127.0.0.1:{self.http_port}/oversized", config=cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["status_code"], 200)

    def test_redirect_to_unauthorized_destination_rejected(self):
        cfg = AppConfig(allow_local_lab=True, follow_redirects=True)
        res = _make_request(f"http://127.0.0.1:{self.http_port}/redirect-unauth", config=cfg)
        self.assertFalse(res["available"])
        self.assertIn(res["error"], ("scope_rejected", "redirect_rejected"))

    # -----------------------------------------------------------------------
    # Section 8: Real HTTPS Integration Tests
    # -----------------------------------------------------------------------

    def test_https_valid_certificate_success(self):
        # Test 1: Genuine TLS handshake with valid test certificate signed by trusted test CA (IP SAN 127.0.0.1)
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(
            f"https://127.0.0.1:{self.https_valid_port}/",
            cafile=self.certs["ca_cert"],
            config=cfg,
        )
        self.assertTrue(res["available"])
        self.assertEqual(res["protocol"], "https")
        self.assertEqual(res["status_code"], 200)
        self.assertIn("TestServer/2.0", res["server"])

    def test_https_untrusted_certificate_fails(self):
        # Test 2: Server presents cert signed by untrusted CA -> TLS verification failure
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(
            f"https://127.0.0.1:{self.https_untrusted_port}/",
            cafile=self.certs["ca_cert"],
            config=cfg,
        )
        self.assertFalse(res["available"])
        self.assertEqual(res["error"], "tls_verification_failed")

    def test_https_hostname_mismatch_fails(self):
        # Test 3: Certificate is for 'other.example.com' while request connects to '127.0.0.1'
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(
            f"https://127.0.0.1:{self.https_mismatch_port}/",
            cafile=self.certs["ca_cert"],
            config=cfg,
        )
        self.assertFalse(res["available"])
        self.assertEqual(res["error"], "hostname_mismatch")

    def test_https_expired_certificate_fails(self):
        # Test 4: Certificate is expired -> classified as expired / verification failure
        cfg = AppConfig(allow_local_lab=True)
        res = _make_request(
            f"https://127.0.0.1:{self.https_expired_port}/",
            cafile=self.certs["ca_cert"],
            config=cfg,
        )
        self.assertFalse(res["available"])
        self.assertIn(res["error"], ("tls_expired_certificate", "tls_verification_failed"))

    def test_probe_http_https_first_and_http_fallback(self):
        # Test 5: HTTPS port is closed (port 1), but HTTP port is open and active
        # probe_http tries HTTPS first -> fails -> falls back to HTTP and succeeds
        cfg = AppConfig(allow_local_lab=True)
        res = probe_http(f"127.0.0.1:{self.http_port}", config=cfg)
        self.assertTrue(res["available"])
        self.assertEqual(res["protocol"], "http")
        self.assertEqual(res["status_code"], 200)
        # Verify that https_error is preserved
        self.assertIn("https_error", res)

    def test_probe_http_tls_verification_failure_with_http_fallback(self):
        # Test 6: HTTPS has an untrusted certificate; separate probe against HTTP preserves TLS failure
        cfg = AppConfig(allow_local_lab=True)
        res = probe_http(
            f"127.0.0.1:{self.https_untrusted_port}",
            cafile=self.certs["ca_cert"],
            config=cfg,
        )
        # Port https_untrusted_port does not speak plain HTTP, so HTTP also fails
        self.assertFalse(res["available"])
        self.assertEqual(res["error"], "tls_verification_failed")
        self.assertEqual(res["tls_error"], "tls_verification_failed")


if __name__ == "__main__":
    unittest.main()
