from datetime import datetime, timezone
import http.server
import json
import os
import tempfile
import threading
import unittest
import ssl
import re

from backend import config
from backend.config import AppConfig
from backend.scanner.checks.backup_database_exposure import check_backup_database_exposure
from backend.scanner.checks.cicd_exposure import check_cicd_exposure
from backend.scanner.checks.cloud_storage_exposure import (
    _select_provider_mode,
    check_cloud_storage_exposure,
)
from backend.scanner.checks.cookie_attributes import check_cookie_attributes
from backend.scanner.checks.cors import check_cors
from backend.scanner.checks.default_pages import check_default_pages
from backend.scanner.checks.dangerous_http_methods import check_dangerous_http_methods
from backend.scanner.checks.directory_listing import check_directory_listing
from backend.scanner.checks.debug_interfaces import check_debug_interfaces
from backend.scanner.checks.exposed_api_docs import check_exposed_api_docs
from backend.scanner.checks.exposed_env import check_exposed_env
from backend.scanner.checks.exposed_git import check_exposed_git
from backend.scanner.checks.https_enforcement import check_https_enforcement
from backend.scanner.checks.security_headers import check_security_headers
from backend.scanner.checks.verbose_error import check_verbose_error
from backend.scanner.models import Finding
from backend.scanner.output import save_findings
from backend.scanner.scanner import MisconfigurationScanner
from backend.utils.http import scoped_request_policy


def _create_self_signed_cert():
    """Create a self-signed certificate for testing."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import datetime
    import ipaddress

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, u"localhost"),
    ])
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    ).add_extension(
        x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            x509.DNSName(u"localhost"),
        ]),
        critical=False,
    ).sign(key, hashes.SHA256())

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    return cert_pem, key_pem


# Create certificate files for testing
_cert_pem, _key_pem = _create_self_signed_cert()

# Create separate files: one for server (cert+key), one for client CA verification (cert only)
_cert_key_file = tempfile.NamedTemporaryFile(mode='wb', delete=False, suffix='.pem')
_cert_key_file.write(_cert_pem)
_cert_key_file.write(_key_pem)
_cert_key_file.close()

_ca_file = tempfile.NamedTemporaryFile(mode='wb', delete=False, suffix='.pem')
_ca_file.write(_cert_pem)
_ca_file.close()

# Backward compatibility - use cert+key file for server, CA file for client
_cert_file = _cert_key_file


class _VulnerableTestHandler(http.server.BaseHTTPRequestHandler):
    """Real local HTTP server exposing controlled misconfigurations for Stage 2 tests."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_OPTIONS(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # Vulnerable CORS: wildcard with credentials
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # Vulnerable cookies: missing Secure, HttpOnly, SameSite
            # No Domain attribute on 127.0.0.1 (host-only, no leading dot confusion)
            self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
            self.send_header("Set-Cookie", "csrftoken=xyz789; Path=/")
            self.send_header("Set-Cookie", "tracking_id=track123; Path=/")
            self.end_headers()
            self.wfile.write(b"<html><body>Vulnerable Test Home</body></html>")
        elif self.path == "/config/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><title>Index of /config</title></html>")
        elif self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/main\n")
        elif self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"DB_HOST=127.0.0.1\nAPP_ENV=testing\n")
        elif self.path == "/.this_should_404_test":
            self.send_response(500)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b"Fatal error: Uncaught Exception in /var/www/html/index.php on line 42 Stack trace:"
            )
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")


class _HardenedTestHandler(http.server.BaseHTTPRequestHandler):
    """Real local HTTP server with security headers present and no exposures."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_OPTIONS(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # Secure CORS: specific origin, no credentials
            self.send_header("Access-Control-Allow-Origin", "https://trusted.example.com")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            # Secure cookies with all proper attributes - missing Secure on HTTP is expected (cannot verify HTTPS)
            # But HttpOnly and SameSite are present - no findings expected
            self.send_header("Set-Cookie", "sessionid=abc123; Path=/; HttpOnly; SameSite=Strict")
            self.send_header("Set-Cookie", "__Host-session=secure123; Path=/; HttpOnly; SameSite=Strict")
            self.send_header("Set-Cookie", "preferences=dark_mode; Path=/; HttpOnly; SameSite=Lax")
            self.end_headers()
            self.wfile.write(b"<html>Welcome to my site</html>")
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")


def _make_valid_finding(**overrides) -> Finding:
    defaults = {
        "finding_id": "F-0001",
        "asset": "web.test.com",
        "url": "http://web.test.com/",
        "type": "MISSING_SECURITY_HEADER",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "title": "Missing Security Headers",
        "description": "The web server is not enforcing basic security headers.",
        "evidence": {"missing_headers": ["Strict-Transport-Security"]},
        "recommendation": "Configure the web server to include missing security headers.",
        "detected_at": datetime.now(timezone.utc).isoformat(),
    }
    defaults.update(overrides)
    return Finding(**defaults)


class TestScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln_server = http.server.HTTPServer(("127.0.0.1", 0), _VulnerableTestHandler)
        cls.vuln_port = cls.vuln_server.server_port
        cls.vuln_thread = threading.Thread(
            target=cls.vuln_server.serve_forever, daemon=True
        )
        cls.vuln_thread.start()

        cls.vuln_server_2 = http.server.HTTPServer(("127.0.0.1", 0), _VulnerableTestHandler)
        cls.vuln_port_2 = cls.vuln_server_2.server_port
        cls.vuln_thread_2 = threading.Thread(
            target=cls.vuln_server_2.serve_forever, daemon=True
        )
        cls.vuln_thread_2.start()

        cls.clean_server = http.server.HTTPServer(("127.0.0.1", 0), _HardenedTestHandler)
        cls.clean_port = cls.clean_server.server_port
        cls.clean_thread = threading.Thread(
            target=cls.clean_server.serve_forever, daemon=True
        )
        cls.clean_thread.start()

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.vuln_server, cls.vuln_server_2, cls.clean_server):
            srv.shutdown()
            srv.server_close()

    # ------------------------------------------------------------------
    # Real HTTP Check & Orchestrator Integration Tests
    # ------------------------------------------------------------------
    def test_security_headers_missing(self):
        with scoped_request_policy(allow_local_lab=True):
            findings = check_security_headers(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "MISSING_SECURITY_HEADER")
        self.assertEqual(len(findings[0].evidence["missing_headers"]), 3)

    def test_security_headers_present(self):
        with scoped_request_policy(allow_local_lab=True):
            findings = check_security_headers(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )
        self.assertEqual(len(findings), 0)

    def test_directory_listing_detected(self):
        with scoped_request_policy(allow_local_lab=True):
            findings = check_directory_listing(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "DIRECTORY_LISTING")
        self.assertEqual(findings[0].evidence["path"], "/config/")

    def test_directory_listing_normal_page(self):
        with scoped_request_policy(allow_local_lab=True):
            findings = check_directory_listing(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )
        self.assertEqual(len(findings), 0)

    def test_exposed_git_detected(self):
        with scoped_request_policy(allow_local_lab=True):
            findings = check_exposed_git(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "EXPOSED_GIT")

        with scoped_request_policy(allow_local_lab=True):
            clean_findings = check_exposed_git(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )
        self.assertEqual(len(clean_findings), 0)

    def test_exposed_env_detected(self):
        with scoped_request_policy(allow_local_lab=True):
            findings = check_exposed_env(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "EXPOSED_ENV")

        with scoped_request_policy(allow_local_lab=True):
            clean_findings = check_exposed_env(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )
        self.assertEqual(len(clean_findings), 0)

    def test_sensitive_env_assignment_detection(self):
        from backend.scanner.checks.exposed_env import (
            _has_sensitive_env_assignment,
        )

        positive_cases = (
            "API_KEY=example\n",
            "AWS_ACCESS_KEY_ID=example\n",
            "AWS_SECRET_ACCESS_KEY=example\n",
            "DB_HOST=localhost\n",
            "APP_ENV=production\n",
            "SECRET_KEY=example\n",
            "export API_KEY=example\n",
            "PASSWORD=example\n",
            "DB_PASSWORD=example\n",
            "TOKEN=example\n",
            "ACCESS_TOKEN=example\n",
            "PRIVATE_KEY=example\n",
        )

        negative_cases = (
            "This documentation mentions API_KEY but has no assignment.\n",
            "AWS credentials should be stored securely.\n",
            "# API_KEY=commented_out\n",
            "<html><body>API_KEY=not-an-env-file</body></html>",
        )

        for content in positive_cases:
            with self.subTest(content=content):
                self.assertTrue(_has_sensitive_env_assignment(content))

        for content in negative_cases:
            with self.subTest(content=content):
                self.assertFalse(_has_sensitive_env_assignment(content))

    def test_verbose_error_detected(self):
        with scoped_request_policy(allow_local_lab=True):
            findings = check_verbose_error(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "VERBOSE_ERROR")
        self.assertEqual(findings[0].evidence["indicator"], "stack trace")

        with scoped_request_policy(allow_local_lab=True):
            clean_findings = check_verbose_error(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )
        self.assertEqual(len(clean_findings), 0)

    def test_cookie_attributes_insecure_on_http(self):
        """Test detection of insecure cookies on HTTP origin."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_cookie_attributes(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )
        # Should detect cookies missing HttpOnly, SameSite (Secure missing is observed but lower severity)
        self.assertGreaterEqual(len(findings), 3)
        finding_types = {f.type for f in findings}
        self.assertIn("INSECURE_COOKIE_ATTRIBUTES", finding_types)

        # Check evidence is sanitized (no cookie values)
        for f in findings:
            self.assertIn("cookie_name", f.evidence)
            self.assertIn("attributes_missing", f.evidence)
            self.assertIn("attributes_present", f.evidence)
            self.assertIn("issues", f.evidence)
            # Ensure no prohibited keys
            self.assertNotIn("cookie", f.evidence)
            self.assertNotIn("cookies", f.evidence)
            self.assertNotIn("set-cookie", f.evidence)
            self.assertNotIn("set_cookie", f.evidence)
            self.assertNotIn("raw_cookie", f.evidence)

        # Check specific cookie findings
        cookie_names = {f.evidence["cookie_name"] for f in findings}
        self.assertIn("sessionid", cookie_names)
        self.assertIn("csrftoken", cookie_names)
        self.assertIn("tracking_id", cookie_names)

        # sessionid IS classified as likely_session (matches "session" indicator)
        # csrftoken is NOT classified as likely_session (excluded from session indicators)
        # tracking_id is unknown
        for f in findings:
            cookie_name = f.evidence["cookie_name"]
            if cookie_name == "sessionid":
                self.assertEqual(f.evidence["session_classification"], "likely_session")
                # On HTTP, likely_session missing HttpOnly/SameSite = MEDIUM
                self.assertEqual(f.severity, "MEDIUM")
            elif cookie_name == "csrftoken":
                # csrf/xsrf explicitly excluded - should be unknown
                self.assertEqual(f.evidence["session_classification"], "unknown")
                self.assertEqual(f.severity, "LOW")
            elif cookie_name == "tracking_id":
                self.assertEqual(f.evidence["session_classification"], "unknown")
                self.assertEqual(f.severity, "LOW")

    def test_cookie_attributes_secure_on_http(self):
        """Test that properly secured cookies on HTTP generate findings for insecure transport.

        On HTTP, missing Secure is now flagged as "Cookie delivered over insecure HTTP transport"
        (observed finding, not "expected" - we verified the connection IS HTTP and cookie lacks Secure).
        Clean server cookies:
        - sessionid: likely_session (matches "session") -> MEDIUM severity for insecure transport
        - __Host-session: likely_session (prefix) -> MEDIUM severity for insecure transport
        - preferences: unknown -> LOW severity for insecure transport
        """
        with scoped_request_policy(allow_local_lab=True):
            findings = check_cookie_attributes(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )
        # Clean server has cookies with HttpOnly and SameSite but NO Secure
        # Should generate findings for "Cookie delivered over insecure HTTP transport"
        self.assertEqual(len(findings), 3)
        for f in findings:
            self.assertIn("Cookie delivered over insecure HTTP transport (missing Secure flag)", f.evidence["issues"])

        # sessionid is likely_session -> MEDIUM
        session_findings = [f for f in findings if f.evidence.get("cookie_name") == "sessionid"]
        self.assertEqual(len(session_findings), 1)
        self.assertEqual(session_findings[0].severity, "MEDIUM")
        self.assertEqual(session_findings[0].confidence, "HIGH")

        # __Host-session is likely_session (prefix) -> MEDIUM
        host_findings = [f for f in findings if f.evidence.get("cookie_name") == "__Host-session"]
        self.assertEqual(len(host_findings), 1)
        self.assertEqual(host_findings[0].severity, "MEDIUM")
        self.assertEqual(host_findings[0].confidence, "HIGH")

        # preferences is unknown -> LOW
        pref_findings = [f for f in findings if f.evidence.get("cookie_name") == "preferences"]
        self.assertEqual(len(pref_findings), 1)
        self.assertEqual(pref_findings[0].severity, "LOW")
        self.assertEqual(pref_findings[0].confidence, "HIGH")

    def test_cookie_attributes_session_vs_non_session_severity(self):
        """Test context-sensitive severity: session cookies get higher severity.

        Note: csrf/xsrf are explicitly excluded from session indicators as they are
        anti-CSRF tokens, not session identifiers.
        sessionid IS classified as likely_session (matches "session" indicator).
        """
        with scoped_request_policy(allow_local_lab=True):
            findings = check_cookie_attributes(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )

        # sessionid IS classified as likely_session (matches "session" indicator)
        session_findings = [f for f in findings if f.evidence.get("cookie_name") == "sessionid"]
        self.assertEqual(len(session_findings), 1)
        # On HTTP, likely_session missing HttpOnly/SameSite = MEDIUM
        self.assertEqual(session_findings[0].severity, "MEDIUM")
        self.assertEqual(session_findings[0].evidence["session_classification"], "likely_session")

        # csrftoken is explicitly NOT classified as likely_session (excluded from session_indicators)
        csrf_findings = [f for f in findings if f.evidence.get("cookie_name") == "csrftoken"]
        self.assertEqual(len(csrf_findings), 1)
        # On HTTP, unknown classification = LOW
        self.assertEqual(csrf_findings[0].severity, "LOW")
        self.assertEqual(csrf_findings[0].evidence["session_classification"], "unknown")

        # tracking_id is non-session - should be lower severity
        tracking_findings = [f for f in findings if f.evidence.get("cookie_name") == "tracking_id"]
        self.assertEqual(len(tracking_findings), 1)
        self.assertEqual(tracking_findings[0].severity, "LOW")
        self.assertEqual(tracking_findings[0].evidence["session_classification"], "unknown")

    def test_cookie_attributes_on_https_with_tls(self):
        """Test cookie security evaluation on genuine HTTPS with TLS.

        Uses a real local TLS server with check_cookie_attributes() via safe_request().
        Uses a self-signed cert trusted via a custom CA in the test context.
        """
        import tempfile
        import subprocess
        import os
        from backend.utils.http import safe_request
        from backend.config import AppConfig
        from backend.scanner.checks.cookie_attributes import check_cookie_attributes

        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path = os.path.join(tmpdir, "test_cert.pem")
            key_path = os.path.join(tmpdir, "test_key.pem")

            # Generate self-signed cert
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", key_path, "-out", cert_path,
                "-days", "1", "-nodes", "-subj", "/CN=localhost"
            ], check=True, capture_output=True)

            # Create HTTPS server with vulnerable cookies (missing Secure)
            class _VulnerableTLSTestHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_GET(self):
                    if self.path == "/":
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
                        self.end_headers()
                        self.wfile.write(b"<html><body>Vulnerable Test Home</body></html>")
                    else:
                        self.send_response(404)
                        self.end_headers()
            # Start TLS server using SSLContext (modern approach)
            tls_server = http.server.HTTPServer(("127.0.0.1", 0), _VulnerableTLSTestHandler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=cert_path, keyfile=key_path)
            tls_server.socket = context.wrap_socket(tls_server.socket, server_side=True)
            tls_port = tls_server.server_port
            tls_thread = threading.Thread(target=tls_server.serve_forever, daemon=True)
            tls_thread.start()

            try:
                # For testing, we create a temporary trust store with CERT_REQUIRED
                import ssl as ssl_module
                test_context = ssl_module.create_default_context()
                test_context.check_hostname = False
                test_context.verify_mode = ssl_module.CERT_REQUIRED
                test_context.load_verify_locations(cert_path)

                import urllib.request
                url = f"https://127.0.0.1:{tls_port}/"
                req = urllib.request.Request(url, method="GET")
                response = urllib.request.urlopen(req, context=test_context)

                # Now manually evaluate what the check would find using the internal helpers
                from backend.scanner.checks.cookie_attributes import _parse_set_cookie_header, _evaluate_cookie_security, _determine_severity_confidence

                set_cookie_headers = response.headers.get_all("Set-Cookie", [])
                for cookie_header in set_cookie_headers:
                    cookie_name, attrs = _parse_set_cookie_header(cookie_header)
                    eval_result = _evaluate_cookie_security(cookie_name, attrs, "https")
                    severity, confidence = _determine_severity_confidence(eval_result)

                    # On HTTPS, missing Secure for likely_session should be HIGH
                    self.assertEqual(severity, "HIGH")
                    self.assertEqual(confidence, "HIGH")
                    self.assertIn("Missing Secure flag on HTTPS origin", eval_result["issues"])
                    self.assertEqual(eval_result["session_classification"], "likely_session")
            finally:
                tls_server.shutdown()
                tls_server.server_close()

    def test_cookie_attributes_http_insecure_transport_observed(self):
        """Test that missing Secure on HTTP is flagged as observed insecure transport.

        This is NOT "expected" - we verified the connection IS HTTP and cookie lacks Secure.
        For likely_session cookies, this should be MEDIUM severity with HIGH confidence.
        For unknown cookies, LOW severity with HIGH confidence.
        """
        with scoped_request_policy(allow_local_lab=True):
            findings = check_cookie_attributes(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )

        # All cookies on vulnerable server lack Secure - should have "Cookie delivered over insecure HTTP transport"
        http_transport_findings = [
            f for f in findings
            if "Cookie delivered over insecure HTTP transport (missing Secure flag)" in f.evidence.get("issues", [])
        ]
        self.assertGreaterEqual(len(http_transport_findings), 3)

        # sessionid is likely_session - should be MEDIUM severity
        session_findings = [f for f in http_transport_findings if f.evidence.get("cookie_name") == "sessionid"]
        self.assertEqual(len(session_findings), 1)
        self.assertEqual(session_findings[0].severity, "MEDIUM")
        self.assertEqual(session_findings[0].confidence, "HIGH")

        # csrftoken is unknown - should be LOW severity
        csrf_findings = [f for f in http_transport_findings if f.evidence.get("cookie_name") == "csrftoken"]
        self.assertEqual(len(csrf_findings), 1)
        self.assertEqual(csrf_findings[0].severity, "LOW")
        self.assertEqual(csrf_findings[0].confidence, "HIGH")

        # tracking_id is unknown - should be LOW severity
        tracking_findings = [f for f in http_transport_findings if f.evidence.get("cookie_name") == "tracking_id"]
        self.assertEqual(len(tracking_findings), 1)
        self.assertEqual(tracking_findings[0].severity, "LOW")
        self.assertEqual(tracking_findings[0].confidence, "HIGH")

    def test_cookie_attributes_csrf_xsrf_not_session(self):
        """Test that csrf/xsrf cookies are explicitly NOT classified as session.

        These are anti-CSRF tokens, not session identifiers.
        """
        with scoped_request_policy(allow_local_lab=True):
            findings = check_cookie_attributes(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )

        csrf_findings = [f for f in findings if f.evidence.get("cookie_name") == "csrftoken"]
        self.assertEqual(len(csrf_findings), 1)
        self.assertEqual(csrf_findings[0].evidence["session_classification"], "unknown")
        self.assertFalse(csrf_findings[0].evidence["has_session_indicators"])
        # On HTTP, unknown cookies missing HttpOnly/SameSite + insecure transport = LOW
        self.assertEqual(csrf_findings[0].severity, "LOW")

    def test_cookie_attributes_secure_cookies_on_https_no_findings(self):
        """Test that properly secured cookies on HTTPS generate no findings."""
        import tempfile
        import subprocess
        import os
        from backend.scanner.checks.cookie_attributes import check_cookie_attributes

        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path = os.path.join(tmpdir, "test_cert.pem")
            key_path = os.path.join(tmpdir, "test_key.pem")

            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", key_path, "-out", cert_path,
                "-days", "1", "-nodes", "-subj", "/CN=localhost"
            ], check=True, capture_output=True)

            # Create HTTPS server with SECURE cookies (all attributes present)
            class _SecureTLSTestHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_GET(self):
                    if self.path == "/":
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        # Secure cookie with all attributes
                        self.send_header("Set-Cookie", "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Strict")
                        self.end_headers()
                        self.wfile.write(b"<html><body>Secure TLS Test</body></html>")
                    else:
                        self.send_response(404)
                        self.end_headers()

            tls_server = http.server.HTTPServer(("127.0.0.1", 0), _SecureTLSTestHandler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=cert_path, keyfile=key_path)
            tls_server.socket = context.wrap_socket(tls_server.socket, server_side=True)
            tls_port = tls_server.server_port
            tls_thread = threading.Thread(target=tls_server.serve_forever, daemon=True)
            tls_thread.start()

            try:
                import ssl as ssl_module
                test_context = ssl_module.create_default_context()
                test_context.check_hostname = False
                test_context.verify_mode = ssl_module.CERT_REQUIRED
                test_context.load_verify_locations(cert_path)

                import urllib.request
                url = f"https://127.0.0.1:{tls_port}/"
                req = urllib.request.Request(url, method="GET")
                response = urllib.request.urlopen(req, context=test_context)

                from backend.scanner.checks.cookie_attributes import _parse_set_cookie_header, _evaluate_cookie_security, _determine_severity_confidence

                set_cookie_headers = response.headers.get_all("Set-Cookie", [])
                for cookie_header in set_cookie_headers:
                    cookie_name, attrs = _parse_set_cookie_header(cookie_header)
                    eval_result = _evaluate_cookie_security(cookie_name, attrs, "https")

                    # Should have NO issues
                    self.assertEqual(len(eval_result["issues"]), 0)
                    severity, confidence = _determine_severity_confidence(eval_result)
                    self.assertEqual(severity, "INFO")
                    self.assertEqual(confidence, "HIGH")
            finally:
                tls_server.shutdown()
                tls_server.server_close()

    # ------------------------------------------------------------------
    # CORS Misconfiguration Tests
    # ------------------------------------------------------------------
    def test_cors_wildcard_origin(self):
        """Test detection of wildcard Access-Control-Allow-Origin."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_cors(
                f"127.0.0.1:{self.vuln_port}", {"protocol": "http"}
            )
        # Vulnerable server returns ACAO: * with credentials
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "CORS_MISCONFIGURATION")
        self.assertEqual(findings[0].evidence["acao_header"], "*")
        self.assertEqual(findings[0].evidence["acac_header"], True)
        self.assertEqual(findings[0].evidence["vulnerability_type"], "wildcard_origin")
        self.assertEqual(findings[0].severity, "MEDIUM")
        self.assertEqual(findings[0].confidence, "HIGH")

    def test_cors_no_headers(self):
        """Test that missing CORS headers generates no findings."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_cors(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )
        # Hardened server returns specific origin with no credentials
        self.assertEqual(len(findings), 0)

    def test_cors_reflected_origin(self):
        """Test detection of reflected Origin header."""
        class _ReflectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_OPTIONS(self):
                if self.path == "/":
                    origin = self.headers.get("Origin", "")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _ReflectHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cors(
                    f"127.0.0.1:{port}", {"protocol": "http"}
                )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].type, "CORS_MISCONFIGURATION")
            self.assertEqual(findings[0].evidence["vulnerability_type"], "reflected_origin")
            self.assertEqual(len(findings[0].evidence["reflected_origins"]), 2)
            self.assertEqual(findings[0].evidence["acac_header"], True)
            # Reflected with credentials -> MEDIUM
            self.assertEqual(findings[0].severity, "MEDIUM")
        finally:
            server.shutdown()
            server.server_close()

    def test_cors_reflected_origin_no_credentials(self):
        """Test reflected origin without credentials is LOW severity."""
        class _ReflectNoCredsHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_OPTIONS(self):
                if self.path == "/":
                    origin = self.headers.get("Origin", "")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Access-Control-Allow-Origin", origin)
                    # No credentials header
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _ReflectNoCredsHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cors(
                    f"127.0.0.1:{port}", {"protocol": "http"}
                )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].type, "CORS_MISCONFIGURATION")
            self.assertEqual(findings[0].evidence["vulnerability_type"], "reflected_origin")
            self.assertEqual(findings[0].evidence["acac_header"], False)
            self.assertEqual(findings[0].severity, "LOW")
        finally:
            server.shutdown()
            server.server_close()

    def test_cors_exact_allowed_origin(self):
        """Test exact allowed origin (not reflected) generates no findings."""
        class _ExactOriginHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_OPTIONS(self):
                if self.path == "/":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    # Only allows specific origin
                    self.send_header("Access-Control-Allow-Origin", "https://specific.example.com")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _ExactOriginHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cors(
                    f"127.0.0.1:{port}", {"protocol": "http"}
                )
            self.assertEqual(len(findings), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_cors_options_failure(self):
        """Test OPTIONS request failure (405, 500, etc.) generates no findings."""
        class _OptionsFailHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_OPTIONS(self):
                self.send_response(405)
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _OptionsFailHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cors(
                    f"127.0.0.1:{port}", {"protocol": "http"}
                )
            self.assertEqual(len(findings), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_scanner_orchestrator(self):
        raw_assets = {
            "assets": [
                {
                    "domain": "127.0.0.1",
                    "web": {
                        "available": True,
                        "protocol": "http",
                        "port": self.vuln_port,
                    },
                },
                {
                    "domain": "localhost",
                    "web": {"available": False},
                },
            ]
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            asset_path = os.path.join(tmpdir, "asset_list.json")
            with open(asset_path, "w", encoding="utf-8") as f:
                json.dump(raw_assets, f)

            scanner_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            scanner = MisconfigurationScanner(asset_path, config=scanner_config)
            findings = scanner.run_scan()

        # With the vulnerable server, we expect 5 original findings + cookie findings + cors findings
        # Vulnerable server sets 3 cookies, all with issues
        # Vulnerable server has wildcard CORS with credentials
        self.assertGreaterEqual(len(findings), 9)
        finding_types = {f.type for f in findings}
        self.assertIn("MISSING_SECURITY_HEADER", finding_types)
        self.assertIn("DIRECTORY_LISTING", finding_types)
        self.assertIn("EXPOSED_GIT", finding_types)
        self.assertIn("EXPOSED_ENV", finding_types)
        self.assertIn("VERBOSE_ERROR", finding_types)
        self.assertIn("INSECURE_COOKIE_ATTRIBUTES", finding_types)
        self.assertIn("CORS_MISCONFIGURATION", finding_types)
        ids = [f.finding_id for f in findings]
        # 5 original + 3 cookie findings + 1 cors finding = 9 unique finding IDs
        self.assertEqual(len(set(ids)), 9)
        self.assertTrue(all(i.startswith("F-") for i in ids))
        self.assertTrue(all(f.asset == "127.0.0.1" for f in findings))

    # ------------------------------------------------------------------
    # Input Validation Tests (Missing file, Invalid JSON, Bad Schema)
    # ------------------------------------------------------------------
    def test_load_assets_missing_file(self):
        scanner_config = AppConfig(
            target_domain="test.com",
            authorized_domains=("test.com",),
        )
        scanner = MisconfigurationScanner(
            "/nonexistent/path/to/asset_list.json",
            config=scanner_config,
        )
        self.assertEqual(scanner.load_assets(), [])
        self.assertEqual(scanner.run_scan(), [])

    def test_load_assets_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_json_path = os.path.join(tmpdir, "bad.json")
            with open(bad_json_path, "w", encoding="utf-8") as f:
                f.write("{corrupted json: [1, 2")

            scanner_config = AppConfig(
                target_domain="test.com",
                authorized_domains=("test.com",),
            )
            scanner = MisconfigurationScanner(
                bad_json_path, config=scanner_config
            )
            self.assertEqual(scanner.load_assets(), [])
            self.assertEqual(scanner.run_scan(), [])

    def test_load_assets_incorrect_json_root_type(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, payload in enumerate(["[]", '"string_root"', "123", "null"]):
                path = os.path.join(tmpdir, f"root_{idx}.json")
                with open(path, "w", encoding="utf-8") as f:
                    f.write(payload)
                scanner_config = AppConfig(
                    target_domain="test.com",
                    authorized_domains=("test.com",),
                )
                scanner = MisconfigurationScanner(path, config=scanner_config)
                self.assertEqual(scanner.load_assets(), [])

    def test_load_assets_missing_or_invalid_assets_list(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            payloads = [
                {"metadata": {"count": 0}},
                {"assets": None},
                {"assets": "not-a-list"},
                {"assets": {"domain": "example.com"}},
            ]
            for idx, data in enumerate(payloads):
                path = os.path.join(tmpdir, f"invalid_assets_{idx}.json")
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(data, f)
                scanner_config = AppConfig(
                    target_domain="test.com",
                    authorized_domains=("test.com",),
                )
                scanner = MisconfigurationScanner(path, config=scanner_config)
                self.assertEqual(scanner.load_assets(), [])

    def test_malformed_individual_assets_missing_domain_and_bad_web_metadata(self):
        raw_data = {
            "assets": [
                "not-an-object",
                12345,
                None,
                {},
                {"domain": ""},
                {"domain": "   "},
                {"domain": "invalid..domain.com", "web": {"available": True}},
                {"domain": "2130706433", "web": {"available": True}},
                {"domain": "nullweb.test.com", "web": None},
                {"domain": "strweb.test.com", "web": "invalid"},
                {"domain": "listweb.test.com", "web": []},
                {"domain": "noavail.test.com", "web": {"protocol": "http"}},
                {"domain": "stravail.test.com", "web": {"available": "yes"}},
                {"domain": "badproto.test.com", "web": {"available": True, "protocol": "file"}},
                {"domain": "badport.test.com", "web": {"available": True, "protocol": "http", "port": 99999}},
                {"domain": "mismatch.test.com", "web": {"available": True, "url": "http://other.com/"}},
                {
                    "domain": "valid.test.com",
                    "ports": [80, 443],
                    "services": {80: "http", 443: "https"},
                    "environment": "staging",
                    "tls_info": {"available": True, "version": "TLSv1.3"},
                    "cloud_storage": {"detected": False},
                    "web": {"available": True, "protocol": "https"},
                },
            ]
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "mixed_assets.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(raw_data, f)

            scanner = MisconfigurationScanner(path)
            loaded = scanner.load_assets()

            web_available = [a for a in loaded if a["web"]["available"] is True]
            self.assertEqual(len(web_available), 1)
            self.assertEqual(web_available[0]["domain"], "valid.test.com")
            self.assertEqual(web_available[0]["environment"], "staging")
            self.assertEqual(web_available[0]["ports"], [80, 443])
            self.assertEqual(
                web_available[0]["tls_info"], {"available": True, "version": "TLSv1.3"}
            )

    # ------------------------------------------------------------------
    # Deduplication & Port-Aware Asset Handling Tests
    # ------------------------------------------------------------------
    def test_duplicate_assets_deduplicated_and_distinct_ports_preserved(self):
        raw_assets = [
            {
                "domain": "127.0.0.1",
                "web": {"available": True, "protocol": "http", "port": self.vuln_port},
            },
            {
                "domain": "127.0.0.1",
                "web": {"available": True, "url": f"http://127.0.0.1:{self.vuln_port}"},
            },
            {
                "domain": "127.0.0.1",
                "web": {"available": True, "url": f"http://127.0.0.1:{self.vuln_port}/"},
            },
            {
                "domain": "127.0.0.1",
                "web": {"available": True, "url": f"http://127.0.0.1:{self.vuln_port_2}"},
            },
            {
                "domain": "LOCALHOST.",
                "web": {"available": True, "url": f"http://localhost:{self.vuln_port}"},
            },
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "dup_assets.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"assets": raw_assets}, f)

            scanner = MisconfigurationScanner(path, config=AppConfig(allow_local_lab=True))
            scanner.checks = [check_security_headers]
            findings = scanner.run_scan()

            self.assertEqual(len(scanner.web_assets), 3)
            self.assertEqual(len(findings), 3)

            urls = [f.url for f in findings]
            self.assertEqual(
                urls,
                [
                    f"http://127.0.0.1:{self.vuln_port}/",
                    f"http://127.0.0.1:{self.vuln_port_2}/",
                    f"http://localhost:{self.vuln_port}/",
                ],
            )
            self.assertEqual([f.asset for f in findings], ["127.0.0.1", "127.0.0.1", "localhost"])

    def test_backup_database_exposure_detected(self):
        """Test detection of publicly accessible backup files."""
        class _BackupTestHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_GET(self):
                if self.path == "/backup.sql":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/sql")
                    self.end_headers()
                    self.wfile.write(b"CREATE TABLE users (...)")
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _BackupTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            test_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            findings = check_backup_database_exposure(
                f"127.0.0.1:{port}",
                {
                    "url": f"http://127.0.0.1:{port}",
                    "app_config": test_config,
                },
                {},
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].title, "Publicly Accessible Backup or Database File")
        finally:
            server.shutdown()
            server.server_close()

    def test_backup_database_exposure_ignores_generic_html_keywords(self):
        """Ordinary HTML containing generic backup keywords must not trigger."""
        class _GenericHtmlHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/backup.sql":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(
                        b"<html><body>SQL dump PK CREATE TABLE "
                        b"are mentioned in this documentation.</body></html>"
                    )
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(
            ("127.0.0.1", 0), _GenericHtmlHandler
        )
        port = server.server_port
        thread = threading.Thread(
            target=server.serve_forever, daemon=True
        )
        thread.start()

        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_backup_database_exposure(
                    f"127.0.0.1:{port}",
                    {"url": f"http://127.0.0.1:{port}"},
                    {},
                )

            self.assertEqual(findings, [])
        finally:
            server.shutdown()
            server.server_close()

    def test_backup_database_exposure_ignores_incidental_sql_documentation(self):
        """SQL keywords mentioned in prose must not trigger a finding."""
        class _DocumentationHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/backup.sql":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(
                        b"Documentation example:\n"
                        b"CREATE TABLE users (...) is discussed here.\n"
                        b"INSERT INTO users VALUES (...) is another example.\n"
                        b"These are explanatory examples, not a database dump.\n"
                    )
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(
            ("127.0.0.1", 0), _DocumentationHandler
        )
        port = server.server_port
        thread = threading.Thread(
            target=server.serve_forever, daemon=True
        )
        thread.start()

        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_backup_database_exposure(
                    f"127.0.0.1:{port}",
                    {"url": f"http://127.0.0.1:{port}"},
                    {},
                )

            self.assertEqual(findings, [])
        finally:
            server.shutdown()
            server.server_close()

    def test_cicd_exposure_detected(self):
        """Test detection of publicly accessible CI/CD configuration files."""
        class _CICDTestHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_GET(self):
                if self.path == "/.gitlab-ci.yml":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/yaml")
                    self.end_headers()
                    self.wfile.write(b"stages:\n  - build\n  - test\n\njob1:\n  script: echo hello")
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _CICDTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            test_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cicd_exposure(
                    f"127.0.0.1:{port}", {"url": f"http://127.0.0.1:{port}","app_config": test_config,}, {}
                )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].title, "Publicly Accessible CI/CD Configuration File")
        finally:
            server.shutdown()
            server.server_close()

    def test_cicd_exposure_github_actions(self):
        """Test detection of publicly accessible GitHub Actions workflow."""
        class _GitHubActionsTestHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_GET(self):
                if self.path == "/.github/workflows/ci.yml":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/yaml")
                    self.end_headers()
                    self.wfile.write(b"name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v3")
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _GitHubActionsTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            test_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cicd_exposure(
                    f"127.0.0.1:{port}", {"url": f"http://127.0.0.1:{port}","app_config": test_config}, {}
                )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].title, "Publicly Accessible CI/CD Configuration File")
        finally:
            server.shutdown()
            server.server_close()

    def test_cicd_exposure_jenkinsfile(self):
        """Test detection of publicly accessible Jenkinsfile."""
        class _JenkinsTestHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_GET(self):
                if self.path == "/Jenkinsfile":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"pipeline {\n  agent any\n  stages {\n    stage('Build') {\n      steps { echo 'Building' }\n    }\n  }\n}")
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _JenkinsTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            test_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cicd_exposure(
                    f"127.0.0.1:{port}", {"url": f"http://127.0.0.1:{port}", "app_config": test_config}, {}
                )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].title, "Publicly Accessible CI/CD Configuration File")
        finally:
            server.shutdown()
            server.server_close()

    def test_cicd_exposure_not_triggered_on_404(self):
        """Test that 404 responses do not trigger findings."""
        class _CleanTestHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_GET(self):
                self.send_response(404)
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _CleanTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            test_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cicd_exposure(
                    f"127.0.0.1:{port}", {"url": f"http://127.0.0.1:{port}","app_config": test_config,}, {}
                )
            self.assertEqual(len(findings), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_cicd_exposure_not_triggered_without_signature(self):
        """Test that 200 responses without CI/CD signatures do not trigger findings."""
        class _FalsePositiveTestHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_GET(self):
                if self.path == "/.gitlab-ci.yml":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/yaml")
                    self.end_headers()
                    self.wfile.write(b"some random content that is not a CI/CD config")
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _FalsePositiveTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            test_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cicd_exposure(
                    f"127.0.0.1:{port}", {"url": f"http://127.0.0.1:{port}","app_config": test_config,}, {}
                )
            self.assertEqual(len(findings), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_cicd_exposure_ignores_generic_yaml_keywords(self):
        class _GenericYAMLHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/.gitlab-ci.yml":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/yaml")
                    self.end_headers()
                    self.wfile.write(
                        b"name: application\n"
                        b"jobs: documentation\n"
                        b"steps: explanation\n"
                        b"run: documentation only\n"
                        b"image: nginx\n"
                        b"script: documentation only\n"
                    )
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _GenericYAMLHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            test_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cicd_exposure(
                    f"127.0.0.1:{port}",
                    {"url": f"http://127.0.0.1:{port}","app_config": test_config,},
                    {},
                )

            self.assertEqual(findings, [])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
    def test_cicd_exposure_ignores_generic_github_yaml_keywords(self):
        class _GenericGitHubYAMLHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/.github/workflows/ci.yml":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/yaml")
                    self.end_headers()
                    self.wfile.write(
                        b"name: application\n"
                        b"jobs: documentation\n"
                        b"steps: explanation\n"
                        b"run: documentation only\n"
                    )
                else:
                    self.send_response(404)
                    self.end_headers()

        server = http.server.HTTPServer(
            ("127.0.0.1", 0), _GenericGitHubYAMLHandler
        )
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            test_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cicd_exposure(
                    f"127.0.0.1:{port}",
                    {"url": f"http://127.0.0.1:{port}","app_config": test_config,},
                    {},
                )

            self.assertEqual(findings, [])
        finally:
            server.shutdown()
            server.server_close()
    def test_cloud_storage_exposure_azure_public_header(self):
        """Test Azure public bucket detected via x-ms-blob-public-access header."""
        class _CloudTestHandler(http.server.BaseHTTPRequestHandler):
            requests = []
            def log_message(self, format, *args): pass
            def do_HEAD(self):
                self.requests.append(("HEAD", self.path))
                self.send_response(200)
                self.send_header("x-ms-blob-public-access", "container")
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _CloudTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cloud_storage_exposure(
                    "127.0.0.1",
                    {"url": f"http://127.0.0.1:{port}", "scope": {}},
                    {"cloud_storage": {"detected": True, "provider": "Azure Blob Storage", "endpoint": f"http://127.0.0.1:{port}"}}
                )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].type, "CLOUD_STORAGE_EXPOSURE")
            self.assertIn("x-ms-blob-public-access", findings[0].evidence.get("signature", ""))
            # Verify only HEAD was sent
            self.assertEqual(len(_CloudTestHandler.requests), 1)
            self.assertEqual(_CloudTestHandler.requests[0][0], "HEAD")
        finally:
            server.shutdown()
            server.server_close()
            _CloudTestHandler.requests = []

    def test_cloud_storage_exposure_s3_head_only_no_get(self):
        """Test S3: HEAD 200 alone does NOT confirm exposure; no GET sent."""
        class _CloudTestHandler(http.server.BaseHTTPRequestHandler):
            requests = []
            def log_message(self, format, *args): pass
            def do_HEAD(self):
                self.requests.append(("HEAD", self.path))
                self.send_response(200)
                self.end_headers()
            def do_GET(self):
                self.requests.append(("GET", self.path))
                self.send_response(200)
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _CloudTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cloud_storage_exposure(
                    "127.0.0.1",
                    {"url": f"http://127.0.0.1:{port}", "scope": {}},
                    {"cloud_storage": {"detected": True, "provider": "AWS S3", "endpoint": f"http://127.0.0.1:{port}"}}
                )
            # HEAD 200 is NOT sufficient for S3 exposure confirmation
            self.assertEqual(len(findings), 0)
            # Verify only HEAD was sent, NO GET
            self.assertEqual(len(_CloudTestHandler.requests), 1)
            self.assertEqual(_CloudTestHandler.requests[0][0], "HEAD")
            self.assertEqual(_CloudTestHandler.requests[0][1], "/")
        finally:
            server.shutdown()
            server.server_close()
            _CloudTestHandler.requests = []

    def test_cloud_storage_exposure_private(self):
        """Test private bucket (403) is not reported."""
        class _CloudTestHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args): pass
            def do_HEAD(self):
                self.send_response(403)
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _CloudTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cloud_storage_exposure(
                    "127.0.0.1",
                    {"url": f"http://127.0.0.1:{port}", "scope": {}},
                    {"cloud_storage": {"detected": True, "provider": "AWS S3", "endpoint": f"http://127.0.0.1:{port}"}}
                )
            self.assertEqual(len(findings), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_cloud_storage_exposure_not_found(self):
        """Test 404 is not reported."""
        class _CloudTestHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args): pass
            def do_HEAD(self):
                self.send_response(404)
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _CloudTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cloud_storage_exposure(
                    "127.0.0.1",
                    {"url": f"http://127.0.0.1:{port}", "scope": {}},
                    {"cloud_storage": {"detected": True, "provider": "AWS S3", "endpoint": f"http://127.0.0.1:{port}"}}
                )
            self.assertEqual(len(findings), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_cloud_storage_exposure_gcs_head_only_no_get(self):
        """Test GCS: HEAD 200 alone does NOT confirm exposure; no GET sent."""
        class _CloudTestHandler(http.server.BaseHTTPRequestHandler):
            requests = []
            def log_message(self, format, *args): pass
            def do_HEAD(self):
                self.requests.append(("HEAD", self.path))
                self.send_response(200)
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _CloudTestHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_cloud_storage_exposure(
                    "127.0.0.1",
                    {"url": f"http://127.0.0.1:{port}", "scope": {}},
                    {"cloud_storage": {"detected": True, "provider": "Google Cloud Storage", "endpoint": f"http://127.0.0.1:{port}"}}
                )
            self.assertEqual(len(findings), 0)
            self.assertEqual(len(_CloudTestHandler.requests), 1)
            self.assertEqual(_CloudTestHandler.requests[0][0], "HEAD")
        finally:
            server.shutdown()
            server.server_close()
            _CloudTestHandler.requests = []

    # ------------------------------------------------------------------
    # H1: provider-mode AppConfig propagation (no external network, no mocks)
    # ------------------------------------------------------------------

    def test_select_provider_mode_anchored_classification(self):
        """Real provider hosts select provider mode; substring spoofs do not."""
        cfg = AppConfig(
            authorized_provider_domains=(
                "bucket.s3.amazonaws.com",
                "storage.googleapis.com",
                "acct.blob.core.windows.net",
            )
        )
        # Anchored Stage 1 classification hits (s3 variants, GCS, Azure)
        self.assertTrue(_select_provider_mode("https://bucket.s3.amazonaws.com/", cfg))
        self.assertTrue(_select_provider_mode("https://bucket.s3-website.amazonaws.com/", cfg))
        self.assertTrue(_select_provider_mode("https://bucket.storage.googleapis.com/", cfg))
        self.assertTrue(_select_provider_mode("https://acct.blob.core.windows.net/", cfg))
        # Stage 1's anchored regex matches a single segment after ".s3-";
        # multi-hyphen regional and dotted-regional forms are NOT classified
        # (pre-existing Stage 1 behavior, reused unchanged -> fail-closed)
        self.assertFalse(_select_provider_mode("https://bucket.s3-us-west-2.amazonaws.com/", cfg))
        self.assertFalse(_select_provider_mode("https://bucket.s3.us-west-2.amazonaws.com/", cfg))
        # Substring spoofs must NOT select provider mode (anchored regexes)
        self.assertFalse(_select_provider_mode("https://bucket.s3.amazonaws.com.evil.example/", cfg))
        self.assertFalse(_select_provider_mode("https://fakeblob.core.windows.net.evil.example/", cfg))
        self.assertFalse(_select_provider_mode("https://storage.googleapis.com.evil.example/", cfg))
        # Bare provider apex domains / custom CNAME hosts are not classified
        self.assertFalse(_select_provider_mode("https://s3.amazonaws.com/", cfg))
        self.assertFalse(_select_provider_mode("https://assets.example.com/", cfg))
        # Missing/invalid endpoint hostnames fail closed
        self.assertFalse(_select_provider_mode("", cfg))
        self.assertFalse(_select_provider_mode("not-a-url", cfg))
        self.assertFalse(_select_provider_mode(None, cfg))

    def test_select_provider_mode_requires_valid_authorized_config(self):
        """Provider mode needs this AppConfig's authorized_provider_domains."""
        endpoint = "https://bucket.s3.amazonaws.com/"
        # No provider authorization configured -> never provider mode
        self.assertFalse(_select_provider_mode(endpoint, AppConfig()))
        # No AppConfig at all -> never provider mode
        self.assertFalse(_select_provider_mode(endpoint, None))
        # Wrong type -> never provider mode
        self.assertFalse(_select_provider_mode(endpoint, {"authorized_provider_domains": ("bucket.s3.amazonaws.com",)}))

    def test_cloud_provider_mode_rejected_without_authorization(self):
        """Provider-classified endpoint without authorization yields no finding.

        The check must fail closed: with no threaded AppConfig (or one
        without authorized_provider_domains) it must not issue a provider
        request. safe_request rejects provider mode without AppConfig
        before any DNS/socket use, so nothing here leaves the process.
        """
        azure_asset = {
            "cloud_storage": {
                "detected": True,
                "provider": "Azure Blob Storage",
                "endpoint": "https://acct.blob.core.windows.net/",
            }
        }
        # No app_config threaded, no provider authorization anywhere
        findings = check_cloud_storage_exposure(
            "example.com",
            {"url": "https://example.com/", "scope": {}},
            azure_asset,
        )
        self.assertEqual(findings, [])
        # AppConfig threaded but without authorized_provider_domains
        findings = check_cloud_storage_exposure(
            "example.com",
            {"url": "https://example.com/", "scope": {}, "app_config": AppConfig()},
            azure_asset,
        )
        self.assertEqual(findings, [])

    def test_run_scan_threads_validated_app_config_instance(self):
        """run_scan must thread the scanner's own validated AppConfig instance.

        Uses a local-lab Azure endpoint (normal scope) and verifies the
        check received the identical AppConfig object that was passed to
        the scanner constructor, propagated through run_scan's web_info.
        """
        captured = {}

        class _CaptureHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_HEAD(self):
                self.send_response(403)
                self.end_headers()

        def _capture_check(domain, web_info, asset):
            captured["app_config"] = web_info.get("app_config")
            captured["scope"] = web_info.get("scope", {})
            return []

        server = http.server.HTTPServer(("127.0.0.1", 0), _CaptureHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                path = os.path.join(tmpdir, "assets.json")
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "assets": [
                                {
                                    "domain": "127.0.0.1",
                                    "web": {
                                        "available": True,
                                        "protocol": "http",
                                        "port": port,
                                    },
                                }
                            ]
                        },
                        f,
                    )
                cfg = AppConfig(
                    allow_local_lab=True,
                    local_lab_allowed_hosts=("127.0.0.1",),
                    authorized_provider_domains=("bucket.s3.amazonaws.com",),
                )
                scanner = MisconfigurationScanner(path, config=cfg)
                scanner.checks = [_capture_check]
                scanner.run_scan()
            # The identical validated instance reaches checks via web_info
            self.assertIs(captured["app_config"], cfg)
            self.assertIs(captured["app_config"], scanner.config)
            # Existing scope channel is unchanged
            self.assertEqual(
                captured["scope"].get("authorized_provider_domains"),
                ("bucket.s3.amazonaws.com",),
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_repeated_run_scan_resets_state_and_ids(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "assets.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "assets": [
                            {
                                "domain": "127.0.0.1",
                                "web": {
                                    "available": True,
                                    "protocol": "http",
                                    "port": self.vuln_port,
                                },
                            }
                        ]
                    },
                    f,
                )

            scanner = MisconfigurationScanner(path, config=AppConfig(allow_local_lab=True))
            scanner.checks = [check_security_headers]

            first_run = scanner.run_scan()
            self.assertEqual(len(first_run), 1)
            self.assertEqual(first_run[0].finding_id, "F-0001")

            second_run = scanner.run_scan()
            self.assertEqual(len(second_run), 1)
            self.assertEqual(second_run[0].finding_id, "F-0001")

    def test_failing_check_does_not_stop_remaining_checks(self):
        def failing_check(domain, web_info):
            raise RuntimeError("Simulated check failure")

        def succeeding_check(domain, web_info):
            assert "asset_metadata" in web_info
            assert web_info["asset_metadata"]["environment"] == "production"
            return [
                _make_valid_finding(
                    finding_id="",
                    asset=domain,
                    url=f"{web_info['protocol']}://{domain}/",
                )
            ]

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "assets.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "assets": [
                            {
                                "domain": "web.test.com",
                                "environment": "production",
                                "web": {"available": True, "protocol": "http"},
                            }
                        ]
                    },
                    f,
                )

            scanner = MisconfigurationScanner(
                path, config=AppConfig(authorized_domains=("test.com",))
            )
            scanner.checks = [failing_check, succeeding_check]
            findings = scanner.run_scan()

            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].finding_id, "F-0001")
            self.assertEqual(findings[0].asset, "web.test.com")

    # ------------------------------------------------------------------
    # Explicit Authorization Scope Enforcement Tests
    # ------------------------------------------------------------------
    def test_absent_scope_skips_scanning_and_logs_warning(self):
        check_called = False

        def tracking_check(domain, web_info):
            nonlocal check_called
            check_called = True
            return []

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "assets.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "assets": [
                            {
                                "domain": "web.test.com",
                                "web": {"available": True, "protocol": "http"},
                            }
                        ]
                    },
                    f,
                )

            # With default fail-closed config (no authorized_domains, no authorized_ips, allow_local_lab=False)
            scanner = MisconfigurationScanner(path)
            scanner.checks = [tracking_check]
            with self.assertLogs("scanner.core", level="WARNING") as cm:
                findings = scanner.run_scan()

            self.assertEqual(findings, [])
            self.assertFalse(check_called)
            self.assertTrue(
                any("No authorized scope configured" in msg for msg in cm.output)
            )

    def test_explicit_scope_authorized_unauthorized_ip_literals_and_local_lab_without_mutating_globals(
        self,
    ):
        scanned_targets = []
        observed_global_mutations = []

        def recording_check(domain, web_info):
            scanned_targets.append(domain)
            observed_global_mutations.append(
                (
                    config.AUTHORIZED_DOMAINS,
                    config.AUTHORIZED_IPS,
                    config.ALLOW_LOCAL_LAB,
                )
            )
            return []

        raw_assets = [
            {"domain": "inscope.example.com", "web": {"available": True, "protocol": "https"}},
            {"domain": "evil-example.com", "web": {"available": True, "protocol": "https"}},
            {"domain": "unlisted.org", "web": {"available": True, "protocol": "http"}},
            {"domain": "metadata.google.internal", "web": {"available": True, "protocol": "http"}},
            {"domain": "93.184.216.34", "web": {"available": True, "protocol": "http"}},
            {"domain": "127.0.0.1", "web": {"available": True, "protocol": "http"}},
            {"domain": "10.0.0.5", "web": {"available": True, "protocol": "http"}},
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "assets.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"assets": raw_assets}, f)

            # 1) Domain-only scope: IP literals (93.184.216.34, 127.0.0.1, 10.0.0.5) and
            #    unauthorized domains are NOT scanned; module globals are NOT mutated.
            scanner = MisconfigurationScanner(
                path, config=AppConfig(authorized_domains=("example.com",))
            )
            scanner.checks = [recording_check]
            scanner.run_scan()

            self.assertEqual(scanned_targets, ["inscope.example.com"])
            self.assertEqual(
                observed_global_mutations,
                [((), (), False)],
            )

            # 2) Explicit public IP authorization: authorizes 93.184.216.34, still rejects
            #    loopback/private IPs when allow_local_lab=False.
            scanned_targets.clear()
            scanner_ip = MisconfigurationScanner(
                path,
                config=AppConfig(authorized_ips=("93.184.216.34", "127.0.0.1"), allow_local_lab=False),
            )
            scanner_ip.checks = [recording_check]
            scanner_ip.run_scan()
            self.assertEqual(scanned_targets, ["93.184.216.34"])

            # 3) Local-lab mode enabled with default lab networks: allows 127.0.0.1,
            #    still rejects arbitrary RFC 1918 private IP 10.0.0.5.
            scanned_targets.clear()
            scanner_lab = MisconfigurationScanner(
                path,
                config=AppConfig(authorized_ips=("10.0.0.5",), allow_local_lab=True),
            )
            scanner_lab.checks = [recording_check]
            scanner_lab.run_scan()
            self.assertEqual(scanned_targets, ["127.0.0.1"])

    # ------------------------------------------------------------------
    # Finding Model Validation & Timestamp Tests
    # ------------------------------------------------------------------
    def test_finding_model_validation_and_timezone_normalization(self):
        f_naive = _make_valid_finding(detected_at="2026-10-29T12:00:00")
        self.assertTrue(f_naive.detected_at.endswith("+00:00"))

        f_empty_ts = _make_valid_finding(detected_at="")
        self.assertTrue(f_empty_ts.detected_at.endswith("+00:00"))

        invalid_overrides = [
            {"severity": "SUPER_CRITICAL"},
            {"confidence": "CERTAIN"},
            {"url": "file:///etc/passwd"},
            {"url": "http://user:pass@web.test.com/"},
            {"type": "invalid-type-with-hyphens"},
            {"finding_id": "BAD-ID"},
            {"asset": ""},
            {"title": "   "},
            {"description": ""},
            {"recommendation": ""},
            {"detected_at": "not-a-timestamp"},
            {"evidence": "not-a-dict"},
            {"evidence": {"password": "leaked"}},
            {"evidence": {"set-cookie": "session=secret"}},
            {"evidence": {"raw_body": "<html>full body</html>"}},
            {"evidence": {"oversized": "x" * 3000}},
        ]
        for bad in invalid_overrides:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    _make_valid_finding(**bad)

    def test_finding_non_serializable_evidence_rejected(self):
        for bad_ev in (
            {"unserializable_set": {1, 2, 3}},
            {"custom_obj": object()},
            {"nan_val": float("nan")},
            {"raw_bytes": b"binary"},
        ):
            with self.subTest(evidence=bad_ev):
                with self.assertRaises(ValueError):
                    _make_valid_finding(evidence=bad_ev)

    # ------------------------------------------------------------------
    # Output Writing (save_findings) Hardening Tests
    # ------------------------------------------------------------------
    def test_save_findings_bare_filename_and_nested_directory(self):
        finding = _make_valid_finding()
        with tempfile.TemporaryDirectory() as tmpdir:
            old_cwd = os.getcwd()
            try:
                os.chdir(tmpdir)
                self.assertTrue(save_findings([finding], 1, "bare_findings.json"))
                self.assertTrue(os.path.exists("bare_findings.json"))
                with open("bare_findings.json", "r", encoding="utf-8") as f:
                    saved = json.load(f)
                self.assertEqual(saved["metadata"]["asset_count"], 1)
                self.assertEqual(saved["metadata"]["finding_count"], 1)
                self.assertTrue(
                    saved["metadata"]["scan_timestamp"].endswith("+00:00")
                )
                self.assertEqual(saved["findings"][0]["finding_id"], "F-0001")

                nested_path = os.path.join(tmpdir, "sub1", "sub2", "findings.json")
                self.assertTrue(
                    save_findings([finding], 3, nested_path, web_asset_count=2)
                )
                with open(nested_path, "r", encoding="utf-8") as f:
                    nested_saved = json.load(f)
                self.assertEqual(nested_saved["metadata"]["asset_count"], 3)
                self.assertEqual(nested_saved["metadata"]["web_asset_count"], 2)
            finally:
                os.chdir(old_cwd)

    def test_save_findings_atomic_replacement_and_real_filesystem_failure(self):
        f1 = _make_valid_finding(finding_id="F-0001", title="Initial Finding")
        f2 = _make_valid_finding(finding_id="F-0002", title="Updated Finding")

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "findings.json")

            self.assertTrue(save_findings([f1], 1, out_path))
            with open(out_path, "r", encoding="utf-8") as f:
                initial_content = f.read()

            # 1) Real read-only directory failure leaves existing findings.json intact
            os.chmod(tmpdir, 0o555)
            try:
                self.assertFalse(save_findings([f2], 1, out_path))
            finally:
                os.chmod(tmpdir, 0o755)

            with open(out_path, "r", encoding="utf-8") as f:
                after_perm_fail = f.read()
            self.assertEqual(initial_content, after_perm_fail)
            self.assertEqual(os.listdir(tmpdir), ["findings.json"])

            # 2) Real os.replace failure when target path is a directory cleans up temp file
            dir_target = os.path.join(tmpdir, "existing_dir")
            os.mkdir(dir_target)
            self.assertFalse(save_findings([f2], 1, dir_target))
            self.assertEqual(sorted(os.listdir(tmpdir)), ["existing_dir", "findings.json"])

            # 3) Subsequent valid write atomically replaces findings.json
            self.assertTrue(save_findings([f2], 1, out_path))
            with open(out_path, "r", encoding="utf-8") as f:
                updated_data = json.load(f)
            self.assertEqual(len(updated_data["findings"]), 1)
            self.assertEqual(updated_data["findings"][0]["finding_id"], "F-0002")


# ------------------------------------------------------------------
# HTTPS Enforcement Misconfiguration Tests
# ------------------------------------------------------------------
class _HttpsEnforcementTestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler for testing HTTPS enforcement checks."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # No HSTS on HTTPS
            self.end_headers()
        elif self.path == "/mixed/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # HSTS present but weak
            self.send_header("Strict-Transport-Security", "max-age=3600")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # No HSTS on HTTPS
            self.end_headers()
            self.wfile.write(b"<html><body>No HSTS</body></html>")
        elif self.path == "/mixed/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # HSTS present but weak
            self.send_header("Strict-Transport-Security", "max-age=3600")
            self.end_headers()
            self.wfile.write(b'<html><head><script src="http://evil.com/script.js"></script><link href="http://cdn.com/style.css" rel="stylesheet"><img src="http://img.com/pic.jpg"></head><body>Mixed</body></html>')
        else:
            self.send_response(404)
            self.end_headers()


class _HttpsWithHstsHandler(http.server.BaseHTTPRequestHandler):
    """HTTPS handler with proper HSTS for testing."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
            self.end_headers()
            self.wfile.write(b"<html><body>With HSTS</body></html>")
        else:
            self.send_response(404)
            self.end_headers()


class _HttpRedirectHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler that redirects to HTTPS."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/":
            self.send_response(301)
            self.send_header("Location", f"https://127.0.0.1:{type(self).https_port}/")  # placeholder
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(301)
            self.send_header("Location", f"https://127.0.0.1:{type(self).https_port}/")  # placeholder
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


class _HttpRedirectToHttpHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler that redirects to HTTP (unsafe)."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/":
            self.send_response(301)
            self.send_header("Location", "http://127.0.0.1:9999/")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


class _HttpNoRedirectHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler that does NOT redirect to HTTPS."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


class _HttpsMixedContentHandler(http.server.BaseHTTPRequestHandler):
    """HTTPS handler serving page with mixed content."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
            self.wfile.write(b'<html><head><script src="http://evil.com/malicious.js"></script><link rel="stylesheet" href="http://cdn.com/styles.css"><img src="http://images.com/tracking.gif"></head><body>Mixed Content</body></html>')
        elif self.path == "/secure/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
            self.wfile.write(b'<html><head><script src="https://cdn.com/app.js"></script><link rel="stylesheet" href="https://cdn.com/styles.css"><img src="https://images.com/logo.png"></head><body>All Secure</body></html>')
        else:
            self.send_response(404)
            self.end_headers()


def _make_https_enforcement_findings(**overrides) -> Finding:
    defaults = {
        "finding_id": "F-0001",
        "asset": "127.0.0.1",
        "url": "https://127.0.0.1/",
        "type": "HSTS_MISSING",
        "severity": "HIGH",
        "confidence": "HIGH",
        "title": "HSTS Header Missing on HTTPS",
        "description": "The HTTPS endpoint does not return a Strict-Transport-Security header.",
        "evidence": {"endpoint": "https://127.0.0.1/"},
        "recommendation": "Configure the web server to send Strict-Transport-Security header.",
        "detected_at": datetime.now(timezone.utc).isoformat(),
    }
    defaults.update(overrides)
    return Finding(**defaults)


class TestHttpsEnforcement(unittest.TestCase):
    """Integration tests for HTTPS Enforcement Misconfiguration Check."""

    @classmethod
    def setUpClass(cls):
        # Create SSL context for HTTPS servers
        cls.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.ssl_context.load_cert_chain(_cert_key_file.name)

        # HTTP server without HSTS (for HTTP redirect tests)
        cls.no_hsts_http_server = http.server.HTTPServer(("127.0.0.1", 0), _HttpsEnforcementTestHandler)
        cls.no_hsts_http_port = cls.no_hsts_http_server.server_port
        cls.no_hsts_http_thread = threading.Thread(
            target=cls.no_hsts_http_server.serve_forever, daemon=True
        )
        cls.no_hsts_http_thread.start()

        # HTTPS server without HSTS
        cls.no_hsts_https_server = http.server.HTTPServer(("127.0.0.1", 0), _HttpsEnforcementTestHandler)
        cls.no_hsts_https_server.socket = cls.ssl_context.wrap_socket(
            cls.no_hsts_https_server.socket, server_side=True
        )
        cls.no_hsts_https_port = cls.no_hsts_https_server.server_port
        cls.no_hsts_https_thread = threading.Thread(
            target=cls.no_hsts_https_server.serve_forever, daemon=True
        )
        cls.no_hsts_https_thread.start()
        _HttpRedirectHandler.https_port = cls.no_hsts_https_port
        # HTTPS server with proper HSTS
        cls.hsts_server = http.server.HTTPServer(("127.0.0.1", 0), _HttpsWithHstsHandler)
        cls.hsts_server.socket = cls.ssl_context.wrap_socket(
            cls.hsts_server.socket, server_side=True
        )
        cls.hsts_port = cls.hsts_server.server_port
        cls.hsts_thread = threading.Thread(
            target=cls.hsts_server.serve_forever, daemon=True
        )
        cls.hsts_thread.start()

        # HTTP redirect to HTTPS (points to placeholder HTTPS)
        cls.redirect_server = http.server.HTTPServer(("127.0.0.1", 0), _HttpRedirectHandler)
        cls.redirect_port = cls.redirect_server.server_port
        cls.redirect_thread = threading.Thread(
            target=cls.redirect_server.serve_forever, daemon=True
        )
        cls.redirect_thread.start()

        # HTTP redirect to HTTP (unsafe)
        cls.redirect_to_http_server = http.server.HTTPServer(("127.0.0.1", 0), _HttpRedirectToHttpHandler)
        cls.redirect_to_http_port = cls.redirect_to_http_server.server_port
        cls.redirect_to_http_thread = threading.Thread(
            target=cls.redirect_to_http_server.serve_forever, daemon=True
        )
        cls.redirect_to_http_thread.start()

        # HTTP no redirect
        cls.no_redirect_server = http.server.HTTPServer(("127.0.0.1", 0), _HttpNoRedirectHandler)
        cls.no_redirect_port = cls.no_redirect_server.server_port
        cls.no_redirect_thread = threading.Thread(
            target=cls.no_redirect_server.serve_forever, daemon=True
        )
        cls.no_redirect_thread.start()

        # HTTPS mixed content
        cls.mixed_server = http.server.HTTPServer(("127.0.0.1", 0), _HttpsMixedContentHandler)
        cls.mixed_server.socket = cls.ssl_context.wrap_socket(
            cls.mixed_server.socket, server_side=True
        )
        cls.mixed_port = cls.mixed_server.server_port
        cls.mixed_thread = threading.Thread(
            target=cls.mixed_server.serve_forever, daemon=True
        )
        cls.mixed_thread.start()

    @classmethod
    def tearDownClass(cls):
        for srv in (
            cls.no_hsts_http_server, cls.no_hsts_https_server, cls.hsts_server,
            cls.redirect_server, cls.redirect_to_http_server,
            cls.no_redirect_server, cls.mixed_server
        ):
            srv.shutdown()
            srv.server_close()
        # Clean up cert files
        try:
            os.unlink(_cert_file.name)
        except:
            pass
        try:
            os.unlink(_ca_file.name)
        except:
            pass

    # --- HSTS Tests ---

    def test_hsts_missing_on_https(self):
        """Test detection of missing HSTS header on HTTPS."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {"protocol": "https", "port": self.no_hsts_https_port, "url": f"https://127.0.0.1:{self.no_hsts_https_port}/", "cafile": _ca_file.name}
            )
        hsts_findings = [f for f in findings if f.type == "HSTS_MISSING"]
        self.assertEqual(len(hsts_findings), 1)
        self.assertEqual(hsts_findings[0].severity, "HIGH")
        self.assertEqual(hsts_findings[0].confidence, "HIGH")

    def test_hsts_present_and_strong(self):
        """Test no findings when HSTS is properly configured."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {"protocol": "https", "port": self.hsts_port, "url": f"https://127.0.0.1:{self.hsts_port}/", "cafile": _ca_file.name}
            )
        hsts_findings = [f for f in findings if f.type in ("HSTS_MISSING", "HSTS_WEAK")]
        self.assertEqual(len(hsts_findings), 0)

    def test_hsts_weak_max_age(self):
        """Test detection of weak max-age in HSTS."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {"protocol": "https", "port": self.no_hsts_https_port, "url": f"https://127.0.0.1:{self.no_hsts_https_port}/mixed/", "cafile": _ca_file.name}
            )
        hsts_weak = [f for f in findings if f.type == "HSTS_WEAK"]
        self.assertEqual(len(hsts_weak), 1)
        self.assertIn("max-age=3600", str(hsts_weak[0].evidence.get("issues", [])))

    def test_hsts_missing_include_subdomains(self):
        """Test detection of missing includeSubDomains in HSTS."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {"protocol": "https", "port": self.no_hsts_https_port, "url": f"https://127.0.0.1:{self.no_hsts_https_port}/mixed/", "cafile": _ca_file.name}
            )
        hsts_weak = [f for f in findings if f.type == "HSTS_WEAK"]
        self.assertEqual(len(hsts_weak), 1)
        issues = hsts_weak[0].evidence.get("issues", [])
        self.assertTrue(any("includeSubDomains" in i for i in issues))

    # --- HTTP to HTTPS Redirect Tests ---

    def test_http_redirects_to_https(self):
        """Test detection when HTTP properly redirects to HTTPS.

        Note: This test verifies the redirect logic runs. The redirect URL
        will be validated against the HTTPS endpoint.
        """
        # We test that the check runs and doesn't crash
        # The redirect server uses a placeholder HTTPS URL
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {
                    "protocol": "http",
                    "port": self.redirect_port,
                    "url": f"http://127.0.0.1:{self.redirect_port}/",
                    "asset_metadata": {
                        "domain": "127.0.0.1",
                        "web": {"available": True, "protocol": "http", "port": self.redirect_port},
                        "tls_info": {"available": True},
                    },
                    "cafile": _ca_file.name
                }
            )
        # Should not find HTTP_NO_REDIRECT_TO_HTTPS since redirect exists
        no_redirect = [f for f in findings if f.type == "HTTP_NO_REDIRECT_TO_HTTPS"]
        unsafe_redirect = [
            f for f in findings
            if f.type == "HTTP_REDIRECT_NOT_TO_HTTPS"
        ]
        unreachable = [
            f for f in findings
            if f.type == "HTTPS_ENDPOINT_UNREACHABLE"
        ]
        self.assertEqual(no_redirect, [])
        self.assertEqual(unsafe_redirect, [])
        self.assertEqual(unreachable, [])


        # May find HTTPS_ENDPOINT_UNREACHABLE because placeholder HTTPS doesn't exist
        # That's expected behavior

    def test_http_redirects_to_http_unsafe(self):
        """Test detection when HTTP redirects to HTTP (unsafe)."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {
                    "protocol": "http",
                    "port": self.redirect_to_http_port,
                    "url": f"http://127.0.0.1:{self.redirect_to_http_port}/",
                    "asset_metadata": {
                        "domain": "127.0.0.1",
                        "web": {"available": True, "protocol": "http", "port": self.redirect_to_http_port},
                        "tls_info": {"available": True},
                    },
                    "cafile": _ca_file.name
                }
            )
        unsafe_redirect = [f for f in findings if f.type == "HTTP_REDIRECT_NOT_TO_HTTPS"]
        self.assertEqual(len(unsafe_redirect), 1)
        self.assertEqual(unsafe_redirect[0].severity, "MEDIUM")
        self.assertIn("http://", unsafe_redirect[0].evidence.get("redirect_location", ""))

    def test_http_no_redirect_to_https(self):
        """Test detection when HTTP does NOT redirect to HTTPS despite HTTPS available."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {
                    "protocol": "http",
                    "port": self.no_redirect_port,
                    "url": f"http://127.0.0.1:{self.no_redirect_port}/",
                    "asset_metadata": {
                        "domain": "127.0.0.1",
                        "web": {"available": True, "protocol": "http", "port": self.no_redirect_port},
                        "tls_info": {"available": True},
                    },
                    "cafile": _ca_file.name
                }
            )
        no_redirect = [f for f in findings if f.type == "HTTP_NO_REDIRECT_TO_HTTPS"]
        self.assertEqual(len(no_redirect), 1)
        self.assertEqual(no_redirect[0].severity, "HIGH")
        self.assertEqual(no_redirect[0].confidence, "HIGH")

    # --- Mixed Content Tests ---

    def test_mixed_content_detected(self):
        """Test detection of mixed content on HTTPS page."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {"protocol": "https", "port": self.mixed_port, "url": f"https://127.0.0.1:{self.mixed_port}/", "cafile": _ca_file.name}
            )
        mixed = [f for f in findings if f.type == "MIXED_CONTENT"]
        self.assertEqual(len(mixed), 1)
        self.assertEqual(mixed[0].severity, "HIGH")  # Has active mixed content (script)
        self.assertEqual(mixed[0].confidence, "MEDIUM")
        self.assertGreaterEqual(mixed[0].evidence.get("mixed_resource_count", 0), 3)
        # Should detect script, link, img
        resource_types = mixed[0].evidence.get("resource_types", {})
        self.assertIn("script", resource_types)
        self.assertIn("link", resource_types)
        self.assertIn("img", resource_types)
        self.assertTrue(mixed[0].evidence.get("has_active_mixed_content", False))

    def test_mixed_content_not_on_secure_page(self):
        """Test no mixed content finding on fully secure HTTPS page."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {"protocol": "https", "port": self.mixed_port, "url": f"https://127.0.0.1:{self.mixed_port}/secure/", "cafile": _ca_file.name}
            )
        mixed = [f for f in findings if f.type == "MIXED_CONTENT"]
        self.assertEqual(len(mixed), 0)

    # --- TLS Version Tests (via Stage 1 tls_info) ---
    # Cipher weakness detection removed per requirements - Stage 1 doesn't collect cipher info

    def test_weak_tls_version_detected(self):
        """Test detection of deprecated TLS version from Stage 1 enrichment."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {
                    "protocol": "https",
                    "url": "https://127.0.0.1/",
                    "asset_metadata": {
                        "domain": "127.0.0.1",
                        "web": {"available": True, "protocol": "https"},
                        "tls_info": {
                            "available": True,
                            "version": "TLSv1.0"
                        }
                    }
                }
            )
        weak_tls = [f for f in findings if f.type == "WEAK_TLS_CONFIGURATION"]
        self.assertEqual(len(weak_tls), 1)
        self.assertEqual(weak_tls[0].severity, "HIGH")
        self.assertIn("Deprecated protocol version: TLSv1.0", weak_tls[0].evidence.get("issues", []))

    @unittest.skip("Cipher weakness detection removed - Stage 1 doesn't collect cipher info")
    def test_tls12_weak_cipher_detected(self):
        """Test detection of weak cipher in TLS 1.2 - SKIPPED: cipher detection removed."""
        pass

    def test_tls13_no_finding(self):
        """Test no finding for TLS 1.3."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {
                    "protocol": "https",
                    "url": "https://127.0.0.1/",
                    "asset_metadata": {
                        "domain": "127.0.0.1",
                        "web": {"available": True, "protocol": "https"},
                        "tls_info": {
                            "available": True,
                            "version": "TLSv1.3"
                        }
                    }
                }
            )
        weak_tls = [f for f in findings if f.type == "WEAK_TLS_CONFIGURATION"]
        self.assertEqual(len(weak_tls), 0)

    # --- Certificate Validation Tests ---
    # Self-signed detection is now only from genuine TLS errors (CERT_UNTRUSTED), not subject==issuer
    # Expired/hostname mismatch detection only from genuine TLS errors

    def test_expired_certificate_detected_from_tls_error(self):
        """Test detection of expired certificate from genuine TLS error.

        Note: The check no longer infers expiry from Stage 1 certificate metadata.
        This test is skipped because we need a real expired cert to test properly.
        """
        # Cannot easily create a real expired cert that the TLS layer will reject
        # Self-signed/expired detection now requires genuine TLS verification failures
        self.skipTest("Requires genuine TLS verification failure with expired certificate")

    @unittest.skip("Self-signed detection now only from genuine TLS errors (CERT_UNTRUSTED), not subject==issuer")
    def test_self_signed_certificate_detected(self):
        """Test detection of self-signed certificate - SKIPPED: now only from TLS errors."""
        pass

    def test_valid_certificate_no_finding(self):
        """Test no certificate finding when TLS succeeds (valid cert or cert accepted)."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {
                    "protocol": "https",
                    "url": f"https://127.0.0.1:{self.no_hsts_https_port}/",
                    "cafile": _ca_file.name
                }
            )
        cert_fail = [f for f in findings if f.type == "CERTIFICATE_VALIDATION_FAILURE"]
        self.assertEqual(len(cert_fail), 0)

    # --- Full Integration via Scanner ---

    def test_untrusted_self_signed_no_false_hsts_missing(self):
        """Verify untrusted/self-signed cert doesn't produce false HSTS-missing finding.

        When HTTPS request fails due to certificate validation error (e.g., self-signed,
        untrusted), the check should NOT report HSTS_MISSING because we never got
        a response to inspect headers from.
        """
        # Use the TLS server but WITHOUT providing the CA file - this will cause
        # a certificate validation error (CERT_UNTRUSTED) for the self-signed cert
        with scoped_request_policy(allow_local_lab=True):
            findings = check_https_enforcement(
                "127.0.0.1",
                {"protocol": "https", "port": self.no_hsts_https_port, "url": f"https://127.0.0.1:{self.no_hsts_https_port}/"},
                # Note: NO cafile provided - cert validation will fail
            )

        # Should NOT find HSTS_MISSING because HTTPS request failed due to cert error
        hsts_missing = [f for f in findings if f.type == "HSTS_MISSING"]
        self.assertEqual(len(hsts_missing), 0,
            "Should not report HSTS_MISSING when HTTPS request fails due to cert validation error")

        # Should find HTTPS_ENDPOINT_UNREACHABLE with cert error info
        unreachable = [f for f in findings if f.type == "HTTPS_ENDPOINT_UNREACHABLE"]
        self.assertEqual(len(unreachable), 1)
        self.assertIn("certificate", str(unreachable[0].evidence.get("error", "")).lower())

    def test_scanner_includes_https_enforcement(self):
        """Test that MisconfigurationScanner runs HTTPS enforcement check."""
        raw_assets = {
            "assets": [
                {
                    "domain": "127.0.0.1",
                    "web": {
                        "available": True,
                        "protocol": "https",
                        "port": self.no_hsts_https_port,
                        "cafile": _ca_file.name,
                    },
                },
            ]
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            asset_path = os.path.join(tmpdir, "asset_list.json")
            with open(asset_path, "w", encoding="utf-8") as f:
                json.dump(raw_assets, f)

            scanner_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            scanner = MisconfigurationScanner(asset_path, config=scanner_config)
            # Only run HTTPS enforcement check
            scanner.checks = [check_https_enforcement]
            findings = scanner.run_scan()

        # Should find HSTS_MISSING
        hsts_missing = [f for f in findings if f.type == "HSTS_MISSING"]
        self.assertEqual(len(hsts_missing), 1)
        self.assertEqual(hsts_missing[0].asset, "127.0.0.1")

    def test_scanner_with_tls_info_enrichment(self):
        """Test scanner with TLS info from Stage 1.

        Note: Cipher detection and cert validation from subject==issuer are removed.
        Only TLS version weakness is checked from Stage 1 data.
        Uses no_hsts_https_port/mixed/ which has weak HSTS (max-age=3600, no includeSubDomains/preload).
        """
        raw_assets = {
            "assets": [
                {
                    "domain": "127.0.0.1",
                    "web": {
                        "available": True,
                        "protocol": "https",
                        "port": self.no_hsts_https_port,
                        "url": f"https://127.0.0.1:{self.no_hsts_https_port}/mixed/",
                        "cafile": _ca_file.name,
                    },
                    "tls_info": {
                        "available": True,
                        "version": "TLSv1.0"  # Deprecated version - should trigger finding
                    }
                },
            ]
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            asset_path = os.path.join(tmpdir, "asset_list.json")
            with open(asset_path, "w", encoding="utf-8") as f:
                json.dump(raw_assets, f)

            scanner_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            scanner = MisconfigurationScanner(asset_path, config=scanner_config)
            scanner.checks = [check_https_enforcement]
            findings = scanner.run_scan()

        # Should find: HSTS_WEAK (weak max-age, missing includeSubDomains/preload), WEAK_TLS_CONFIGURATION
        finding_types = {f.type for f in findings}
        self.assertIn("HSTS_WEAK", finding_types)
        self.assertIn("WEAK_TLS_CONFIGURATION", finding_types)
        # CERTIFICATE_VALIDATION_FAILURE no longer inferred from subject==issuer
        cert_fail = [f for f in findings if f.type == "CERTIFICATE_VALIDATION_FAILURE"]
        self.assertEqual(len(cert_fail), 0)


# ------------------------------------------------------------------
# Dangerous HTTP Methods Tests
# ------------------------------------------------------------------

class _DangerousMethodsHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler advertising dangerous methods in Allow header."""

    def log_message(self, format, *args):
        pass

    def do_OPTIONS(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # Advertise dangerous methods
            self.send_header("Allow", "GET, HEAD, POST, OPTIONS, TRACE, PUT, DELETE, PATCH")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Dangerous Methods Test</body></html>")
        else:
            self.send_response(404)
            self.end_headers()


class _SafeMethodsHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler with only safe methods in Allow header."""

    def log_message(self, format, *args):
        pass

    def do_OPTIONS(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # Only safe methods
            self.send_header("Allow", "GET, HEAD, POST, OPTIONS")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Safe Methods Test</body></html>")
        else:
            self.send_response(404)
            self.end_headers()


class _NoAllowHeaderHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler with no Allow header on OPTIONS."""

    def log_message(self, format, *args):
        pass

    def do_OPTIONS(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # No Allow header
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>No Allow Header Test</body></html>")
        else:
            self.send_response(404)
            self.end_headers()


class _OptionsNotSupportedHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler that returns 405 for OPTIONS."""

    def log_message(self, format, *args):
        pass

    def do_OPTIONS(self):
        if self.path == "/":
            self.send_response(405)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Options Not Supported Test</body></html>")
        else:
            self.send_response(404)
            self.end_headers()


# ------------------------------------------------------------------
# Exposed API Documentation Test Handlers
# ------------------------------------------------------------------
class _ApiDocsSwaggerHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving Swagger UI at /swagger/"""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/swagger/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/swagger/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html>
<html>
<head><title>Swagger UI</title></head>
<body>
<div id="swagger-ui"></div>
<script src="swagger-ui-bundle.js"></script>
<script>
  window.ui = SwaggerUIBundle({
    url: '/openapi.json',
    dom_id: '#swagger-ui',
  });
</script>
</body>
</html>""")
        elif self.path == "/swagger-ui/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html>
<html>
<head><title>Swagger UI</title></head>
<body>
<div id="swagger-ui"></div>
<script src="swagger-ui-bundle.js"></script>
<script>
  window.ui = SwaggerUIBundle({
    url: '/openapi.json',
    dom_id: '#swagger-ui',
  });
</script>
</body>
</html>""")
        else:
            self.send_response(404)
            self.end_headers()


class _ApiDocsOpenApiHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving OpenAPI JSON/YAML specs."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path in ("/openapi.json", "/openapi.yaml", "/api-docs/openapi.json", "/v3/api-docs"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        openapi_spec = {
            "openapi": "3.0.0",
            "info": {
                "title": "Test API",
                "version": "1.0.0"
            },
            "paths": {
                "/users": {
                    "get": {
                        "summary": "Get users",
                        "responses": {"200": {"description": "OK"}}
                    }
                }
            }
        }
        import json
        yaml_spec = "openapi: 3.0.0\ninfo:\n  title: Test API\n  version: '1.0.0'\npaths:\n  /users:\n    get:\n      summary: Get users\n      responses:\n        '200':\n          description: OK\n"
        if self.path == "/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(openapi_spec).encode())
        elif self.path == "/openapi.yaml":
            self.send_response(200)
            self.send_header("Content-Type", "application/yaml")
            self.end_headers()
            self.wfile.write(yaml_spec.encode())
        elif self.path == "/api-docs/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(openapi_spec).encode())
        elif self.path == "/v3/api-docs":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(openapi_spec).encode())
        else:
            self.send_response(404)
            self.end_headers()


class _ApiDocsReDocHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving ReDoc at /redoc/"""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/redoc/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/redoc/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html>
<html>
<head><title>ReDoc</title></head>
<body>
<redoc spec-url="/openapi.json"></redoc>
<script src="https://cdn.jsdelivr.net/npm/redoc@next/bundles/redoc.standalone.js"></script>
</body>
</html>""")
        else:
            self.send_response(404)
            self.end_headers()


class _ApiDocs404Handler(http.server.BaseHTTPRequestHandler):
    """HTTP handler returning 404 for all API docs paths."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        self.send_response(404)
        self.end_headers()

    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Not Found")


class _ApiDocsInaccessibleHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler that refuses connection (simulates inaccessible endpoint)."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        self.send_response(403)
        self.end_headers()

    def do_GET(self):
        self.send_response(403)
        self.end_headers()


class TestExposedApiDocs(unittest.TestCase):
    """Integration tests for Exposed API Documentation Misconfiguration Check."""

    @classmethod
    def setUpClass(cls):
        cls.swagger_server = http.server.HTTPServer(("127.0.0.1", 0), _ApiDocsSwaggerHandler)
        cls.swagger_port = cls.swagger_server.server_port
        cls.swagger_thread = threading.Thread(
            target=cls.swagger_server.serve_forever, daemon=True
        )
        cls.swagger_thread.start()

        cls.openapi_server = http.server.HTTPServer(("127.0.0.1", 0), _ApiDocsOpenApiHandler)
        cls.openapi_port = cls.openapi_server.server_port
        cls.openapi_thread = threading.Thread(
            target=cls.openapi_server.serve_forever, daemon=True
        )
        cls.openapi_thread.start()

        cls.redoc_server = http.server.HTTPServer(("127.0.0.1", 0), _ApiDocsReDocHandler)
        cls.redoc_port = cls.redoc_server.server_port
        cls.redoc_thread = threading.Thread(
            target=cls.redoc_server.serve_forever, daemon=True
        )
        cls.redoc_thread.start()

        cls.not_found_server = http.server.HTTPServer(("127.0.0.1", 0), _ApiDocs404Handler)
        cls.not_found_port = cls.not_found_server.server_port
        cls.not_found_thread = threading.Thread(
            target=cls.not_found_server.serve_forever, daemon=True
        )
        cls.not_found_thread.start()

        cls.inaccessible_server = http.server.HTTPServer(("127.0.0.1", 0), _ApiDocsInaccessibleHandler)
        cls.inaccessible_port = cls.inaccessible_server.server_port
        cls.inaccessible_thread = threading.Thread(
            target=cls.inaccessible_server.serve_forever, daemon=True
        )
        cls.inaccessible_thread.start()

    @classmethod
    def tearDownClass(cls):
        for srv in (
            cls.swagger_server, cls.openapi_server, cls.redoc_server,
            cls.not_found_server, cls.inaccessible_server
        ):
            srv.shutdown()
            srv.server_close()

    def test_swagger_ui_detected(self):
        """Test detection of Swagger UI at /swagger/ and /swagger-ui/."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_exposed_api_docs(
                f"127.0.0.1:{self.swagger_port}",
                {"protocol": "http", "port": self.swagger_port, "url": f"http://127.0.0.1:{self.swagger_port}/"}
            )
        # Should find Swagger UI at /swagger/ and /swagger-ui/
        swagger_findings = [f for f in findings if f.type == "EXPOSED_API_DOCUMENTATION"]
        self.assertGreaterEqual(len(swagger_findings), 2)
        doc_types = {f.evidence.get("documentation_type") for f in swagger_findings}
        self.assertIn("swagger_ui", doc_types)
        for f in swagger_findings:
            # Swagger UI has MEDIUM severity (interactive UI exposure)
            self.assertEqual(f.severity, "MEDIUM")
            self.assertEqual(f.confidence, "HIGH")
            self.assertIn("documentation_type", f.evidence)
            self.assertIn("path", f.evidence)
            # For UI docs, evidence has title_snippet instead of evidence_snippet
            self.assertTrue("title_snippet" in f.evidence or "evidence_snippet" in f.evidence)

    def test_openapi_json_detected(self):
        """Test detection of OpenAPI JSON spec."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_exposed_api_docs(
                f"127.0.0.1:{self.openapi_port}",
                {"protocol": "http", "port": self.openapi_port, "url": f"http://127.0.0.1:{self.openapi_port}/"}
            )
        openapi_findings = [f for f in findings if f.type == "EXPOSED_API_DOCUMENTATION"]
        self.assertGreaterEqual(len(openapi_findings), 2)
        doc_types = {f.evidence.get("documentation_type") for f in openapi_findings}
        self.assertIn("openapi_json", doc_types)
        self.assertIn("openapi_yaml", doc_types)
        for f in openapi_findings:
            # OpenAPI spec (JSON/YAML) has LOW severity (raw spec, no interactive UI)
            self.assertEqual(f.severity, "LOW")
            self.assertEqual(f.confidence, "HIGH")
            self.assertIn("documentation_type", f.evidence)
            self.assertIn("path", f.evidence)
            # For raw specs, evidence has indicators_found/openapi_version instead of evidence_snippet
            self.assertTrue("indicators_found" in f.evidence or "openapi_version" in f.evidence or "evidence_snippet" in f.evidence)

    def test_redoc_detected(self):
        """Test detection of ReDoc UI."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_exposed_api_docs(
                f"127.0.0.1:{self.redoc_port}",
                {"protocol": "http", "port": self.redoc_port, "url": f"http://127.0.0.1:{self.redoc_port}/"}
            )
        redoc_findings = [f for f in findings if f.type == "EXPOSED_API_DOCUMENTATION"]
        self.assertEqual(len(redoc_findings), 1)
        self.assertEqual(redoc_findings[0].evidence.get("documentation_type"), "redoc")
        # ReDoc has MEDIUM severity (interactive UI exposure)
        self.assertEqual(redoc_findings[0].severity, "MEDIUM")
        self.assertEqual(redoc_findings[0].confidence, "HIGH")

    def test_404_responses_no_findings(self):
        """Test that 404 responses for API docs paths generate no findings."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_exposed_api_docs(
                f"127.0.0.1:{self.not_found_port}",
                {"protocol": "http", "port": self.not_found_port, "url": f"http://127.0.0.1:{self.not_found_port}/"}
            )
        self.assertEqual(len(findings), 0)

    def test_inaccessible_endpoints_no_findings(self):
        """Test that inaccessible endpoints (403) generate no findings."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_exposed_api_docs(
                f"127.0.0.1:{self.inaccessible_port}",
                {"protocol": "http", "port": self.inaccessible_port, "url": f"http://127.0.0.1:{self.inaccessible_port}/"}
            )
        self.assertEqual(len(findings), 0)

    def test_scanner_includes_exposed_api_docs(self):
        """Test that MisconfigurationScanner runs exposed API docs check."""
        raw_assets = {
            "assets": [
                {
                    "domain": "127.0.0.1",
                    "web": {
                        "available": True,
                        "protocol": "http",
                        "port": self.swagger_port,
                        "url": f"http://127.0.0.1:{self.swagger_port}/",
                    },
                },
            ]
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            asset_path = os.path.join(tmpdir, "asset_list.json")
            with open(asset_path, "w", encoding="utf-8") as f:
                json.dump(raw_assets, f)

            scanner_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            scanner = MisconfigurationScanner(asset_path, config=scanner_config)
            scanner.checks = [check_exposed_api_docs]
            findings = scanner.run_scan()

        # Should find Swagger UI findings
        api_docs_findings = [f for f in findings if f.type == "EXPOSED_API_DOCUMENTATION"]
        self.assertGreaterEqual(len(api_docs_findings), 2)
        doc_types = {f.evidence.get("documentation_type") for f in api_docs_findings}
        self.assertIn("swagger_ui", doc_types)
        self.assertTrue(all(f.asset == "127.0.0.1" for f in api_docs_findings))


class TestDangerousHttpMethods(unittest.TestCase):
    """Integration tests for Dangerous HTTP Methods Misconfiguration Check."""

    @classmethod
    def setUpClass(cls):
        cls.dangerous_server = http.server.HTTPServer(("127.0.0.1", 0), _DangerousMethodsHandler)
        cls.dangerous_port = cls.dangerous_server.server_port
        cls.dangerous_thread = threading.Thread(
            target=cls.dangerous_server.serve_forever, daemon=True
        )
        cls.dangerous_thread.start()

        cls.safe_server = http.server.HTTPServer(("127.0.0.1", 0), _SafeMethodsHandler)
        cls.safe_port = cls.safe_server.server_port
        cls.safe_thread = threading.Thread(
            target=cls.safe_server.serve_forever, daemon=True
        )
        cls.safe_thread.start()

        cls.no_allow_server = http.server.HTTPServer(("127.0.0.1", 0), _NoAllowHeaderHandler)
        cls.no_allow_port = cls.no_allow_server.server_port
        cls.no_allow_thread = threading.Thread(
            target=cls.no_allow_server.serve_forever, daemon=True
        )
        cls.no_allow_thread.start()

        cls.options_fail_server = http.server.HTTPServer(("127.0.0.1", 0), _OptionsNotSupportedHandler)
        cls.options_fail_port = cls.options_fail_server.server_port
        cls.options_fail_thread = threading.Thread(
            target=cls.options_fail_server.serve_forever, daemon=True
        )
        cls.options_fail_thread.start()

    @classmethod
    def tearDownClass(cls):
        for srv in (
            cls.dangerous_server, cls.safe_server,
            cls.no_allow_server, cls.options_fail_server
        ):
            srv.shutdown()
            srv.server_close()

    def test_dangerous_methods_detected(self):
        """Test detection of dangerous methods in Allow header."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_dangerous_http_methods(
                f"127.0.0.1:{self.dangerous_port}",
                {"protocol": "http", "port": self.dangerous_port, "url": f"http://127.0.0.1:{self.dangerous_port}/"}
            )
        # Should find TRACE, PUT, DELETE, PATCH
        self.assertEqual(len(findings), 4)
        finding_methods = {f.evidence["advertised_method"] for f in findings}
        self.assertEqual(finding_methods, {"TRACE", "PUT", "DELETE", "PATCH"})
        for f in findings:
            self.assertEqual(f.type, "DANGEROUS_HTTP_METHOD_ADVERTISED")
            self.assertEqual(f.severity, "MEDIUM")
            self.assertEqual(f.confidence, "LOW")
            self.assertIn("advertised_method", f.evidence)
            self.assertIn("allow_header", f.evidence)
            self.assertIn("detection_method", f.evidence)
            self.assertEqual(f.evidence["detection_method"], "OPTIONS_Allow_header")

    def test_safe_methods_no_findings(self):
        """Test no findings when only safe methods are advertised."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_dangerous_http_methods(
                f"127.0.0.1:{self.safe_port}",
                {"protocol": "http", "port": self.safe_port, "url": f"http://127.0.0.1:{self.safe_port}/"}
            )
        self.assertEqual(len(findings), 0)

    def test_no_allow_header_no_findings(self):
        """Test no findings when Allow header is missing."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_dangerous_http_methods(
                f"127.0.0.1:{self.no_allow_port}",
                {"protocol": "http", "port": self.no_allow_port, "url": f"http://127.0.0.1:{self.no_allow_port}/"}
            )
        self.assertEqual(len(findings), 0)

    def test_options_not_supported_no_findings(self):
        """Test no findings when OPTIONS returns 405 (not supported)."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_dangerous_http_methods(
                f"127.0.0.1:{self.options_fail_port}",
                {"protocol": "http", "port": self.options_fail_port, "url": f"http://127.0.0.1:{self.options_fail_port}/"}
            )
        self.assertEqual(len(findings), 0)

    def test_scanner_includes_dangerous_http_methods(self):
        """Test that MisconfigurationScanner runs dangerous HTTP methods check."""
        raw_assets = {
            "assets": [
                {
                    "domain": "127.0.0.1",
                    "web": {
                        "available": True,
                        "protocol": "http",
                        "port": self.dangerous_port,
                        "url": f"http://127.0.0.1:{self.dangerous_port}/",
                    },
                },
            ]
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            asset_path = os.path.join(tmpdir, "asset_list.json")
            with open(asset_path, "w", encoding="utf-8") as f:
                json.dump(raw_assets, f)

            scanner_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            scanner = MisconfigurationScanner(asset_path, config=scanner_config)
            scanner.checks = [check_dangerous_http_methods]
            findings = scanner.run_scan()

        # Should find 4 dangerous methods
        self.assertEqual(len(findings), 4)
        finding_methods = {f.evidence["advertised_method"] for f in findings}
        self.assertEqual(finding_methods, {"TRACE", "PUT", "DELETE", "PATCH"})
        self.assertTrue(all(f.asset == "127.0.0.1" for f in findings))
        self.assertTrue(all(f.type == "DANGEROUS_HTTP_METHOD_ADVERTISED" for f in findings))


# ------------------------------------------------------------------
# Debug Interfaces Exposure Tests
# ------------------------------------------------------------------

class _DebugWerkzeugHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving Werkzeug/Flask Debugger at /console."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/console":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/console":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html>
<html>
<head><title>Werkzeug Debugger</title></head>
<body>
<h1>Werkzeug Debugger</h1>
<p>Interactive Console with PIN protection</p>
<pre>Traceback (most recent call last):...</pre>
</body>
</html>""")
        elif self.path == "/debugger/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html>
<html>
<head><title>Flask Debugger</title></head>
<body>
<h1>Flask Debugger</h1>
<div id="console">Interactive debugger</div>
</body>
</html>""")
        else:
            self.send_response(404)
            self.end_headers()


class _DebugDjangoHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving Django Debug Page at /__debug__/."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/__debug__/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/__debug__/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html>
<html>
<head><title>Django Debug Page</title></head>
<body>
<h1>Debug Page</h1>
<p>Exception Type: ValueError</p>
<p>Exception Value: Test error</p>
<h2>Request information</h2>
<p>GET: {}</p>
<h2>Settings</h2>
<p>DEBUG: True</p>
</body>
</html>""")
        elif self.path == "/debug/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html>
<html>
<head><title>Django Debug</title></head>
<body>
<h1>Django Debug</h1>
<h2>SQL Queries</h2>
<p>SELECT * FROM users;</p>
</body>
</html>""")
        else:
            self.send_response(404)
            self.end_headers()


class _DebugSpringActuatorHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving Spring Boot Actuator endpoints."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path in ("/actuator", "/actuator/health", "/actuator/env", "/actuator/info"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        import json
        if self.path == "/actuator":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "_links": {
                    "health": {"href": "/actuator/health"},
                    "env": {"href": "/actuator/env"},
                    "info": {"href": "/actuator/info"},
                    "metrics": {"href": "/actuator/metrics"},
                    "beans": {"href": "/actuator/beans"}
                }
            }).encode())
        elif self.path == "/actuator/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "UP", "components": {"db": {"status": "UP"}}}).encode())
        elif self.path == "/actuator/env":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "activeProfiles": ["prod"],
                "propertySources": [{"name": "systemProperties", "properties": {"user.home": {"value": "/home/user"}}}]
            }).encode())
        elif self.path == "/actuator/info":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"build": {"version": "1.0.0"}, "git": {"commit": "abc123"}}).encode())
        else:
            self.send_response(404)
            self.end_headers()


class _DebugPhpHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving PHP info page."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path == "/phpinfo.php":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/phpinfo.php":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""<!DOCTYPE html>
<html>
<head><title>PHP Info</title></head>
<body>
<h1>PHP Version 8.1.0</h1>
<table>
<tr><th>PHP Credits</th></tr>
<tr><td>Zend Engine</td><td>3.4.0</td></tr>
<tr><th>Loaded Modules</th></tr>
<tr><td>Core</td><td>enabled</td></tr>
<tr><th>PHP Info</th></tr>
<tr><td>Build Date</td><td>Jan 1 2024</td></tr>
</table>
</body>
</html>""")
        else:
            self.send_response(404)
            self.end_headers()


class _DebugNodeHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving Node.js debug interface."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path in ("/debug", "/__debug", "/.well-known/node-debug"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        import json
        if self.path == "/debug":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "type": "node",
                "v8Version": "10.2.0",
                "debugPort": 9229,
                "inspector": "v8 inspector"
            }).encode())
        elif self.path == "/__debug":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "express": "4.18.0",
                "v8Inspector": True
            }).encode())
        elif self.path == "/.well-known/node-debug":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "nodeDebug": True,
                "inspectorPort": 9229
            }).encode())
        else:
            self.send_response(404)
            self.end_headers()


class _DebugGenericHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving generic debug endpoints."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path in ("/diagnostics", "/status", "/info", "/healthz"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        import json
        if self.path == "/diagnostics":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "diagnostics": True,
                "systemInformation": {"cpu": "Intel i7", "memory": "16GB"},
                "environmentVariables": {"PATH": "/usr/bin"}
            }).encode())
        elif self.path == "/status":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok", "debug_mode": True}).encode())
        elif self.path == "/info":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"info": "internal", "config": {"db": "localhost"}}).encode())
        elif self.path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"healthz": "ok"}).encode())
        else:
            self.send_response(404)
            self.end_headers()


class _Debug404Handler(http.server.BaseHTTPRequestHandler):
    """HTTP handler returning 404 for all debug paths."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        self.send_response(404)
        self.end_headers()

    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Not Found")


class _DebugInaccessibleHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler that returns 403 for all debug paths."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        self.send_response(403)
        self.end_headers()

    def do_GET(self):
        self.send_response(403)
        self.end_headers()


class TestDebugInterfaces(unittest.TestCase):
    """Integration tests for Debug Interfaces Exposure Check."""
    def setUp(self):
        self.test_config = AppConfig(
            target_domain="127.0.0.1",
            allow_local_lab=True,
        )
    @classmethod
    def setUpClass(cls):
        cls.werkzeug_server = http.server.HTTPServer(("127.0.0.1", 0), _DebugWerkzeugHandler)
        cls.werkzeug_port = cls.werkzeug_server.server_port
        cls.werkzeug_thread = threading.Thread(
            target=cls.werkzeug_server.serve_forever, daemon=True
        )
        cls.werkzeug_thread.start()

        cls.django_server = http.server.HTTPServer(("127.0.0.1", 0), _DebugDjangoHandler)
        cls.django_port = cls.django_server.server_port
        cls.django_thread = threading.Thread(
            target=cls.django_server.serve_forever, daemon=True
        )
        cls.django_thread.start()

        cls.spring_server = http.server.HTTPServer(("127.0.0.1", 0), _DebugSpringActuatorHandler)
        cls.spring_port = cls.spring_server.server_port
        cls.spring_thread = threading.Thread(
            target=cls.spring_server.serve_forever, daemon=True
        )
        cls.spring_thread.start()

        cls.php_server = http.server.HTTPServer(("127.0.0.1", 0), _DebugPhpHandler)
        cls.php_port = cls.php_server.server_port
        cls.php_thread = threading.Thread(
            target=cls.php_server.serve_forever, daemon=True
        )
        cls.php_thread.start()

        cls.node_server = http.server.HTTPServer(("127.0.0.1", 0), _DebugNodeHandler)
        cls.node_port = cls.node_server.server_port
        cls.node_thread = threading.Thread(
            target=cls.node_server.serve_forever, daemon=True
        )
        cls.node_thread.start()

        cls.generic_server = http.server.HTTPServer(("127.0.0.1", 0), _DebugGenericHandler)
        cls.generic_port = cls.generic_server.server_port
        cls.generic_thread = threading.Thread(
            target=cls.generic_server.serve_forever, daemon=True
        )
        cls.generic_thread.start()

        cls.not_found_server = http.server.HTTPServer(("127.0.0.1", 0), _Debug404Handler)
        cls.not_found_port = cls.not_found_server.server_port
        cls.not_found_thread = threading.Thread(
            target=cls.not_found_server.serve_forever, daemon=True
        )
        cls.not_found_thread.start()

        cls.inaccessible_server = http.server.HTTPServer(("127.0.0.1", 0), _DebugInaccessibleHandler)
        cls.inaccessible_port = cls.inaccessible_server.server_port
        cls.inaccessible_thread = threading.Thread(
            target=cls.inaccessible_server.serve_forever, daemon=True
        )
        cls.inaccessible_thread.start()

    @classmethod
    def tearDownClass(cls):
        for srv in (
            cls.werkzeug_server, cls.django_server, cls.spring_server,
            cls.php_server, cls.node_server, cls.generic_server,
            cls.not_found_server, cls.inaccessible_server
        ):
            srv.shutdown()
            srv.server_close()

    def test_werkzeug_debugger_detected(self):
        """Test detection of Werkzeug/Flask Debugger."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_debug_interfaces(
                f"127.0.0.1:{self.werkzeug_port}",
                {"protocol": "http", "port": self.werkzeug_port, "url": f"http://127.0.0.1:{self.werkzeug_port}/","app_config": self.test_config}
            )
        werkzeug_findings = [f for f in findings if f.type == "DEBUG_INTERFACE_EXPOSURE"]
        # Should find at least /console and /debugger/
        self.assertGreaterEqual(len(werkzeug_findings), 1)
        for f in werkzeug_findings:
            self.assertEqual(f.evidence.get("debug_interface_type"), "werkzeug_debugger")
            self.assertEqual(f.severity, "HIGH")
            self.assertEqual(f.confidence, "HIGH")
            self.assertIn("indicators_found", f.evidence)
            self.assertIn("title_snippet", f.evidence)

    def test_werkzeug_detector_rejects_generic_html(self):
        from backend.scanner.checks.debug_interfaces import _is_werkzeug_debug

        negative_cases = (
            "<html><body>phpinfo configuration pin</body></html>",
            "<html><body>Open the console for details</body></html>",
            "<html><body>Flask application information</body></html>",
            "<html><body>Traceback information</body></html>",
        )

        for content in negative_cases:
            with self.subTest(content=content):
                self.assertFalse(
                    _is_werkzeug_debug(content, "text/html")
                )
    def test_django_debug_detected(self):
        """Test detection of Django Debug Pages."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_debug_interfaces(
                f"127.0.0.1:{self.django_port}",
                {"protocol": "http", "port": self.django_port, "url": f"http://127.0.0.1:{self.django_port}/","app_config": self.test_config}
            )
        django_findings = [f for f in findings if f.type == "DEBUG_INTERFACE_EXPOSURE"]
        self.assertGreaterEqual(len(django_findings), 1)
        for f in django_findings:
            self.assertEqual(f.evidence.get("debug_interface_type"), "django_debug")
            self.assertEqual(f.severity, "HIGH")
            self.assertEqual(f.confidence, "HIGH")
            self.assertIn("indicators_found", f.evidence)
            self.assertIn("title_snippet", f.evidence)

    def test_spring_actuator_detected(self):
        """Test detection of Spring Boot Actuator endpoints."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_debug_interfaces(
                f"127.0.0.1:{self.spring_port}",
                {"protocol": "http", "port": self.spring_port, "url": f"http://127.0.0.1:{self.spring_port}/","app_config": self.test_config}
            )
        actuator_findings = [f for f in findings if f.type == "DEBUG_INTERFACE_EXPOSURE"]
        self.assertGreaterEqual(len(actuator_findings), 1)
        for f in actuator_findings:
            self.assertEqual(f.evidence.get("debug_interface_type"), "spring_actuator")
            self.assertEqual(f.severity, "HIGH")
            self.assertEqual(f.confidence, "HIGH")
            self.assertIn("indicators_found", f.evidence)
            # JSON response should have json_keys
            if f.evidence.get("content_type", "").startswith("application/json"):
                self.assertIn("json_keys", f.evidence)

    def test_php_debug_detected(self):
        """Test detection of PHP info/debug page."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_debug_interfaces(
                f"127.0.0.1:{self.php_port}",
                {"protocol": "http", "port": self.php_port, "url": f"http://127.0.0.1:{self.php_port}/","app_config": self.test_config}
            )
        php_findings = [f for f in findings if f.type == "DEBUG_INTERFACE_EXPOSURE"]
        self.assertGreaterEqual(len(php_findings), 1)
        for f in php_findings:
            self.assertEqual(f.evidence.get("debug_interface_type"), "php_debug")
            self.assertEqual(f.severity, "MEDIUM")
            self.assertEqual(f.confidence, "HIGH")
            self.assertIn("indicators_found", f.evidence)
            self.assertIn("title_snippet", f.evidence)

    def test_node_debug_detected(self):
        """Test detection of Node.js debug interfaces."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_debug_interfaces(
                f"127.0.0.1:{self.node_port}",
                {"protocol": "http", "port": self.node_port, "url": f"http://127.0.0.1:{self.node_port}/","app_config": self.test_config}
            )
        node_findings = [f for f in findings if f.type == "DEBUG_INTERFACE_EXPOSURE"]
        self.assertGreaterEqual(len(node_findings), 1)
        for f in node_findings:
            self.assertEqual(f.evidence.get("debug_interface_type"), "node_debug")
            self.assertEqual(f.severity, "MEDIUM")
            self.assertEqual(f.confidence, "HIGH")
            self.assertIn("indicators_found", f.evidence)
    def test_generic_debug_keywords_do_not_trigger_finding(self):
        class _OrdinaryDiagnosticHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/diagnostics":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        b'{"status":"ok",'
                        b'"message":"debug configuration and exception handling documentation"}'
                    )
                else:
                    self.send_response(404)
                    self.end_headers()
        server = http.server.HTTPServer(
            ("127.0.0.1", 0),
            _OrdinaryDiagnosticHandler,
        )
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with scoped_request_policy(allow_local_lab=True):
                findings = check_debug_interfaces(
                    f"127.0.0.1:{port}",
                    {
                        "protocol": "http",
                        "port": port,
                        "url": f"http://127.0.0.1:{port}/",
                        "app_config": self.test_config,
                    },
                )

            self.assertEqual(findings, [])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


    def test_generic_debug_detected(self):
        """Test detection of generic debug/diagnostic endpoints."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_debug_interfaces(
                f"127.0.0.1:{self.generic_port}",
                {"protocol": "http", "port": self.generic_port, "url": f"http://127.0.0.1:{self.generic_port}/","app_config": self.test_config}
            )
        generic_findings = [f for f in findings if f.type == "DEBUG_INTERFACE_EXPOSURE"]
        self.assertGreaterEqual(len(generic_findings), 1)
        for f in generic_findings:
            self.assertEqual(f.evidence.get("debug_interface_type"), "generic_debug")
            self.assertEqual(f.severity, "MEDIUM")
            self.assertEqual(f.confidence, "MEDIUM")
            self.assertIn("indicators_found", f.evidence)

    def test_404_responses_no_findings(self):
        """Test that 404 responses for debug paths generate no findings."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_debug_interfaces(
                f"127.0.0.1:{self.not_found_port}",
                {"protocol": "http", "port": self.not_found_port, "url": f"http://127.0.0.1:{self.not_found_port}/","app_config": self.test_config}
            )
        self.assertEqual(len(findings), 0)

    def test_inaccessible_endpoints_no_findings(self):
        """Test that inaccessible endpoints (403) generate no findings."""
        with scoped_request_policy(allow_local_lab=True):
            findings = check_debug_interfaces(
                f"127.0.0.1:{self.inaccessible_port}",
                {"protocol": "http", "port": self.inaccessible_port, "url": f"http://127.0.0.1:{self.inaccessible_port}/","app_config": self.test_config}
            )
        self.assertEqual(len(findings), 0)

    def test_scanner_includes_debug_interfaces(self):
        """Test that MisconfigurationScanner runs debug interfaces check."""
        raw_assets = {
            "assets": [
                {
                    "domain": "127.0.0.1",
                    "web": {
                        "available": True,
                        "protocol": "http",
                        "port": self.werkzeug_port,
                        "url": f"http://127.0.0.1:{self.werkzeug_port}/",
                    },
                },
            ]
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            asset_path = os.path.join(tmpdir, "asset_list.json")
            with open(asset_path, "w", encoding="utf-8") as f:
                json.dump(raw_assets, f)

            scanner_config = AppConfig(
                target_domain="127.0.0.1",
                allow_local_lab=True,
            )
            scanner = MisconfigurationScanner(asset_path, config=scanner_config)
            scanner.checks = [check_debug_interfaces]
            findings = scanner.run_scan()

        # Should find debug interface findings
        debug_findings = [f for f in findings if f.type == "DEBUG_INTERFACE_EXPOSURE"]
        self.assertGreaterEqual(len(debug_findings), 1)
        self.assertTrue(all(f.asset == "127.0.0.1" for f in debug_findings))
        for f in debug_findings:
            self.assertIn(f.evidence.get("debug_interface_type"),
                         ["werkzeug_debugger", "django_debug", "spring_actuator", "php_debug", "node_debug", "generic_debug"])


if __name__ == "__main__":
    unittest.main()
