import datetime
import gc
import http.server
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
import warnings
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend import config
from backend.utils.http import (
    is_host_in_scope,
    is_ip_permitted,
    parse_and_validate_url,
    resolve_and_validate_host,
    safe_request,
    validate_request_headers,
)


def _generate_cert_Hierarchy(tmpdir: str):
    """
    Generates a temporary Root CA, an untrusted Root CA, and three server
    certificates (valid for localhost, untrusted for localhost, and hostname-mismatched
    for other.example.com) to test TLS verification locally without network access.
    """
    now = datetime.datetime.now(datetime.timezone.utc)

    def _make_ca(cn: str):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, cn)
        ])

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=None,
                    decipher_only=None,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        return key, cert

    def _make_leaf(ca_key, ca_cert, cn: str, san_dns: str):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        san_entries = [x509.DNSName(san_dns)]

        if san_dns == "localhost":
            san_entries.append(x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")))
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(san_entries),critical=False,)

            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False,)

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

    ca_key, ca_cert = _make_ca("ChainRecon Test Root CA")
    ca_cert_path, _ = _write_pem_pair("trusted_ca", ca_key, ca_cert)

    untrusted_ca_key, untrusted_ca_cert = _make_ca("Untrusted Root CA")

    valid_key, valid_cert = _make_leaf(ca_key, ca_cert, "localhost", "localhost")
    valid_cert_path, valid_key_path = _write_pem_pair("valid_localhost", valid_key, valid_cert)

    untrusted_key, untrusted_cert = _make_leaf(
        untrusted_ca_key, untrusted_ca_cert, "localhost", "localhost"
    )
    untrusted_cert_path, untrusted_key_path = _write_pem_pair(
        "untrusted_localhost", untrusted_key, untrusted_cert
    )

    mismatch_key, mismatch_cert = _make_leaf(
        ca_key, ca_cert, "other.example.com", "other.example.com"
    )
    mismatch_cert_path, mismatch_key_path = _write_pem_pair(
        "mismatch", mismatch_key, mismatch_cert
    )

    return {
        "ca_cert": ca_cert_path,
        "valid": (valid_cert_path, valid_key_path),
        "untrusted": (untrusted_cert_path, untrusted_key_path),
        "mismatch": (mismatch_cert_path, mismatch_key_path),
    }


class _LocalTestHandler(http.server.BaseHTTPRequestHandler):
    """
    Controlled local HTTP/HTTPS server handler used to verify real end-to-end
    behavior on 127.0.0.1 without making any external network requests.
    """

    http_port_ref: int = 0
    _req_lock = threading.Lock()
    received_requests: list = []

    @classmethod
    def clear_requests(cls) -> None:
        with cls._req_lock:
            cls.received_requests.clear()

    @classmethod
    def get_requests(cls) -> list:
        with cls._req_lock:
            return list(cls.received_requests)

    def _record_request(self) -> None:
        with self._req_lock:
            self.received_requests.append((self.command, self.path))

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        self._record_request()
        if self.path == "/method-not-allowed":
            self.send_response(405)
            self.send_header("Allow", "GET, OPTIONS")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("X-Test-Header", "head-ok")
        self.end_headers()

    def do_GET(self):
        self._record_request()
        if self.path == "/cookies":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Set-Cookie", "session_id=abc123; Path=/; HttpOnly")
            self.send_header("Set-Cookie", "prefs=dark; Path=/; Secure")
            self.send_header("Set-Cookie", "tracking=xyz; SameSite=Lax")
            self.end_headers()
            self.wfile.write(b"cookie-body")
        elif self.path == "/echo-headers":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("X-Received-UA", self.headers.get("User-Agent", ""))
            self.send_header("X-Received-Custom", self.headers.get("X-Custom-Header", ""))
            self.send_header("X-Received-Host", self.headers.get("Host", ""))
            self.end_headers()
            self.wfile.write(b"headers-ok")
        elif self.path == "/large":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"A" * 5000)
        elif self.path == "/not-found":
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("X-Error-Code", "E404")
            self.end_headers()
            self.wfile.write(b"Not Found Custom Body")
        elif self.path == "/method-not-allowed":
            self.send_response(405)
            self.send_header("Allow", "POST")
            self.end_headers()
            self.wfile.write(b"Method Not Allowed")
        elif self.path == "/server-error":
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Set-Cookie", "err_cookie=1")
            self.send_header("Set-Cookie", "err_cookie_2=2")
            self.end_headers()
            self.wfile.write(b"Internal Server Error Trace")
        elif self.path == "/redirect-out-of-scope":
            self.send_response(302)
            self.send_header("Location", "http://evil-out-of-scope.example.org/pwn")
            self.end_headers()
        elif self.path == "/redirect-metadata":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        elif self.path == "/redirect-private":
            self.send_response(302)
            self.send_header("Location", "http://10.0.0.1/internal")
            self.end_headers()
        elif self.path == "/redirect-multi-location":
            self.send_response(302)
            self.send_header("Location", "/final-destination")
            self.send_header("Location", "http://evil.example.org/")
            self.end_headers()
        elif self.path == "/redirect-https-to-http":
            self.send_response(302)
            self.send_header(
                "Location", f"http://localhost:{self.http_port_ref}/final-destination"
            )
            self.end_headers()
        elif self.path == "/redirect-in-scope":
            self.send_response(302)
            self.send_header("Location", "/final-destination")
            self.end_headers()
        elif self.path == "/redirect-loop":
            self.send_response(302)
            self.send_header("Location", "/redirect-loop")
            self.end_headers()
        elif self.path == "/final-destination":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"reached-in-scope-redirect")
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")


def _start_tls_server(cert_path: str, key_path: str):
    server = http.server.HTTPServer(("127.0.0.1", 0), _LocalTestHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_port, thread


class TestHttpUtility(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir_obj = tempfile.TemporaryDirectory()
        cls.certs = _generate_cert_Hierarchy(cls.tmpdir_obj.name)

        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _LocalTestHandler)
        cls.port = cls.server.server_port
        _LocalTestHandler.http_port_ref = cls.port
        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True
        )
        cls.server_thread.start()

        cls.tls_valid_srv, cls.tls_valid_port, _ = _start_tls_server(
            *cls.certs["valid"]
        )
        cls.tls_untrusted_srv, cls.tls_untrusted_port, _ = _start_tls_server(
            *cls.certs["untrusted"]
        )
        cls.tls_mismatch_srv, cls.tls_mismatch_port, _ = _start_tls_server(
            *cls.certs["mismatch"]
        )

    @classmethod
    def tearDownClass(cls):
        for srv in (
            cls.server,
            cls.tls_valid_srv,
            cls.tls_untrusted_srv,
            cls.tls_mismatch_srv,
        ):
            srv.shutdown()
            srv.server_close()
        cls.tmpdir_obj.cleanup()

    # ------------------------------------------------------------------
    # 1. HTTP and HTTPS URL parsing
    # ------------------------------------------------------------------
    def test_valid_http_and_https_url_parsing(self):
        http_parsed = parse_and_validate_url("HTTP://Sub.Example.COM/path/to/page?a=1#frag")
        self.assertIsNotNone(http_parsed)
        self.assertEqual(http_parsed["scheme"], "http")
        self.assertEqual(http_parsed["hostname"], "sub.example.com")
        self.assertEqual(http_parsed["port"], 80)
        self.assertEqual(http_parsed["path_and_query"], "/path/to/page?a=1")
        self.assertEqual(
            http_parsed["normalized_url"], "http://sub.example.com/path/to/page?a=1"
        )

        https_parsed = parse_and_validate_url("https://example.com:8443")
        self.assertIsNotNone(https_parsed)
        self.assertEqual(https_parsed["scheme"], "https")
        self.assertEqual(https_parsed["hostname"], "example.com")
        self.assertEqual(https_parsed["port"], 8443)
        self.assertEqual(https_parsed["normalized_url"], "https://example.com:8443/")

        ipv6_parsed = parse_and_validate_url("http://[::1]:8080/test")
        self.assertIsNotNone(ipv6_parsed)
        self.assertEqual(ipv6_parsed["hostname"], "::1")
        self.assertEqual(ipv6_parsed["port"], 8080)
        self.assertEqual(ipv6_parsed["normalized_url"], "http://[::1]:8080/test")

    # ------------------------------------------------------------------
    # 2. Rejection of file://, ftp://, malformed URLs, and credentials
    # ------------------------------------------------------------------
    def test_reject_disallowed_schemes_malformed_urls_and_credentials(self):
        invalid_urls = [
            "file:///etc/passwd",
            "ftp://example.com/resource",
            "gopher://example.com:70/1",
            "javascript:alert(1)",
            "data:text/plain;base64,SGVsbG8=",
            "//example.com/scheme-relative",
            "http:///missing-host",
            "http://user:password@example.com/",
            f"http://user:password@127.0.0.1:{self.port}/",
            "https://admin@example.com/admin",
            "http://:secret@example.com/",
            "http://example.com:0/",
            "http://example.com:65536/",
            "http://example.com:abc/",
            "http://example.com:/empty-port",
            f"http://127.0.0.1:{self.port}:extra/",
            "http://example..com/",
            "http://.example.com/",
            f"http://127.0.0.1:{self.port}/path with spaces",
            f"http://127.0.0.1:{self.port}/\r\nX-Injected: true",
            "http://evil.com\\@example.com/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://127.1/",
            "http://[fe80::1%25eth0]/",
            "",
        ]
        _LocalTestHandler.clear_requests()
        for bad_url in invalid_urls:
            with self.subTest(url=bad_url):
                self.assertIsNone(parse_and_validate_url(bad_url))
                resp = safe_request(
                    bad_url,
                    authorized_domains=("example.com",),
                    allow_local_lab=True,
                )
                self.assertIsNone(resp)
                err_resp = safe_request(
                    bad_url,
                    authorized_domains=("example.com",),
                    allow_local_lab=True,
                    detailed_error=True,
                )
                self.assertEqual(err_resp["error"], "invalid_url")

        self.assertEqual(_LocalTestHandler.get_requests(), [])

    # ------------------------------------------------------------------
    # 3 & 4. Authorized hostname/subdomain matching vs. lookalike rejection
    # ------------------------------------------------------------------
    def test_scope_matching_and_lookalike_rejection(self):
        # Fail-closed when no scope is configured
        self.assertFalse(is_host_in_scope("example.com"))
        self.assertIsNone(safe_request("http://example.com/"))
        self.assertEqual(
            safe_request("http://example.com/", detailed_error=True)["error"],
            "scope_rejected",
        )

        scope = ("example.com", "*.corp.internal.test")
        self.assertTrue(is_host_in_scope("example.com", authorized_domains=scope))
        self.assertTrue(is_host_in_scope("www.example.com", authorized_domains=scope))
        self.assertTrue(is_host_in_scope("a.b.example.com", authorized_domains=scope))
        self.assertTrue(is_host_in_scope("corp.internal.test", authorized_domains=scope))
        self.assertTrue(is_host_in_scope("api.corp.internal.test", authorized_domains=scope))

        lookalikes = [
            "evil-example.com",
            "myexample.com",
            "example.com.attacker.com",
            "example.org",
            "sub.evil-example.com",
            "notcorp.internal.test",
            "metadata.google.internal",
        ]
        for host in lookalikes:
            with self.subTest(host=host):
                self.assertFalse(is_host_in_scope(host, authorized_domains=scope))
                self.assertIsNone(
                    safe_request(f"http://{host}/", authorized_domains=scope)
                )
                err_resp = safe_request(
                    f"http://{host}/",
                    authorized_domains=scope,
                    detailed_error=True,
                )
                expected_err = (
                    "blocked_destination"
                    if host == "metadata.google.internal"
                    else "scope_rejected"
                )
                self.assertEqual(err_resp["error"], expected_err)

        # Out-of-scope real local server targets must never be contacted
        _LocalTestHandler.clear_requests()
        for local_url in (
            f"http://localhost:{self.port}/echo-headers",
            f"http://127.0.0.1:{self.port}/echo-headers",
        ):
            err_resp = safe_request(
                local_url,
                authorized_domains=scope,
                allow_local_lab=False,
                detailed_error=True,
            )
            self.assertEqual(err_resp["error"], "scope_rejected")
        self.assertEqual(_LocalTestHandler.get_requests(), [])

    # ------------------------------------------------------------------
    # 5. Loopback and private-address behavior (default vs. local-lab)
    # ------------------------------------------------------------------
    def test_loopback_and_private_ip_policy(self):
        for ip in ("127.0.0.1", "::1", "10.0.0.1", "172.16.0.5", "192.168.1.10"):
            with self.subTest(ip=ip, mode="default"):
                self.assertFalse(is_ip_permitted(ip, allow_local_lab=False))

        # Hostname authorized in domain scope but resolving via real DNS to 127.0.0.1
        # is rejected by IP policy when allow_local_lab=False
        _LocalTestHandler.clear_requests()
        self.assertIsNone(
            safe_request(
                f"http://localhost:{self.port}/",
                authorized_domains=("localhost",),
                allow_local_lab=False,
            )
        )
        err_resp = safe_request(
            f"http://localhost:{self.port}/",
            authorized_domains=("localhost",),
            allow_local_lab=False,
            detailed_error=True,
        )
        self.assertEqual(err_resp["error"], "blocked_destination")
        self.assertEqual(_LocalTestHandler.get_requests(), [])

        self.assertTrue(is_ip_permitted("127.0.0.1", allow_local_lab=True))
        self.assertTrue(is_ip_permitted("::1", allow_local_lab=True))
        self.assertFalse(is_ip_permitted("10.0.0.1", allow_local_lab=True))
        self.assertFalse(is_ip_permitted("172.16.5.4", allow_local_lab=True))
        self.assertFalse(is_ip_permitted("192.168.1.100", allow_local_lab=True))

        custom_lab_nets = ("127.0.0.0/8", "172.28.5.0/24")
        self.assertTrue(
            is_ip_permitted(
                "172.28.5.10",
                allow_local_lab=True,
                local_lab_networks=custom_lab_nets,
            )
        )
        self.assertFalse(
            is_ip_permitted(
                "172.28.6.10",
                allow_local_lab=True,
                local_lab_networks=custom_lab_nets,
            )
        )

        self.assertIsNone(
            safe_request(
                f"http://127.0.0.1:{self.port}/",
                authorized_ips=("127.0.0.1",),
                allow_local_lab=False,
            )
        )

    def test_local_lab_mode_allows_controlled_local_server(self):
        resp = safe_request(
            f"http://127.0.0.1:{self.port}/",
            allow_local_lab=True,
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp["status_code"], 200)
        self.assertEqual(resp["body"], "ok")
        self.assertFalse(resp["body_truncated"])

    # ------------------------------------------------------------------
    # 6. Always-blocked IPv4/IPv6 link-local and cloud metadata ranges
    # ------------------------------------------------------------------
    def test_always_blocked_link_local_and_metadata_destinations(self):
        always_blocked = [
            "169.254.169.254",
            "169.254.170.2",
            "169.254.1.1",
            "fd00:ec2::254",
            "100.100.100.200",
            "fe80::1",
            "::ffff:169.254.169.254",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
        ]

        for blocked_ip in always_blocked:
            with self.subTest(ip=blocked_ip):
                self.assertFalse(
                    is_ip_permitted(
                        blocked_ip,
                        allow_local_lab=True,
                        local_lab_networks=("0.0.0.0/0", "::/0"),
                    )
                )
                host_part = f"[{blocked_ip}]" if ":" in blocked_ip else blocked_ip
                resp = safe_request(
                    f"http://{host_part}/",
                    authorized_ips=(blocked_ip,),
                    allow_local_lab=True,
                    local_lab_networks=("0.0.0.0/0", "::/0"),
                )
                self.assertIsNone(resp)
                err_resp = safe_request(
                    f"http://{host_part}/",
                    authorized_ips=(blocked_ip,),
                    allow_local_lab=True,
                    local_lab_networks=("0.0.0.0/0", "::/0"),
                    detailed_error=True,
                )
                self.assertIsNone(err_resp["status_code"])
                self.assertEqual(err_resp["error"], "blocked_destination")

        self.assertIsNone(
            safe_request(
                "http://metadata.google.internal/computeMetadata/v1/",
                authorized_domains=("metadata.google.internal", "google.internal"),
                allow_local_lab=True,
            )
        )
        meta_err = safe_request(
            "http://metadata.google.internal/computeMetadata/v1/",
            authorized_domains=("metadata.google.internal", "google.internal"),
            allow_local_lab=True,
            detailed_error=True,
        )
        self.assertEqual(meta_err["error"], "blocked_destination")

    def test_ipv4_mapped_ipv6_blocked_destination_regression(self):
        mapped_blocked_ips = (
            "::ffff:169.254.169.254",
            "::ffff:a9fe:a9fe",
            "::ffff:169.254.170.2",
            "::ffff:100.100.100.200",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
        )
        _LocalTestHandler.clear_requests()
        for mapped_ip in mapped_blocked_ips:
            with self.subTest(mapped_ip=mapped_ip):
                self.assertFalse(
                    is_ip_permitted(
                        mapped_ip,
                        allow_local_lab=True,
                        local_lab_networks=("0.0.0.0/0", "::/0"),
                    )
                )
                # Default fail-closed configuration
                self.assertIsNone(safe_request(f"http://[{mapped_ip}]:{self.port}/"))
                default_err = safe_request(
                    f"http://[{mapped_ip}]:{self.port}/",
                    detailed_error=True,
                )
                self.assertIsNone(default_err["status_code"])
                self.assertEqual(default_err["error"], "blocked_destination")

                # Explicit local-lab and IP authorization still cannot bypass
                self.assertIsNone(
                    safe_request(
                        f"http://[{mapped_ip}]:{self.port}/",
                        authorized_ips=(mapped_ip,),
                        allow_local_lab=True,
                        local_lab_networks=("0.0.0.0/0", "::/0"),
                    )
                )
                lab_err = safe_request(
                    f"http://[{mapped_ip}]:{self.port}/",
                    authorized_ips=(mapped_ip,),
                    allow_local_lab=True,
                    local_lab_networks=("0.0.0.0/0", "::/0"),
                    detailed_error=True,
                )
                self.assertIsNone(lab_err["status_code"])
                self.assertEqual(lab_err["error"], "blocked_destination")

        self.assertEqual(_LocalTestHandler.get_requests(), [])

    # ------------------------------------------------------------------
    # 7. DNS resolution failures
    # ------------------------------------------------------------------
    def test_dns_resolution_failures_handled_safely(self):
        # RFC 6761 .invalid domain always fails real DNS resolution
        nonexistent_host = "nonexistent-chainrecon-test.invalid"
        self.assertIsNone(resolve_and_validate_host(nonexistent_host, 80))
        resp = safe_request(
            f"http://{nonexistent_host}/",
            authorized_domains=("invalid",),
        )
        self.assertIsNone(resp)
        err_resp = safe_request(
            f"http://{nonexistent_host}/",
            authorized_domains=("invalid",),
            detailed_error=True,
        )
        self.assertEqual(err_resp["error"], "dns_failure")

    # ------------------------------------------------------------------
    # 8. Real DNS IP policy validation on resolved addresses
    # ------------------------------------------------------------------
    def test_resolved_host_ip_policy_validation(self):
        # Real DNS resolution for localhost yields loopback address(es)
        self.assertIsNone(
            resolve_and_validate_host("localhost", self.port, allow_local_lab=False)
        )
        # Disallowed local-lab subnet rejects resolved loopback IP
        self.assertIsNone(
            resolve_and_validate_host(
                "localhost",
                self.port,
                allow_local_lab=True,
                local_lab_networks=("10.0.0.0/8",),
            )
        )
        _LocalTestHandler.clear_requests()
        rejected_resp = safe_request(
            f"http://localhost:{self.port}/",
            authorized_domains=("localhost",),
            allow_local_lab=True,
            local_lab_networks=("10.0.0.0/8",),
            detailed_error=True,
        )
        self.assertEqual(rejected_resp["error"], "blocked_destination")
        self.assertEqual(_LocalTestHandler.get_requests(), [])

        # Permitted loopback subnet allows resolved IP
        resolved_ips = resolve_and_validate_host(
            "localhost",
            self.port,
            allow_local_lab=True,
            local_lab_networks=("127.0.0.0/8", "::1/128"),
        )
        self.assertIsNotNone(resolved_ips)
        self.assertTrue(len(resolved_ips) >= 1)

    # ------------------------------------------------------------------
    # 9. Redirects: scope, private/metadata, loops, limits, multiple Location, HTTPS->HTTP
    # ------------------------------------------------------------------
    def test_redirect_handling_and_scope_enforcement(self):
        # Default behavior (follow_redirects=False): returns the 302 response without following
        resp_no_follow = safe_request(
            f"http://127.0.0.1:{self.port}/redirect-out-of-scope",
            allow_local_lab=True,
        )
        self.assertIsNotNone(resp_no_follow)
        self.assertEqual(resp_no_follow["status_code"], 302)

        # Redirect to unauthorized public host fails closed on scope before contacting target
        self.assertIsNone(
            safe_request(
                f"http://127.0.0.1:{self.port}/redirect-out-of-scope",
                allow_local_lab=True,
                follow_redirects=True,
            )
        )
        err_out = safe_request(
            f"http://127.0.0.1:{self.port}/redirect-out-of-scope",
            allow_local_lab=True,
            follow_redirects=True,
            detailed_error=True,
        )
        self.assertEqual(err_out["error"], "scope_rejected")

        # Redirect to 169.254.169.254 metadata is blocked
        err_meta = safe_request(
            f"http://127.0.0.1:{self.port}/redirect-metadata",
            allow_local_lab=True,
            follow_redirects=True,
            detailed_error=True,
        )
        self.assertEqual(err_meta["error"], "blocked_destination")

        # Redirect to unauthorized private IP 10.0.0.1 is blocked
        self.assertIsNone(
            safe_request(
                f"http://127.0.0.1:{self.port}/redirect-private",
                allow_local_lab=True,
                follow_redirects=True,
            )
        )

        # Ambiguous multiple Location headers are rejected even when follow_redirects=False
        self.assertIsNone(
            safe_request(
                f"http://127.0.0.1:{self.port}/redirect-multi-location",
                allow_local_lab=True,
                follow_redirects=False,
            )
        )
        self.assertIsNone(
            safe_request(
                f"http://127.0.0.1:{self.port}/redirect-multi-location",
                allow_local_lab=True,
                follow_redirects=True,
            )
        )

        # In-scope relative redirect succeeds
        resp_in_scope = safe_request(
            f"http://127.0.0.1:{self.port}/redirect-in-scope",
            allow_local_lab=True,
            follow_redirects=True,
        )
        self.assertIsNotNone(resp_in_scope)
        self.assertEqual(resp_in_scope["status_code"], 200)
        self.assertEqual(resp_in_scope["body"], "reached-in-scope-redirect")

        # Redirect loop exceeding max_redirects is aborted safely
        self.assertIsNone(
            safe_request(
                f"http://127.0.0.1:{self.port}/redirect-loop",
                allow_local_lab=True,
                follow_redirects=True,
                max_redirects=2,
            )
        )

        # max_redirects=0 with follow_redirects=True refuses even 1 hop
        self.assertIsNone(
            safe_request(
                f"http://127.0.0.1:{self.port}/redirect-in-scope",
                allow_local_lab=True,
                follow_redirects=True,
                max_redirects=0,
            )
        )

        # Invalid max_redirects types/bounds (booleans, negative, > MAX_REDIRECTS_UPPER_BOUND)
        for bad_max_redirs in (True, False, -1, 1.5, "3", config.MAX_REDIRECTS_UPPER_BOUND + 1):
            with self.subTest(max_redirects=bad_max_redirs):
                self.assertIsNone(
                    safe_request(
                        f"http://127.0.0.1:{self.port}/",
                        allow_local_lab=True,
                        max_redirects=bad_max_redirs,
                    )
                )

        # HTTPS -> HTTP downgrade redirect is rejected over real TLS + real DNS
        _LocalTestHandler.clear_requests()
        downgrade_res = safe_request(
            f"https://localhost:{self.tls_valid_port}/redirect-https-to-http",
            allow_local_lab=True,
            follow_redirects=True,
            cafile=self.certs["ca_cert"],
            detailed_error=True,
        )
        self.assertEqual(downgrade_res["error"], "redirect_rejected")
        self.assertNotIn(("GET", "/final-destination"), _LocalTestHandler.get_requests())

    # ------------------------------------------------------------------
    # 10. Multiple Set-Cookie headers preserved
    # ------------------------------------------------------------------
    def test_multiple_set_cookie_headers_preserved(self):
        resp = safe_request(
            f"http://127.0.0.1:{self.port}/cookies",
            allow_local_lab=True,
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp["status_code"], 200)

        set_cookie_str = resp["headers"].get("set-cookie", "")
        self.assertIn("session_id=abc123; Path=/; HttpOnly", set_cookie_str)
        self.assertIn("prefs=dark; Path=/; Secure", set_cookie_str)
        self.assertIn("tracking=xyz; SameSite=Lax", set_cookie_str)
        self.assertEqual(len(set_cookie_str.splitlines()), 3)

        cookie_list = resp["multi_headers"].get("set-cookie", [])
        self.assertEqual(
            cookie_list,
            [
                "session_id=abc123; Path=/; HttpOnly",
                "prefs=dark; Path=/; Secure",
                "tracking=xyz; SameSite=Lax",
            ],
        )

    # ------------------------------------------------------------------
    # 11. Timeouts and connection failures (real sockets)
    # ------------------------------------------------------------------
    def test_timeouts_and_connection_failures(self):
        # 1) Genuine connection refused (bind then close an ephemeral port)
        unused_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        unused_sock.bind(("127.0.0.1", 0))
        closed_port = unused_sock.getsockname()[1]
        unused_sock.close()

        self.assertIsNone(
            safe_request(
                f"http://127.0.0.1:{closed_port}/",
                allow_local_lab=True,
                timeout=1,
            )
        )
        refused_res = safe_request(
            f"http://127.0.0.1:{closed_port}/",
            allow_local_lab=True,
            timeout=1,
            detailed_error=True,
        )
        self.assertEqual(refused_res["error"], "connection_refused")

        # 2) Genuine socket timeout (accepts TCP connection then stalls)
        hold_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        hold_sock.bind(("127.0.0.1", 0))
        hold_sock.listen(1)
        hold_port = hold_sock.getsockname()[1]

        def _hold_connection():
            try:
                conn, _ = hold_sock.accept()
                time.sleep(0.8)
                conn.close()
            except OSError:
                pass

        t_hold = threading.Thread(target=_hold_connection, daemon=True)
        t_hold.start()
        try:
            self.assertIsNone(
                safe_request(
                    f"http://127.0.0.1:{hold_port}/",
                    allow_local_lab=True,
                    timeout=0.2,
                )
            )
            timeout_res = safe_request(
                f"http://127.0.0.1:{hold_port}/",
                allow_local_lab=True,
                timeout=0.2,
                detailed_error=True,
            )
            self.assertEqual(timeout_res["error"], "connection_timeout")
        finally:
            hold_sock.close()
            t_hold.join(timeout=2)

        # 3) Genuine unexpected disconnect before HTTP response
        drop_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        drop_sock.bind(("127.0.0.1", 0))
        drop_sock.listen(1)
        drop_port = drop_sock.getsockname()[1]

        def _drop_connection():
            try:
                conn, _ = drop_sock.accept()
                conn.close()
            except OSError:
                pass

        t_drop = threading.Thread(target=_drop_connection, daemon=True)
        t_drop.start()
        try:
            drop_res = safe_request(
                f"http://127.0.0.1:{drop_port}/",
                allow_local_lab=True,
                timeout=1,
                detailed_error=True,
            )
            self.assertIsNone(drop_res["status_code"])
            self.assertIn(drop_res["error"], ("connection_refused", "connection_failed"))
        finally:
            drop_sock.close()
            t_drop.join(timeout=2)

    # ------------------------------------------------------------------
    # 12. Response-body size limits, truncation flags, zero-byte limit, stream cleanup
    # ------------------------------------------------------------------
    def test_response_body_truncation_zero_byte_limit_and_stream_cleanup(self):
        # Truncated response (5000-byte payload bounded to 128 bytes)
        resp_trunc = safe_request(
            f"http://127.0.0.1:{self.port}/large",
            allow_local_lab=True,
            max_body_size=128,
        )
        self.assertIsNotNone(resp_trunc)
        self.assertEqual(resp_trunc["status_code"], 200)
        self.assertEqual(len(resp_trunc["body"]), 128)
        self.assertEqual(resp_trunc["body"], "A" * 128)
        self.assertTrue(resp_trunc["body_truncated"])
        self.assertTrue(resp_trunc["truncated"])

        # Non-truncated response (2-byte "ok" payload bounded to 128 bytes)
        resp_full = safe_request(
            f"http://127.0.0.1:{self.port}/",
            allow_local_lab=True,
            max_body_size=128,
        )
        self.assertIsNotNone(resp_full)
        self.assertEqual(resp_full["body"], "ok")
        self.assertFalse(resp_full["body_truncated"])
        self.assertFalse(resp_full["truncated"])

        # Zero-byte limit against non-empty body marks body_truncated=True and returns ""
        resp_zero_nonempty = safe_request(
            f"http://127.0.0.1:{self.port}/",
            allow_local_lab=True,
            max_body_size=0,
        )
        self.assertIsNotNone(resp_zero_nonempty)
        self.assertEqual(resp_zero_nonempty["body"], "")
        self.assertTrue(resp_zero_nonempty["body_truncated"])

        # Zero-byte limit against empty body (HEAD request) marks body_truncated=False
        resp_zero_head = safe_request(
            f"http://127.0.0.1:{self.port}/",
            method="HEAD",
            allow_local_lab=True,
            max_body_size=0,
        )
        self.assertIsNotNone(resp_zero_head)
        self.assertEqual(resp_zero_head["body"], "")
        self.assertFalse(resp_zero_head["body_truncated"])

        # Verify no unclosed socket/stream ResourceWarnings on real 200 and 500 HTTPError responses
        with warnings.catch_warnings(record=True) as caught_warnings:
            warnings.simplefilter("always", ResourceWarning)
            r_ok = safe_request(
                f"http://127.0.0.1:{self.port}/",
                allow_local_lab=True,
            )
            r_err = safe_request(
                f"http://127.0.0.1:{self.port}/server-error",
                allow_local_lab=True,
            )
            gc.collect()

        self.assertIsNotNone(r_ok)
        self.assertEqual(r_ok["status_code"], 200)
        self.assertIsNotNone(r_err)
        self.assertEqual(r_err["status_code"], 500)
        resource_warnings = [
            w for w in caught_warnings if issubclass(w.category, ResourceWarning)
        ]
        self.assertEqual(resource_warnings, [])

    # ------------------------------------------------------------------
    # 13. HTTP 404, 405, and 500 response handling
    # ------------------------------------------------------------------
    def test_http_404_405_and_500_responses_handled_consistently(self):
        resp_404 = safe_request(
            f"http://127.0.0.1:{self.port}/not-found",
            allow_local_lab=True,
        )
        self.assertIsNotNone(resp_404)
        self.assertEqual(resp_404["status_code"], 404)
        self.assertEqual(resp_404["headers"].get("x-error-code"), "E404")
        self.assertEqual(resp_404["body"], "Not Found Custom Body")
        self.assertFalse(resp_404["body_truncated"])

        resp_405_head = safe_request(
            f"http://127.0.0.1:{self.port}/method-not-allowed",
            method="HEAD",
            allow_local_lab=True,
        )
        self.assertIsNotNone(resp_405_head)
        self.assertEqual(resp_405_head["status_code"], 405)
        self.assertEqual(resp_405_head["headers"].get("allow"), "GET, OPTIONS")

        resp_405_get = safe_request(
            f"http://127.0.0.1:{self.port}/method-not-allowed",
            method="GET",
            allow_local_lab=True,
        )
        self.assertIsNotNone(resp_405_get)
        self.assertEqual(resp_405_get["status_code"], 405)
        self.assertEqual(resp_405_get["body"], "Method Not Allowed")

        resp_500 = safe_request(
            f"http://127.0.0.1:{self.port}/server-error",
            allow_local_lab=True,
        )
        self.assertIsNotNone(resp_500)
        self.assertEqual(resp_500["status_code"], 500)
        self.assertEqual(resp_500["body"], "Internal Server Error Trace")
        self.assertEqual(
            resp_500["multi_headers"].get("set-cookie"),
            ["err_cookie=1", "err_cookie_2=2"],
        )

    # ------------------------------------------------------------------
    # 14. Confirmation that default configuration makes no requests
    # ------------------------------------------------------------------
    def test_default_config_is_fail_closed_and_contacts_no_public_targets(self):
        self.assertEqual(config.AUTHORIZED_DOMAINS, ())
        self.assertEqual(config.AUTHORIZED_IPS, ())
        self.assertFalse(config.ALLOW_LOCAL_LAB)

        _LocalTestHandler.clear_requests()
        for target_url in (
            "https://example.com/",
            "http://93.184.216.34/",
            f"http://127.0.0.1:{self.port}/",
        ):
            self.assertIsNone(safe_request(target_url))
            self.assertEqual(
                safe_request(target_url, detailed_error=True)["error"],
                "scope_rejected",
            )
        self.assertEqual(_LocalTestHandler.get_requests(), [])

    # ------------------------------------------------------------------
    # 15. HTTPS Certificate Verification (Valid, Untrusted, Hostname Mismatch)
    # ------------------------------------------------------------------
    def test_https_certificate_verification(self):
        # 1) Valid certificate signed by trusted CA for "localhost" -> succeeds
        resp_valid = safe_request(
            f"https://localhost:{self.tls_valid_port}/",
            allow_local_lab=True,
            cafile=self.certs["ca_cert"],
        )
        self.assertIsNotNone(resp_valid)
        self.assertEqual(resp_valid["status_code"], 200)
        self.assertEqual(resp_valid["body"], "ok")

        # 2) Without trusting the test CA (default system trust store), lab CA is rejected
        resp_default_store = safe_request(
            f"https://localhost:{self.tls_valid_port}/",
            allow_local_lab=True,
            detailed_error=True,
        )
        self.assertIsNone(resp_default_store["status_code"])
        self.assertEqual(resp_default_store["error"], "tls_verification_failed")

        # 3) Certificate signed by untrusted CA -> rejected
        resp_untrusted = safe_request(
            f"https://localhost:{self.tls_untrusted_port}/",
            allow_local_lab=True,
            cafile=self.certs["ca_cert"],
            detailed_error=True,
        )
        self.assertIsNone(resp_untrusted["status_code"])
        self.assertEqual(resp_untrusted["error"], "tls_verification_failed")

        # 4) Certificate signed by trusted CA but for "other.example.com" (hostname mismatch) -> rejected
        resp_mismatch = safe_request(
            f"https://localhost:{self.tls_mismatch_port}/",
            allow_local_lab=True,
            cafile=self.certs["ca_cert"],
            detailed_error=True,
        )
        self.assertIsNone(resp_mismatch["status_code"])
        self.assertEqual(resp_mismatch["error"], "hostname_mismatch")

    # ------------------------------------------------------------------
    # 16. Request Header Validation (Tokens, Control Chars, Host, User-Agent)
    # ------------------------------------------------------------------
    def test_request_header_validation_and_user_agent_policy(self):
        # Valid custom header is delivered while default User-Agent is preserved
        resp = safe_request(
            f"http://127.0.0.1:{self.port}/echo-headers",
            allow_local_lab=True,
            headers={
                "X-Custom-Header": "AllowedValue-123",
                "User-Agent": "AttemptedOverride/9.9",
            },
        )
        self.assertIsNotNone(resp)
        self.assertEqual(resp["headers"].get("x-received-custom"), "AllowedValue-123")
        self.assertEqual(resp["headers"].get("x-received-ua"), config.USER_AGENT)

        # When allow_custom_user_agent=True, custom User-Agent is permitted
        custom_ua_headers = validate_request_headers(
            {"User-Agent": "AuthorizedCustomUA/2.0"},
            allow_custom_user_agent=True,
        )
        self.assertIsNotNone(custom_ua_headers)
        self.assertEqual(custom_ua_headers.get("User-Agent"), "AuthorizedCustomUA/2.0")

        # Caller-supplied Host headers and invalid header tokens/values are rejected
        invalid_header_sets = [
            {"Host": "spoofed.example.com"},
            {"host": "127.0.0.1"},
            {"HOST": "localhost"},
            {"Invalid Header Name": "value"},
            {"Header:Colon": "value"},
            {"Header@At": "value"},
            {"": "value"},
            {"X-Test": "value\r\nInjected: true"},
            {"X-Test": "value\nnewline"},
            {"X-Test": "value\x00null"},
            {"X-Test": "value\x09tab"},
            {"X-Test": "value\x7fdel"},
        ]
        for bad_headers in invalid_header_sets:
            with self.subTest(headers=bad_headers):
                self.assertIsNone(validate_request_headers(bad_headers))
                self.assertIsNone(
                    safe_request(
                        f"http://127.0.0.1:{self.port}/echo-headers",
                        allow_local_lab=True,
                        headers=bad_headers,
                    )
                )


if __name__ == "__main__":
    unittest.main()
