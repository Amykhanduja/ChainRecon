from datetime import datetime, timezone
import http.server
import json
import os
import tempfile
import threading
import unittest

from backend import config
from backend.config import AppConfig
from backend.scanner.checks.directory_listing import check_directory_listing
from backend.scanner.checks.exposed_env import check_exposed_env
from backend.scanner.checks.exposed_git import check_exposed_git
from backend.scanner.checks.security_headers import check_security_headers
from backend.scanner.checks.verbose_error import check_verbose_error
from backend.scanner.models import Finding
from backend.scanner.output import save_findings
from backend.scanner.scanner import MisconfigurationScanner
from backend.utils.http import scoped_request_policy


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

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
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

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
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

        self.assertEqual(len(findings), 5)
        finding_types = {f.type for f in findings}
        self.assertEqual(
            finding_types,
            {
                "MISSING_SECURITY_HEADER",
                "DIRECTORY_LISTING",
                "EXPOSED_GIT",
                "EXPOSED_ENV",
                "VERBOSE_ERROR",
            },
        )
        ids = [f.finding_id for f in findings]
        self.assertEqual(len(set(ids)), 5)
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

    # ------------------------------------------------------------------
    # Repeated run_scan() & Exception Isolation Tests
    # ------------------------------------------------------------------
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


if __name__ == "__main__":
    unittest.main()
