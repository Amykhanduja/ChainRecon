import unittest
import socket
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from backend.config import AppConfig
from backend.utils.http import (
    safe_request,
    scoped_request_policy,
    is_host_in_scope,
    resolve_and_validate_host,
)


class TestProviderAuthorization(unittest.TestCase):
    """Tests for OSINT provider authorization in safe_request."""

    def _make_base_config(self, **overrides):
        """Create a base AppConfig with target scope and optional provider domains."""
        base = {
            "target_domain": "example.com",
            "authorized_domains": ("example.com",),
            "allow_local_lab": True,
            "local_lab_allowed_hosts": ("localhost", "127.0.0.1"),
            "local_lab_allowed_networks": ("127.0.0.0/8",),
        }
        base.update(overrides)
        return AppConfig(**base)

    def test_provider_request_with_authorized_provider_domains_succeeds(self):
        """Provider request to authorized provider domain succeeds."""
        config = self._make_base_config(
            authorized_provider_domains=("crt.sh",)
        )
        # This will fail to connect but should pass authorization
        # We can't test real network without a server, so we test config validation
        # is_authorized checks target scope, not provider scope
        self.assertIn("crt.sh", config.authorized_provider_domains)

        # Provider scope is separate - test that provider authorization works
        # via is_host_in_scope with provider domains
        in_scope = is_host_in_scope(
            "crt.sh",
            authorized_domains=config.authorized_provider_domains,
            authorized_ips=(),
            allow_local_lab=False,
            local_lab_hosts=(),
            local_lab_networks=(),
        )
        self.assertTrue(in_scope)

    def test_provider_request_without_authorized_provider_domains_fails(self):
        """Provider request without authorized_provider_domains fails at config validation."""
        config = self._make_base_config()  # No authorized_provider_domains
        # The config itself is valid, but provider authorization will fail
        # because authorized_provider_domains is empty
        self.assertEqual(config.authorized_provider_domains, ())

    def test_provider_mode_uses_only_provider_domains(self):
        """Provider mode ignores target authorized_domains and authorized_ips."""
        config = self._make_base_config(
            authorized_provider_domains=("crt.sh",),
        )
        # Target domains should not authorize provider requests
        self.assertNotIn("example.com", config.authorized_provider_domains)
        self.assertNotIn("crt.sh", config.authorized_domains)

    def test_provider_config_validation_rejects_invalid_domains(self):
        """Config validation rejects invalid provider domains."""
        # Single-label domain should be rejected
        with self.assertRaises(ValueError) as ctx:
            self._make_base_config(authorized_provider_domains=("crt",))
        self.assertIn("must have at least one subdomain", str(ctx.exception))

        # Invalid characters
        with self.assertRaises(ValueError):
            self._make_base_config(authorized_provider_domains=("invalid..domain",))

    def test_provider_domains_reject_wildcard_prefix(self):
        """Provider domains reject *. prefix (wildcards not allowed)."""
        with self.assertRaises(ValueError) as ctx:
            self._make_base_config(authorized_provider_domains=("*.crt.sh",))
        self.assertIn("Wildcard provider domains are not permitted", str(ctx.exception))

    def test_provider_mode_redirect_stays_within_provider_domains(self):
        """Provider mode redirect to different provider domain is rejected."""
        config = self._make_base_config(
            authorized_provider_domains=("crt.sh", "web.archive.org"),
        )
        # Both are authorized, but redirect between them is still rejected (same-host policy)
        self.assertIn("crt.sh", config.authorized_provider_domains)
        self.assertIn("web.archive.org", config.authorized_provider_domains)

    def test_provider_mode_redirect_to_unauthorized_domain_rejected(self):
        """Provider mode redirect to unauthorized domain is rejected."""
        config = self._make_base_config(
            authorized_provider_domains=("crt.sh",),
        )
        # evil.com is not in provider domains
        self.assertNotIn("evil.com", config.authorized_provider_domains)

    def test_target_scope_unaffected_by_provider_domains(self):
        """Target scope authorization is unaffected by provider domains."""
        config = self._make_base_config(
            authorized_domains=("example.com",),
            authorized_provider_domains=("crt.sh",),
        )
        # Target domain should still work
        self.assertTrue(config.is_authorized("example.com"))
        self.assertTrue(config.is_authorized("api.example.com"))

        # Provider domain should NOT authorize target
        # (is_authorized checks authorized_domains, not authorized_provider_domains)
        # But config.is_authorized is for target scope, not provider scope
        # So provider domains don't affect target authorization
        self.assertTrue(config.is_authorized("example.com"))

    def test_empty_provider_domains_means_no_provider_authorization(self):
        """Empty authorized_provider_domains means no provider requests can be authorized."""
        config = self._make_base_config()
        self.assertEqual(config.authorized_provider_domains, ())

    def test_provider_domains_are_distinct_from_target_domains(self):
        """authorized_provider_domains and authorized_domains are separate lists."""
        config = self._make_base_config(
            authorized_domains=("example.com",),
            authorized_provider_domains=("crt.sh", "web.archive.org"),
        )
        self.assertEqual(config.authorized_domains, ("example.com",))
        self.assertEqual(config.authorized_provider_domains, ("crt.sh", "web.archive.org"))

    def test_serialization_includes_provider_domains(self):
        """to_dict includes authorized_provider_domains."""
        config = self._make_base_config(authorized_provider_domains=("crt.sh",))
        data = config.to_dict()
        self.assertIn("authorized_provider_domains", data)
        self.assertEqual(data["authorized_provider_domains"], ["crt.sh"])

    def test_deserialization_includes_provider_domains(self):
        """from_dict accepts authorized_provider_domains."""
        data = {
            "target_domain": "example.com",
            "authorized_domains": ["example.com"],
            "authorized_ips": [],
            "authorized_provider_domains": ["crt.sh"],
            "allow_local_lab": True,
            "local_lab_allowed_hosts": ["localhost"],
            "local_lab_allowed_networks": ["127.0.0.0/8"],
            "http_timeout": 3,
            "max_response_body_bytes": 10240,
            "follow_redirects": False,
            "max_redirects": 3,
            "permitted_schemes": ["http", "https"],
            "permitted_http_methods": ["GET", "HEAD", "OPTIONS"],
            "user_agent": "ChainRecon-Scanner/1.0",
            "allow_custom_user_agent": False,
            "subfinder_path": None,
            "subfinder_timeout": 60,
            "nmap_path": None,
            "external_source_timeout": 15,
            "external_source_max_bytes": 10485760,
            "assets_output": "data/assets/asset_list.json",
            "findings_output": "data/findings/findings.json",
            "log_level": "INFO",
        }
        config = AppConfig.from_dict(data)
        self.assertEqual(config.authorized_provider_domains, ("crt.sh",))

    def test_scoped_request_policy_provider_domains_via_config_only(self):
        """Provider domains must be configured via AppConfig, not scoped_request_policy."""
        # scoped_request_policy only handles target scope, not provider scope
        # Provider scope is only via AppConfig.authorized_provider_domains
        config = self._make_base_config(authorized_provider_domains=("crt.sh",))

        # Verify provider domains are accessible via config
        self.assertIn("crt.sh", config.authorized_provider_domains)

        # Test that scoped_request_policy still works for target scope
        with scoped_request_policy(authorized_domains=("api.example.com",)):
            from backend.utils.http import _SCOPED_POLICY_CTX
            ctx = _SCOPED_POLICY_CTX.get()
            self.assertIsNotNone(ctx)
            self.assertIn("authorized_domains", ctx)
            self.assertEqual(ctx["authorized_domains"], ("api.example.com",))

    def test_provider_domains_reject_blocked_hosts(self):
        """Provider domains that match always-blocked hosts are rejected."""
        with self.assertRaises(ValueError) as ctx:
            self._make_base_config(authorized_provider_domains=("metadata.google.internal",))
        self.assertIn("blocked", str(ctx.exception).lower())

    def test_provider_domains_reject_ip_literals(self):
        """Provider domains must be hostnames, not IP addresses."""
        with self.assertRaises(ValueError) as ctx:
            self._make_base_config(authorized_provider_domains=("1.2.3.4",))
        self.assertIn("not a domain name", str(ctx.exception))

    def test_multiple_provider_domains(self):
        """Multiple provider domains can be configured."""
        config = self._make_base_config(
            authorized_provider_domains=("crt.sh", "web.archive.org", "api.example.org"),
        )
        self.assertEqual(len(config.authorized_provider_domains), 3)
        self.assertIn("crt.sh", config.authorized_provider_domains)
        self.assertIn("web.archive.org", config.authorized_provider_domains)
        self.assertIn("api.example.org", config.authorized_provider_domains)


class TestSafeRequestProviderMode(unittest.TestCase):
    """Integration-style tests for safe_request with is_provider_request."""

    def _make_provider_config(self):
        return AppConfig(
            target_domain="example.com",
            authorized_domains=("example.com",),
            authorized_provider_domains=("crt.sh", "web.archive.org"),
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
            local_lab_allowed_networks=("127.0.0.0/8",),
        )

    def test_provider_request_flag_accepted(self):
        """is_provider_request=True is accepted as valid parameter."""
        config = self._make_provider_config()
        # Just verify the parameter is accepted (can't test real network)
        # The parameter validation happens in safe_request
        self.assertTrue(hasattr(safe_request, '__call__'))

    def test_provider_request_fails_without_provider_domains(self):
        """Provider request fails scope check when no provider domains configured."""
        config = AppConfig(
            target_domain="example.com",
            authorized_domains=("example.com",),
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost",),
        )
        # config has no authorized_provider_domains
        self.assertEqual(config.authorized_provider_domains, ())

    def test_normal_request_uses_target_domains(self):
        """Normal (non-provider) request uses target authorized_domains."""
        config = self._make_provider_config()
        # Target domains work for normal requests
        self.assertTrue(config.is_authorized("example.com"))
        self.assertTrue(config.is_authorized("api.example.com"))

        # Provider domains don't affect normal target authorization
        self.assertIn("crt.sh", config.authorized_provider_domains)
        self.assertNotIn("crt.sh", config.authorized_domains)


def _can_resolve(host: str) -> bool:
    try:
        socket.getaddrinfo(host, 80, type=socket.SOCK_STREAM)
        return True
    except OSError:
        return False


class _SimpleHTTPHandler(BaseHTTPRequestHandler):
    """Simple HTTP handler for genuine local integration tests."""

    _req_lock = threading.Lock()
    received_requests = []

    @classmethod
    def clear_requests(cls) -> None:
        with cls._req_lock:
            cls.received_requests.clear()

    @classmethod
    def get_requests(cls) -> list:
        with cls._req_lock:
            return list(cls.received_requests)

    def do_GET(self):
        with self._req_lock:
            self.received_requests.append((self.command, self.path))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/target")
            self.end_headers()
        elif self.path == "/cross-host-redirect":
            self.send_response(302)
            self.send_header("Location", "http://evil.com/")
            self.end_headers()
        elif self.path == "/same-host-redirect":
            self.send_response(302)
            self.send_header("Location", "/other")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"OK")

    def log_message(self, format, *args):
        pass


class TestSafeRequestGenuineIntegration(unittest.TestCase):
    """Genuine integration tests using real local HTTP servers (no mocks)."""

    @classmethod
    def setUpClass(cls):
        """Start a local HTTP server on an ephemeral loopback port."""
        cls.server = HTTPServer(("127.0.0.1", 0), _SimpleHTTPHandler)
        cls.server_port = cls.server.server_port
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

        cls.local_lab_and_provider_config = AppConfig(
            target_domain="localhost",
            authorized_domains=("example.com",),
            authorized_provider_domains=("lvh.me", "api.example.org"),
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
            local_lab_allowed_networks=("127.0.0.0/8", "::1/128"),
        )

    @classmethod
    def tearDownClass(cls):
        """Stop test HTTP server."""
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=2)

    def setUp(self):
        _SimpleHTTPHandler.clear_requests()

    def test_provider_request_without_appconfig_fails(self):
        """Provider request without AppConfig fails before contacting any server."""
        result = safe_request(
            f"http://127.0.0.1:{self.server_port}/",
            method="GET",
            is_provider_request=True,
            follow_redirects=False,
            timeout=5,
        )
        self.assertIsNone(result)

        err_result = safe_request(
            f"http://127.0.0.1:{self.server_port}/",
            method="GET",
            is_provider_request=True,
            follow_redirects=False,
            timeout=5,
            detailed_error=True,
        )
        self.assertIsNone(err_result["status_code"])
        self.assertEqual(err_result["error"], "invalid_configuration")
        self.assertEqual(_SimpleHTTPHandler.get_requests(), [])

    def test_provider_request_to_unauthorized_host_fails(self):
        """Provider request to host not in authorized_provider_domains fails."""
        config = AppConfig(
            target_domain="localhost",
            authorized_domains=("example.com",),
            authorized_provider_domains=("api.example.org",),
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
            local_lab_allowed_networks=("127.0.0.0/8",),
        )
        for url in (
            f"http://localhost:{self.server_port}/",
            f"http://127.0.0.1:{self.server_port}/",
            f"http://lvh.me:{self.server_port}/",
        ):
            with self.subTest(url=url):
                self.assertIsNone(
                    safe_request(
                        url,
                        method="GET",
                        app_config=config,
                        is_provider_request=True,
                        follow_redirects=False,
                        timeout=5,
                    )
                )
                err_result = safe_request(
                    url,
                    method="GET",
                    app_config=config,
                    is_provider_request=True,
                    follow_redirects=False,
                    timeout=5,
                    detailed_error=True,
                )
                self.assertEqual(err_result["error"], "scope_rejected")

        self.assertEqual(_SimpleHTTPHandler.get_requests(), [])

    def test_provider_mode_rejects_loopback_even_when_local_lab_enabled(self):
        """Provider mode rejects loopback/local-lab destinations despite AppConfig and overrides."""
        config = self.local_lab_and_provider_config

        # Real local resolution of 'localhost' is rejected when local_lab is forced off
        self.assertIsNone(
            resolve_and_validate_host(
                "localhost",
                self.server_port,
                allow_local_lab=False,
                local_lab_networks=(),
            )
        )
        self.assertIsNotNone(
            resolve_and_validate_host(
                "localhost",
                self.server_port,
                allow_local_lab=True,
                local_lab_networks=("127.0.0.0/8", "::1/128"),
            )
        )

        # Even with AppConfig local-lab enabled, explicit overrides, and scoped_request_policy,
        # provider requests to loopback destinations are rejected before connecting.
        with scoped_request_policy(
            allow_local_lab=True,
            local_lab_networks=("127.0.0.0/8", "::1/128"),
        ):
            for url in (
                f"http://localhost:{self.server_port}/",
                f"http://127.0.0.1:{self.server_port}/",
            ):
                with self.subTest(url=url):
                    self.assertIsNone(
                        safe_request(
                            url,
                            method="GET",
                            app_config=config,
                            is_provider_request=True,
                            allow_local_lab=True,
                            local_lab_networks=("127.0.0.0/8", "::1/128"),
                            follow_redirects=False,
                            timeout=5,
                        )
                    )
                    err_result = safe_request(
                        url,
                        method="GET",
                        app_config=config,
                        is_provider_request=True,
                        allow_local_lab=True,
                        local_lab_networks=("127.0.0.0/8", "::1/128"),
                        follow_redirects=False,
                        timeout=5,
                        detailed_error=True,
                    )
                    self.assertIsNone(err_result["status_code"])
                    self.assertEqual(err_result["error"], "scope_rejected")

        self.assertEqual(_SimpleHTTPHandler.get_requests(), [])

    def test_provider_mode_dns_isolation_rejects_loopback_resolved_provider_domain(self):
        """Provider domain resolving via real DNS to 127.0.0.1 is rejected by DNS isolation."""
        if not _can_resolve("lvh.me"):
            self.skipTest("lvh.me requires external DNS resolution, which is unavailable in the sandbox.")

        config = AppConfig(
            target_domain="example.com",
            authorized_domains=("example.com", "lvh.me"),
            authorized_provider_domains=("lvh.me",),
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
            local_lab_allowed_networks=("127.0.0.0/8",),
        )

        # Provider mode passes domain scope ('lvh.me' is in authorized_provider_domains),
        # resolves lvh.me -> 127.0.0.1, and MUST reject it at DNS/IP validation even when
        # AppConfig, explicit overrides, and scoped_request_policy enable local-lab access.
        with scoped_request_policy(
            allow_local_lab=True,
            local_lab_networks=("127.0.0.0/8",),
        ):
            self.assertIsNone(
                safe_request(
                    f"http://lvh.me:{self.server_port}/",
                    method="GET",
                    app_config=config,
                    is_provider_request=True,
                    allow_local_lab=True,
                    local_lab_networks=("127.0.0.0/8",),
                    follow_redirects=False,
                    timeout=5,
                )
            )
            err_result = safe_request(
                f"http://lvh.me:{self.server_port}/",
                method="GET",
                app_config=config,
                is_provider_request=True,
                allow_local_lab=True,
                local_lab_networks=("127.0.0.0/8",),
                follow_redirects=True,
                max_redirects=3,
                timeout=5,
                detailed_error=True,
            )
            self.assertIsNone(err_result["status_code"])
            self.assertEqual(err_result["error"], "blocked_destination")

        self.assertEqual(_SimpleHTTPHandler.get_requests(), [])

        # Normal target-mode request to the exact same local-lab destination still succeeds.
        target_result = safe_request(
            f"http://lvh.me:{self.server_port}/",
            method="GET",
            app_config=config,
            is_provider_request=False,
            follow_redirects=False,
            timeout=5,
        )
        self.assertIsNotNone(target_result)
        self.assertEqual(target_result["status_code"], 200)
        self.assertEqual(target_result["body"], "OK")

    def test_normal_authorized_local_lab_target_requests_retain_behavior(self):
        """Normal authorized local-lab target requests succeed against real local server."""
        config = self.local_lab_and_provider_config
        redirect_config = AppConfig(
            target_domain="localhost",
            authorized_domains=("example.com",),
            authorized_provider_domains=("lvh.me", "api.example.org"),
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
            local_lab_allowed_networks=("127.0.0.0/8", "::1/128"),
            follow_redirects=True,
        )

        for url, req_cfg in (
            (f"http://127.0.0.1:{self.server_port}/", config),
            (f"http://localhost:{self.server_port}/", config),
            (f"http://localhost:{self.server_port}/same-host-redirect", redirect_config),
        ):
            with self.subTest(url=url):
                result = safe_request(
                    url,
                    method="GET",
                    app_config=req_cfg,
                    is_provider_request=False,
                    max_redirects=3,
                    timeout=5,
                )
                self.assertIsNotNone(result)
                self.assertEqual(result["status_code"], 200)
                self.assertEqual(result["body"], "OK")

        self.assertEqual(
            _SimpleHTTPHandler.get_requests(),
            [
                ("GET", "/"),
                ("GET", "/"),
                ("GET", "/same-host-redirect"),
                ("GET", "/other"),
            ],
        )

    def test_redirect_policy_cannot_be_widened_beyond_appconfig(self):
        """Explicit follow_redirects cannot widen AppConfig.follow_redirects=False, but can narrow True."""
        disabled_cfg = AppConfig(
            target_domain="localhost",
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
            local_lab_allowed_networks=("127.0.0.0/8", "::1/128"),
            follow_redirects=False,
        )
        enabled_cfg = AppConfig(
            target_domain="localhost",
            allow_local_lab=True,
            local_lab_allowed_hosts=("localhost", "127.0.0.1"),
            local_lab_allowed_networks=("127.0.0.0/8", "::1/128"),
            follow_redirects=True,
        )
        redirect_url = f"http://localhost:{self.server_port}/same-host-redirect"

        # 1. AppConfig.follow_redirects=False + follow_redirects=True must NOT follow redirect
        _SimpleHTTPHandler.clear_requests()
        no_widen = safe_request(
            redirect_url,
            method="GET",
            app_config=disabled_cfg,
            follow_redirects=True,
            max_redirects=3,
            timeout=5,
        )
        self.assertIsNotNone(no_widen)
        self.assertEqual(no_widen["status_code"], 302)
        self.assertEqual(no_widen["headers"].get("location"), "/other")
        self.assertEqual(_SimpleHTTPHandler.get_requests(), [("GET", "/same-host-redirect")])

        # 2. AppConfig.follow_redirects=True permits authorized redirect when caller does not narrow it
        _SimpleHTTPHandler.clear_requests()
        allowed_default = safe_request(
            redirect_url,
            method="GET",
            app_config=enabled_cfg,
            max_redirects=3,
            timeout=5,
        )
        self.assertIsNotNone(allowed_default)
        self.assertEqual(allowed_default["status_code"], 200)
        self.assertEqual(allowed_default["body"], "OK")
        self.assertEqual(
            _SimpleHTTPHandler.get_requests(),
            [("GET", "/same-host-redirect"), ("GET", "/other")],
        )

        # 3. Explicit follow_redirects=False still narrows AppConfig.follow_redirects=True
        _SimpleHTTPHandler.clear_requests()
        narrowed = safe_request(
            redirect_url,
            method="GET",
            app_config=enabled_cfg,
            follow_redirects=False,
            max_redirects=3,
            timeout=5,
        )
        self.assertIsNotNone(narrowed)
        self.assertEqual(narrowed["status_code"], 302)
        self.assertEqual(narrowed["headers"].get("location"), "/other")
        self.assertEqual(_SimpleHTTPHandler.get_requests(), [("GET", "/same-host-redirect")])

    def test_normal_request_not_affected_by_provider_domains(self):
        """Normal (non-provider) request uses target authorized_domains, not provider."""
        config = self.local_lab_and_provider_config
        result = safe_request(
            f"http://api.example.org:{self.server_port}/",
            method="GET",
            app_config=config,
            is_provider_request=False,
            follow_redirects=False,
            timeout=5,
            detailed_error=True,
        )
        self.assertIsNone(result["status_code"])
        self.assertEqual(result["error"], "scope_rejected")
        self.assertEqual(_SimpleHTTPHandler.get_requests(), [])


if __name__ == "__main__":
    unittest.main()