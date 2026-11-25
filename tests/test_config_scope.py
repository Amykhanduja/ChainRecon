import json
import os
import tempfile
import unittest

from backend.config import (
    AppConfig,
    Config,
    ScopeManager,
    ALWAYS_BLOCKED_HOSTS,
    ALWAYS_BLOCKED_IPS,
    ALWAYS_BLOCKED_NETWORKS,
    HTTP_TIMEOUT,
    MAX_RESPONSE_BODY_BYTES,
    MAX_REDIRECTS,
    FOLLOW_REDIRECTS_DEFAULT,
    USER_AGENT,
)


class TestConfigAndScopeManagement(unittest.TestCase):
    """
    Genuine behavioral unit tests for Centralized Configuration and Scope Management.
    Follows absolute rule: ZERO mocks, real filesystem operations, actual object state.
    """

    def test_default_config_is_fail_closed(self):
        cfg = Config()
        self.assertEqual(cfg.authorized_domains, ())
        self.assertEqual(cfg.authorized_ips, ())
        self.assertFalse(cfg.allow_local_lab)
        self.assertEqual(cfg.http_timeout, HTTP_TIMEOUT)
        self.assertEqual(cfg.max_response_body_bytes, MAX_RESPONSE_BODY_BYTES)
        self.assertEqual(cfg.max_redirects, MAX_REDIRECTS)
        self.assertEqual(cfg.follow_redirects, FOLLOW_REDIRECTS_DEFAULT)
        self.assertEqual(cfg.user_agent, USER_AGENT)

        # Fails closed: nothing is authorized
        self.assertFalse(cfg.is_authorized("example.com"))
        self.assertFalse(cfg.is_authorized("127.0.0.1"))
        self.assertFalse(cfg.is_authorized("localhost"))
        self.assertFalse(cfg.is_authorized("93.184.216.34"))

    def test_domain_scope_matching_and_lookalike_rejection(self):
        cfg = Config(authorized_domains=["company.com", "partner.org"])
        scope = ScopeManager(cfg)

        # Exact and valid subdomains: in scope
        self.assertTrue(scope.is_in_scope("company.com"))
        self.assertTrue(scope.is_in_scope("api.company.com"))
        self.assertTrue(scope.is_in_scope("staging.api.company.com"))
        self.assertTrue(scope.is_in_scope("partner.org"))
        self.assertTrue(scope.is_in_scope("auth.partner.org"))

        # Lookalike domains: strictly out of scope
        self.assertFalse(scope.is_in_scope("evil-company.com"))
        self.assertFalse(scope.is_in_scope("company.com.attacker.net"))
        self.assertFalse(scope.is_in_scope("notcompany.com"))
        self.assertFalse(scope.is_in_scope("company.co"))
        self.assertFalse(scope.is_in_scope("mycompany.com"))
        self.assertFalse(scope.is_in_scope("fake-partner.org"))

    def test_always_blocked_destinations_cannot_be_authorized(self):
        # Even if someone attempts to configure an always-blocked host or IP
        for blocked_host in ALWAYS_BLOCKED_HOSTS:
            with self.assertRaises(ValueError):
                Config(authorized_domains=[blocked_host])

        for blocked_ip in ALWAYS_BLOCKED_IPS:
            with self.assertRaises(ValueError):
                Config(authorized_ips=[blocked_ip])

        # Even with local lab enabled, blocked metadata is never in scope
        cfg_lab = Config(allow_local_lab=True)
        self.assertFalse(cfg_lab.is_authorized("169.254.169.254"))
        self.assertFalse(cfg_lab.is_authorized("169.254.170.2"))
        self.assertFalse(cfg_lab.is_authorized("fd00:ec2::254"))
        self.assertFalse(cfg_lab.is_authorized("100.100.100.200"))
        self.assertFalse(cfg_lab.is_authorized("metadata.google.internal"))
        self.assertFalse(cfg_lab.is_authorized("instance-data"))

    def test_local_lab_mode_scope(self):
        # Local lab disabled: loopback is rejected
        cfg_no_lab = Config(authorized_domains=["example.com"])
        self.assertFalse(cfg_no_lab.is_authorized("127.0.0.1"))
        self.assertFalse(cfg_no_lab.is_authorized("localhost"))
        self.assertFalse(cfg_no_lab.is_authorized("::1"))

        # Local lab enabled: strictly loopback by default
        cfg_lab = Config(allow_local_lab=True)
        self.assertTrue(cfg_lab.is_authorized("localhost"))
        self.assertTrue(cfg_lab.is_authorized("127.0.0.1"))
        self.assertTrue(cfg_lab.is_authorized("127.0.0.2"))
        self.assertTrue(cfg_lab.is_authorized("::1"))

        # Arbitrary RFC 1918 private IPs are NOT permitted by default
        self.assertFalse(cfg_lab.is_authorized("192.168.1.1"))
        self.assertFalse(cfg_lab.is_authorized("10.0.0.1"))
        self.assertFalse(cfg_lab.is_authorized("172.16.0.1"))

        # Dedicated subnet explicitly configured in local_lab_allowed_networks
        cfg_custom_lab = Config(
            allow_local_lab=True,
            local_lab_allowed_networks=["192.168.50.0/24"],
        )
        self.assertTrue(cfg_custom_lab.is_authorized("192.168.50.10"))
        self.assertFalse(cfg_custom_lab.is_authorized("192.168.1.1"))
        self.assertFalse(cfg_custom_lab.is_authorized("10.0.0.1"))

    def test_ip_and_cidr_authorization(self):
        cfg = Config(authorized_ips=["198.51.100.1", "203.0.113.0/24"])
        scope = ScopeManager(cfg)

        # Single IP
        self.assertTrue(scope.is_in_scope("198.51.100.1"))
        self.assertFalse(scope.is_in_scope("198.51.100.2"))

        # CIDR block
        self.assertTrue(scope.is_in_scope("203.0.113.1"))
        self.assertTrue(scope.is_in_scope("203.0.113.254"))
        self.assertFalse(scope.is_in_scope("203.0.114.1"))

    def test_domain_syntax_validation(self):
        # Valid domain syntax
        self.assertEqual(ScopeManager.validate_domain_syntax("example.com"), "example.com")
        self.assertEqual(ScopeManager.validate_domain_syntax("SUB.EXAMPLE.COM."), "sub.example.com")
        self.assertEqual(ScopeManager.validate_domain_syntax("dev-portal.internal.net"), "dev-portal.internal.net")

        # Invalid domain syntax raises ValueError
        invalid_domains = [
            "",
            "   ",
            "http://example.com",
            "example.com/path",
            "example.com:8080",
            "127.0.0.1",
            "93.184.216.34",
            "nodot",
            "metadata.google.internal",
            "-leadinghyphen.com",
            "trailinghyphen-.com",
        ]
        for inv in invalid_domains:
            with self.assertRaises(ValueError, msg=f"Should reject invalid domain {inv!r}"):
                ScopeManager.validate_domain_syntax(inv)

    def test_subdomain_in_scope_validation(self):
        cfg = Config(authorized_domains=["corp.com"])
        scope = ScopeManager(cfg)

        self.assertTrue(scope.is_subdomain_in_scope("corp.com", "corp.com"))
        self.assertTrue(scope.is_subdomain_in_scope("api.corp.com", "corp.com"))
        self.assertTrue(scope.is_subdomain_in_scope("deep.sub.corp.com", "corp.com"))

        # Subdomain does not belong to root domain
        self.assertFalse(scope.is_subdomain_in_scope("evil.com", "corp.com"))
        self.assertFalse(scope.is_subdomain_in_scope("evil-corp.com", "corp.com"))
        self.assertFalse(scope.is_subdomain_in_scope("corp.com.attacker.com", "corp.com"))

    def test_ip_permitted_ssrf_checks(self):
        scope_default = ScopeManager(Config())
        # Public IP is permitted for routing
        self.assertTrue(scope_default.is_ip_permitted("93.184.216.34"))

        # Prohibited IPs
        self.assertFalse(scope_default.is_ip_permitted("169.254.169.254"))
        self.assertFalse(scope_default.is_ip_permitted("169.254.170.2"))
        self.assertFalse(scope_default.is_ip_permitted("fd00:ec2::254"))
        self.assertFalse(scope_default.is_ip_permitted("100.100.100.200"))
        self.assertFalse(scope_default.is_ip_permitted("127.0.0.1"))
        self.assertFalse(scope_default.is_ip_permitted("10.0.0.1"))
        self.assertFalse(scope_default.is_ip_permitted("192.168.1.1"))

        # With local lab mode enabled
        scope_lab = ScopeManager(Config(allow_local_lab=True))
        self.assertTrue(scope_lab.is_ip_permitted("127.0.0.1"))
        self.assertTrue(scope_lab.is_ip_permitted("::1"))
        # Cloud metadata remains blocked even in local lab mode
        self.assertFalse(scope_lab.is_ip_permitted("169.254.169.254"))

    def test_json_configuration_loading_real_file(self):
        payload = {
            "target_domain": "assessment.target.com",
            "authorized_domains": ["assessment.target.com", "api.target.com"],
            "authorized_ips": ["198.51.100.10"],
            "allow_local_lab": False,
            "http_timeout": 5,
            "max_response_body_bytes": 20480,
            "follow_redirects": True,
            "max_redirects": 5,
            "subfinder_timeout": 30,
            "assets_output": "custom/assets.json",
            "findings_output": "custom/findings.json",
        }

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tf:
            json.dump(payload, tf)
            temp_config_path = tf.name

        try:
            cfg = Config.from_file(temp_config_path)
            self.assertEqual(cfg.target_domain, "assessment.target.com")
            self.assertEqual(cfg.authorized_domains, ("assessment.target.com", "api.target.com"))
            self.assertEqual(cfg.authorized_ips, ("198.51.100.10",))
            self.assertFalse(cfg.allow_local_lab)
            self.assertEqual(cfg.http_timeout, 5)
            self.assertEqual(cfg.max_response_body_bytes, 20480)
            self.assertTrue(cfg.follow_redirects)
            self.assertEqual(cfg.max_redirects, 5)
            self.assertEqual(cfg.subfinder_timeout, 30)
            self.assertEqual(cfg.assets_output, "custom/assets.json")
            self.assertEqual(cfg.findings_output, "custom/findings.json")

            # Check authorization
            self.assertTrue(cfg.is_authorized("assessment.target.com"))
            self.assertTrue(cfg.is_authorized("v2.api.target.com"))
            self.assertTrue(cfg.is_authorized("198.51.100.10"))
            self.assertFalse(cfg.is_authorized("evil-target.com"))
        finally:
            os.remove(temp_config_path)

    def test_json_configuration_errors_real_file(self):
        # Missing file
        with self.assertRaises(FileNotFoundError):
            Config.from_file("nonexistent_config_file_12345.json")

        # Malformed JSON
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tf:
            tf.write("{malformed json here")
            malformed_path = tf.name

        try:
            with self.assertRaises(ValueError) as ctx:
                Config.from_file(malformed_path)
            self.assertIn("Malformed JSON", str(ctx.exception))
        finally:
            os.remove(malformed_path)


if __name__ == "__main__":
    unittest.main()
