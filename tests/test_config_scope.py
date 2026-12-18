import ipaddress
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
    MAX_REDIRECTS_UPPER_BOUND,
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
        self.assertEqual(cfg.report_output, "data/reports/report.json")
        self.assertEqual(cfg.html_report_output, "data/reports/report.html")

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
            "correlations_output": "custom/correlations.json",
            "report_output": "custom/report.json",
            "html_report_output": "custom/report.html",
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
            self.assertEqual(cfg.correlations_output, "custom/correlations.json")
            self.assertEqual(cfg.report_output, "custom/report.json")
            self.assertEqual(cfg.html_report_output, "custom/report.html")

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

    def test_target_domain_authorization_valid_cases(self):
        # Valid authorized root domain and subdomain
        cfg_root = AppConfig(
            target_domain="company.com",
            authorized_domains=("company.com",),
        )
        self.assertEqual(cfg_root.target_domain, "company.com")

        cfg_sub = AppConfig(
            target_domain="API.Company.COM.",
            authorized_domains=("company.com",),
        )
        self.assertEqual(cfg_sub.target_domain, "api.company.com")

        # Valid explicitly authorized IPv4 and IPv6
        cfg_ip4 = AppConfig(
            target_domain="198.51.100.1",
            authorized_ips=("198.51.100.1",),
        )
        self.assertEqual(cfg_ip4.target_domain, "198.51.100.1")

        cfg_ip6 = AppConfig(
            target_domain="[2001:db8::1]",
            authorized_ips=("2001:db8::1",),
        )
        self.assertEqual(cfg_ip6.target_domain, "2001:db8::1")

        # Valid explicitly authorized CIDR
        cfg_cidr = AppConfig(
            target_domain="203.0.113.42",
            authorized_ips=("203.0.113.0/24",),
        )
        self.assertEqual(cfg_cidr.target_domain, "203.0.113.42")

        # Authorized local-lab hostname and loopback/private network IPs
        cfg_lab_host = AppConfig(
            target_domain="localhost",
            allow_local_lab=True,
        )
        self.assertEqual(cfg_lab_host.target_domain, "localhost")

        cfg_lab_ip6 = AppConfig(
            target_domain="::1",
            allow_local_lab=True,
        )
        self.assertEqual(cfg_lab_ip6.target_domain, "::1")

        cfg_lab_net = AppConfig(
            target_domain="192.168.50.10",
            allow_local_lab=True,
            local_lab_allowed_networks=("192.168.50.0/24",),
        )
        self.assertEqual(cfg_lab_net.target_domain, "192.168.50.10")

    def test_target_domain_authorization_rejections(self):
        # Target not included in empty fail-closed scope
        with self.assertRaises(ValueError):
            AppConfig(target_domain="example.com")

        # Unrelated domain
        with self.assertRaises(ValueError):
            AppConfig(
                target_domain="company-a.com",
                authorized_domains=("company-b.com",),
            )

        # Lookalike domain rejection
        with self.assertRaises(ValueError):
            AppConfig(
                target_domain="evil-company.com",
                authorized_domains=("company.com",),
            )
        with self.assertRaises(ValueError):
            AppConfig(
                target_domain="company.com.attacker.net",
                authorized_domains=("company.com",),
            )

        # Unauthorized IP outside CIDR
        with self.assertRaises(ValueError):
            AppConfig(
                target_domain="203.0.114.1",
                authorized_ips=("203.0.113.0/24",),
            )

        # CIDR notation is not a single target
        with self.assertRaises(ValueError):
            AppConfig(
                target_domain="203.0.113.0/24",
                authorized_ips=("203.0.113.0/24",),
            )

        # Local targets rejected when local-lab mode is disabled
        with self.assertRaises(ValueError):
            AppConfig(
                target_domain="localhost",
                authorized_domains=("example.com",),
                allow_local_lab=False,
            )
        with self.assertRaises(ValueError):
            AppConfig(
                target_domain="127.0.0.1",
                authorized_ips=("127.0.0.1",),
                allow_local_lab=False,
            )

        # Invalid hostname syntax for target_domain
        invalid_targets = [
            "",
            "   ",
            "http://company.com",
            "company.com/admin",
            "company.com:8080",
            "[::1]:8080",
            "nodot",
            "bad host.com",
            "-leading.com",
            "trailing-.com",
            "company..com",
        ]
        for bad_target in invalid_targets:
            with self.subTest(target_domain=bad_target):
                with self.assertRaises(ValueError):
                    AppConfig(
                        target_domain=bad_target,
                        authorized_domains=("company.com",),
                    )

        # Always-blocked hostnames and IPs rejected as target_domain even with local lab enabled
        blocked_targets = [
            "metadata.google.internal",
            "sub.metadata.google.internal",
            "metadata",
            "instance-data",
            "169.254.169.254",
            "169.254.170.2",
            "fd00:ec2::254",
            "100.100.100.200",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
        ]
        for blocked in blocked_targets:
            with self.subTest(blocked_target=blocked):
                with self.assertRaises(ValueError):
                    AppConfig(
                        target_domain=blocked,
                        authorized_domains=("google.internal", "company.com"),
                        allow_local_lab=True,
                    )

    def test_local_lab_and_always_blocked_isolation(self):
        # Private/loopback IP in authorized_ips cannot bypass allow_local_lab=False
        cfg_no_lab = AppConfig(authorized_ips=("127.0.0.1", "10.0.0.5"))
        self.assertFalse(cfg_no_lab.is_authorized("127.0.0.1"))
        self.assertFalse(cfg_no_lab.is_authorized("10.0.0.5"))

        # Loopback IP in local_lab_allowed_hosts still requires network coverage in local_lab_allowed_networks
        cfg_custom_net = AppConfig(
            allow_local_lab=True,
            local_lab_allowed_networks=("192.168.50.0/24",),
        )
        self.assertFalse(cfg_custom_net.is_authorized("127.0.0.1"))
        self.assertTrue(cfg_custom_net.is_authorized("192.168.50.25"))

        # Always-blocked IPs/CIDRs and hosts cannot appear in any allowlist
        with self.assertRaises(ValueError):
            AppConfig(authorized_ips=("100.100.100.0/24",))
        with self.assertRaises(ValueError):
            AppConfig(
                allow_local_lab=True,
                local_lab_allowed_networks=("169.254.0.0/16",),
            )
        with self.assertRaises(ValueError):
            AppConfig(
                allow_local_lab=True,
                local_lab_allowed_hosts=("metadata.google.internal",),
            )
        with self.assertRaises(ValueError):
            AppConfig(
                allow_local_lab=True,
                local_lab_allowed_hosts=("169.254.169.254",),
            )
        with self.assertRaises(ValueError):
            AppConfig(authorized_ips=("::ffff:169.254.0.0/112",))

    def test_strict_type_validation_in_from_dict_and_constructor(self):
        # Invalid authorized_domains types (must not coerce str/dict/bytes/etc. to tuple)
        for bad_domains in ("example.com", b"example.com", {"example.com": 1}, 123, [123], ["invalid value"], [""]):
            with self.subTest(bad_domains=bad_domains):
                with self.assertRaises(ValueError):
                    AppConfig(authorized_domains=bad_domains)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    AppConfig.from_dict({"authorized_domains": bad_domains})

        # Invalid authorized_ips types
        for bad_ips in ("198.51.100.1", b"198.51.100.1", {"198.51.100.1": True}, 123, ["not-an-ip"], [""]):
            with self.subTest(bad_ips=bad_ips):
                with self.assertRaises(ValueError):
                    AppConfig(authorized_ips=bad_ips)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    AppConfig.from_dict({"authorized_ips": bad_ips})

        # Invalid boolean fields (integers and strings must be rejected)
        for bool_field in ("allow_local_lab", "follow_redirects", "allow_custom_user_agent","enable_crtsh","enable_wayback"):
            for bad_bool in (1, 0, "true", "false", [], None):
                with self.subTest(field=bool_field, bad_bool=bad_bool):
                    with self.assertRaises(ValueError):
                        AppConfig(**{bool_field: bad_bool})  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        AppConfig.from_dict({bool_field: bad_bool})

        # Booleans supplied as numeric timeouts/sizes/redirects must be rejected
        numeric_fields = (
            "http_timeout",
            "max_response_body_bytes",
            "max_redirects",
            "subfinder_timeout",
            "external_source_timeout",
            "external_source_max_bytes",
        )
        for num_field in numeric_fields:
            for bad_bool in (True, False):
                with self.subTest(field=num_field, bad_bool=bad_bool):
                    with self.assertRaises(ValueError):
                        AppConfig(**{num_field: bad_bool})  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        AppConfig.from_dict({num_field: bad_bool})

        # Null is rejected for non-optional keys, accepted only for optional keys
        for non_nullable in ("authorized_domains", "authorized_ips", "http_timeout", "assets_output", "user_agent", "log_level"):
            with self.subTest(non_nullable=non_nullable):
                with self.assertRaises(ValueError):
                    AppConfig.from_dict({non_nullable: None})

        cfg_nulls = AppConfig.from_dict({
            "target_domain": None,
            "subfinder_path": None,
            "nmap_path": None,
        })
        self.assertIsNone(cfg_nulls.target_domain)
        self.assertIsNone(cfg_nulls.subfinder_path)
        self.assertIsNone(cfg_nulls.nmap_path)

    def test_scalar_and_policy_settings_validation(self):
        # Invalid timeout values
        for bad_timeout in (0, -1, 121, 3.5, "3"):
            with self.subTest(http_timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    AppConfig(http_timeout=bad_timeout)  # type: ignore[arg-type]
            with self.subTest(external_source_timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    AppConfig(external_source_timeout=bad_timeout)  # type: ignore[arg-type]

        for bad_subfinder_timeout in (0, -10, 1.5, "60"):
            with self.subTest(subfinder_timeout=bad_subfinder_timeout):
                with self.assertRaises(ValueError):
                    AppConfig(subfinder_timeout=bad_subfinder_timeout)  # type: ignore[arg-type]

        # Invalid max_response_body_bytes and external_source_max_bytes
        for bad_bytes in (0, -100, 10.5, "1024"):
            with self.subTest(max_response_body_bytes=bad_bytes):
                with self.assertRaises(ValueError):
                    AppConfig(max_response_body_bytes=bad_bytes)  # type: ignore[arg-type]
            with self.subTest(external_source_max_bytes=bad_bytes):
                with self.assertRaises(ValueError):
                    AppConfig(external_source_max_bytes=bad_bytes)  # type: ignore[arg-type]

        # Invalid redirect configuration
        for bad_redirs in (-1, MAX_REDIRECTS_UPPER_BOUND + 1, "3", 1.5, True):
            with self.subTest(max_redirects=bad_redirs):
                with self.assertRaises(ValueError):
                    AppConfig(max_redirects=bad_redirs)  # type: ignore[arg-type]

        # follow_redirects=True with max_redirects=0 remains valid
        cfg_zero_redir = AppConfig(follow_redirects=True, max_redirects=0)
        self.assertTrue(cfg_zero_redir.follow_redirects)
        self.assertEqual(cfg_zero_redir.max_redirects, 0)

        # Invalid output paths and tool paths
        for path_field in (
            "assets_output", "findings_output", "correlations_output",
            "report_output", "html_report_output",
        ):
            for bad_path in ("", "   ", 123, None, "out\x00.json", "data/assets/", ".", ".."):
                with self.subTest(path_field=path_field, bad_path=bad_path):
                    with self.assertRaises(ValueError):
                        AppConfig(**{path_field: bad_path})  # type: ignore[arg-type]

        for tool_field in ("subfinder_path", "nmap_path"):
            for bad_tool in ("", "   ", 123, "bin\x00name", "tools/", "."):
                with self.subTest(tool_field=tool_field, bad_tool=bad_tool):
                    with self.assertRaises(ValueError):
                        AppConfig(**{tool_field: bad_tool})  # type: ignore[arg-type]

        # Invalid user_agent, log_level, permitted_schemes, permitted_http_methods
        for bad_ua in ("", "   ", 123, "Agent\r\nX-Inject: 1", "Agent\x00"):
            with self.assertRaises(ValueError):
                AppConfig(user_agent=bad_ua)  # type: ignore[arg-type]

        for bad_level in ("", "VERBOSE", "TRACE", 10):
            with self.assertRaises(ValueError):
                AppConfig(log_level=bad_level)  # type: ignore[arg-type]

        for bad_schemes in ((), "https", ["ftp"], ["file"]):
            with self.assertRaises(ValueError):
                AppConfig(permitted_schemes=bad_schemes)  # type: ignore[arg-type]

        for bad_methods in ((), "GET", ["POST"], ["DELETE"], ["TRACE"]):
            with self.assertRaises(ValueError):
                AppConfig(permitted_http_methods=bad_methods)  # type: ignore[arg-type]

    def test_unknown_configuration_keys_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            AppConfig.from_dict({
                "authorized_domains": ["example.com"],
                "authorized_domain": ["typo.com"],
                "extra_option": True,
            })
        msg = str(ctx.exception)
        self.assertIn("Unknown configuration key", msg)
        self.assertIn("authorized_domain", msg)
        self.assertIn("extra_option", msg)

    def test_json_file_loading_with_tempdir_valid_and_invalid_types(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            self.assertTrue(AppConfig().enable_crtsh)
            self.assertTrue(AppConfig().enable_wayback)
            # Valid full config round-trip
            valid_path = os.path.join(tmpdir, "valid_config.json")
            valid_payload = {
                "target_domain": "api.example.com",
                "authorized_domains": ["example.com"],
                "authorized_ips": ["198.51.100.5"],
                "allow_local_lab": False,
                "http_timeout": 10,
                "max_response_body_bytes": 4096,
                "follow_redirects": False,
                "max_redirects": 2,
                "permitted_schemes": ["https"],
                "permitted_http_methods": ["GET", "HEAD"],
                "user_agent": "ChainRecon-Test/1.0",
                "allow_custom_user_agent": False,
                "subfinder_path": "/usr/local/bin/subfinder",
                "subfinder_timeout": 45,
                "nmap_path": None,
                "external_source_timeout": 20,
                "external_source_max_bytes": 1048576,
                "assets_output": "out/assets.json",
                "findings_output": "out/findings.json",
                "correlations_output": "out/correlations.json",
                "report_output": "out/report.json",
                "html_report_output": "out/report.html",
                "log_level": "debug",
                "enable_crtsh": False,
                "enable_wayback": True,
            }
            with open(valid_path, "w", encoding="utf-8") as f:
                json.dump(valid_payload, f)

            cfg = Config.from_file(valid_path)
            self.assertEqual(cfg.target_domain, "api.example.com")
            self.assertEqual(cfg.permitted_schemes, ("https",))
            self.assertEqual(cfg.permitted_http_methods, ("GET", "HEAD"))
            self.assertEqual(cfg.log_level, "DEBUG")
            self.assertEqual(Config.from_dict(cfg.to_dict()), cfg)

            # Invalid field types in JSON file (e.g. string for authorized_domains, bool for timeout)
            invalid_types_path = os.path.join(tmpdir, "invalid_types.json")
            with open(invalid_types_path, "w", encoding="utf-8") as f:
                json.dump({"authorized_domains": "example.com"}, f)
            with self.assertRaises(ValueError):
                Config.from_file(invalid_types_path)

            bool_timeout_path = os.path.join(tmpdir, "bool_timeout.json")
            with open(bool_timeout_path, "w", encoding="utf-8") as f:
                json.dump({"http_timeout": True}, f)
            with self.assertRaises(ValueError):
                Config.from_file(bool_timeout_path)

            # Unknown key in JSON file
            unknown_key_path = os.path.join(tmpdir, "unknown_key.json")
            with open(unknown_key_path, "w", encoding="utf-8") as f:
                json.dump({"allow_local_lab_mode": True}, f)
            with self.assertRaises(ValueError):
                Config.from_file(unknown_key_path)

            # Non-object JSON root
            non_dict_path = os.path.join(tmpdir, "list_root.json")
            with open(non_dict_path, "w", encoding="utf-8") as f:
                json.dump(["example.com"], f)
            with self.assertRaises(ValueError):
                Config.from_file(non_dict_path)

    def test_revalidation_and_rollback_after_mutation(self):
        cfg = AppConfig(
            target_domain="app.company.com",
            authorized_domains=("company.com",),
        )

        # Invalid mutation raises immediately and rolls back to prior valid value
        with self.assertRaises(ValueError):
            cfg.authorized_domains = ("invalid value",)
        self.assertEqual(cfg.authorized_domains, ("company.com",))

        with self.assertRaises(ValueError):
            cfg.http_timeout = -5
        self.assertEqual(cfg.http_timeout, HTTP_TIMEOUT)

        # Mutating scope so target_domain is no longer authorized is rejected and rolled back
        with self.assertRaises(ValueError):
            cfg.authorized_domains = ("other.com",)
        self.assertEqual(cfg.authorized_domains, ("company.com",))

        # Unknown attribute assignment is rejected
        with self.assertRaises(AttributeError):
            cfg.nonexistent_setting = "value"  # type: ignore[attr-defined]

        # Valid mutation succeeds and normalizes
        cfg.authorized_domains = ["company.com", "partner.org"]
        self.assertEqual(cfg.authorized_domains, ("company.com", "partner.org"))
        self.assertTrue(cfg.is_authorized("api.partner.org"))

        # Even if __setattr__ is bypassed via object.__setattr__, security checks revalidate
        scope = ScopeManager(cfg)
        object.__setattr__(cfg, "authorized_domains", ("invalid value",))
        with self.assertRaises(ValueError):
            cfg.is_authorized("company.com")
        with self.assertRaises(ValueError):
            cfg.to_dict()
        with self.assertRaises(ValueError):
            scope.is_in_scope("company.com")
        with self.assertRaises(ValueError):
            scope.is_subdomain_in_scope("app.company.com", "company.com")
        with self.assertRaises(ValueError):
            scope.is_ip_permitted("93.184.216.34")

        # Interdependent scope changes succeed cleanly by constructing a new validated AppConfig
        replaced_cfg = AppConfig(
            target_domain="app.other.com",
            authorized_domains=("other.com",),
        )
        self.assertEqual(replaced_cfg.target_domain, "app.other.com")
        self.assertTrue(replaced_cfg.is_authorized("app.other.com"))

    def test_authorization_vs_destination_safety_policy_distinction(self):
        # TEST-NET documentation address can be explicitly authorized in scope
        # while ScopeManager.is_ip_permitted() still rejects it as non-global.
        cfg = AppConfig(authorized_ips=("198.51.100.1", "203.0.113.0/24"))
        scope = ScopeManager(cfg)

        self.assertTrue(cfg.is_authorized("198.51.100.1"))
        self.assertTrue(cfg.is_authorized("203.0.113.42"))
        self.assertFalse(scope.is_ip_permitted("198.51.100.1"))
        self.assertFalse(scope.is_ip_permitted("203.0.113.42"))

        # Globally routable IP is permitted for network destination safety
        self.assertTrue(scope.is_ip_permitted("93.184.216.34"))

    def test_ipv4_mapped_ipv6_regression(self):
        # Explicitly verify embedded IPv4 addresses via ipaddress
        mapped_public = ipaddress.ip_address("::ffff:93.184.216.34")
        self.assertEqual(mapped_public.ipv4_mapped, ipaddress.IPv4Address("93.184.216.34"))

        mapped_loopback = ipaddress.ip_address("::ffff:127.0.0.1")
        self.assertEqual(mapped_loopback.ipv4_mapped, ipaddress.IPv4Address("127.0.0.1"))

        # Authorized IPv4 address is accepted; IPv4-mapped form follows explicit policy
        cfg_v4 = AppConfig(authorized_ips=("93.184.216.34",))
        self.assertTrue(cfg_v4.is_authorized("93.184.216.34"))
        self.assertFalse(cfg_v4.is_authorized(str(mapped_public)))

        cfg_mapped = AppConfig(authorized_ips=(str(mapped_public),))
        self.assertTrue(cfg_mapped.is_authorized(str(mapped_public)))

        # Mapped loopback requires allow_local_lab=True and local_lab_allowed_networks coverage
        cfg_no_lab = AppConfig(authorized_ips=(str(mapped_loopback),))
        self.assertFalse(cfg_no_lab.is_authorized(str(mapped_loopback)))
        self.assertFalse(ScopeManager(cfg_no_lab).is_ip_permitted(str(mapped_loopback)))

        cfg_lab = AppConfig(allow_local_lab=True)
        self.assertTrue(cfg_lab.is_authorized(str(mapped_loopback)))
        self.assertTrue(ScopeManager(cfg_lab).is_ip_permitted(str(mapped_loopback)))

        # Mapped metadata and link-local addresses remain unconditionally blocked
        blocked_mapped_cases = [
            ("::ffff:169.254.169.254", ipaddress.IPv4Address("169.254.169.254")),
            ("::ffff:100.100.100.200", ipaddress.IPv4Address("100.100.100.200")),
            ("::ffff:169.254.1.1", ipaddress.IPv4Address("169.254.1.1")),
        ]
        for addr_str, expected_v4 in blocked_mapped_cases:
            with self.subTest(mapped_addr=addr_str):
                ip_obj = ipaddress.ip_address(addr_str)
                self.assertEqual(ip_obj.ipv4_mapped, expected_v4)
                self.assertFalse(cfg_lab.is_authorized(addr_str))
                self.assertFalse(ScopeManager(cfg_lab).is_ip_permitted(addr_str))
                with self.assertRaises(ValueError):
                    AppConfig(authorized_ips=(addr_str,))
                with self.assertRaises(ValueError):
                    AppConfig(target_domain=addr_str, allow_local_lab=True)

    def test_sixtofour_ipv6_transition_regression(self):
        def make_6to4(v4_str: str) -> ipaddress.IPv6Address:
            v4_int = int(ipaddress.IPv4Address(v4_str))
            return ipaddress.IPv6Address((0x2002 << 112) | (v4_int << 80))

        # Blocked embedded IPv4 addresses in 6to4 must be unconditionally rejected
        blocked_v4_targets = ["169.254.169.254", "100.100.100.200", "169.254.1.1", "0.0.0.1"]
        cfg_lab = AppConfig(allow_local_lab=True)
        for v4_str in blocked_v4_targets:
            addr_6to4 = make_6to4(v4_str)
            with self.subTest(embedded_v4=v4_str, addr_6to4=str(addr_6to4)):
                self.assertEqual(addr_6to4.sixtofour, ipaddress.IPv4Address(v4_str))
                self.assertFalse(cfg_lab.is_authorized(str(addr_6to4)))
                self.assertFalse(ScopeManager(cfg_lab).is_ip_permitted(str(addr_6to4)))
                with self.assertRaises(ValueError):
                    AppConfig(authorized_ips=(str(addr_6to4),))
                with self.assertRaises(ValueError):
                    AppConfig(target_domain=str(addr_6to4), allow_local_lab=True)

        # Valid non-blocked 6to4 transition address follows explicit authorization policy
        valid_6to4 = make_6to4("93.184.216.34")
        self.assertEqual(valid_6to4.sixtofour, ipaddress.IPv4Address("93.184.216.34"))

        cfg_default = AppConfig()
        self.assertFalse(cfg_default.is_authorized(str(valid_6to4)))

        cfg_only_v4 = AppConfig(authorized_ips=("93.184.216.34",))
        self.assertFalse(cfg_only_v4.is_authorized(str(valid_6to4)))

        cfg_explicit_6to4 = AppConfig(authorized_ips=(str(valid_6to4),))
        self.assertTrue(cfg_explicit_6to4.is_authorized(str(valid_6to4)))
        # Non-global transition prefix still requires explicit lab coverage for destination safety
        self.assertFalse(ScopeManager(cfg_explicit_6to4).is_ip_permitted(str(valid_6to4)))

    def test_teredo_ipv6_transition_regression(self):
        def make_teredo(server_v4: str, client_v4: str, port: int = 443) -> ipaddress.IPv6Address:
            srv_int = int(ipaddress.IPv4Address(server_v4))
            cli_int = int(ipaddress.IPv4Address(client_v4)) ^ 0xFFFFFFFF
            obf_port = port ^ 0xFFFF
            raw_int = (
                (0x20010000 << 96)
                | (srv_int << 64)
                | (0x0000 << 48)
                | (obf_port << 32)
                | cli_int
            )
            return ipaddress.IPv6Address(raw_int)

        cfg_lab = AppConfig(allow_local_lab=True)

        # Teredo embedding a blocked IPv4 client address must be rejected
        for blocked_client in ("169.254.169.254", "100.100.100.200", "169.254.1.1"):
            teredo_blocked = make_teredo("65.54.227.120", blocked_client)
            with self.subTest(blocked_client=blocked_client, teredo=str(teredo_blocked)):
                self.assertEqual(
                    teredo_blocked.teredo,
                    (ipaddress.IPv4Address("65.54.227.120"), ipaddress.IPv4Address(blocked_client)),
                )
                self.assertFalse(cfg_lab.is_authorized(str(teredo_blocked)))
                self.assertFalse(ScopeManager(cfg_lab).is_ip_permitted(str(teredo_blocked)))
                with self.assertRaises(ValueError):
                    AppConfig(authorized_ips=(str(teredo_blocked),))
                with self.assertRaises(ValueError):
                    AppConfig(target_domain=str(teredo_blocked), allow_local_lab=True)

        # Non-blocked Teredo address follows configured authorization policy
        teredo_valid = make_teredo("65.54.227.120", "93.184.216.34")
        self.assertEqual(
            teredo_valid.teredo,
            (ipaddress.IPv4Address("65.54.227.120"), ipaddress.IPv4Address("93.184.216.34")),
        )
        self.assertFalse(AppConfig().is_authorized(str(teredo_valid)))

        cfg_teredo = AppConfig(authorized_ips=(str(teredo_valid),))
        self.assertTrue(cfg_teredo.is_authorized(str(teredo_valid)))
        self.assertFalse(ScopeManager(cfg_teredo).is_ip_permitted(str(teredo_valid)))
    def test_nat64_ipv6_transition_regression(self):
        nat64_loopback = "64:ff9b::7f00:1"
        nat64_public = "64:ff9b::5db8:d822"

        cfg_lab = AppConfig(allow_local_lab=True)
        cfg_default = AppConfig()

        # NAT64 loopback requires explicit local-lab permission.
        self.assertFalse(cfg_default.is_authorized(nat64_loopback))
        self.assertFalse(
            ScopeManager(cfg_default).is_ip_permitted(nat64_loopback)
        )

        self.assertTrue(cfg_lab.is_authorized(nat64_loopback))
        self.assertTrue(
            ScopeManager(cfg_lab).is_ip_permitted(nat64_loopback)
        )

        # A different local-lab network must not permit embedded loopback.
        cfg_wrong_network = AppConfig(
            allow_local_lab=True,
            local_lab_allowed_networks=("192.0.2.0/24",),
        )
        self.assertFalse(cfg_wrong_network.is_authorized(nat64_loopback))
        self.assertFalse(
            ScopeManager(cfg_wrong_network).is_ip_permitted(nat64_loopback)
        )

        # Public NAT64 destinations still require explicit authorization.
        self.assertFalse(cfg_default.is_authorized(nat64_public))

        cfg_public = AppConfig(authorized_ips=(nat64_public,))
        self.assertTrue(cfg_public.is_authorized(nat64_public))
        self.assertTrue(
            ScopeManager(cfg_public).is_ip_permitted(nat64_public)
        )

        # Embedded metadata and link-local addresses remain unconditionally blocked.
        for embedded in (
            "169.254.169.254",
            "100.100.100.200",
            "169.254.1.1",
            "0.0.0.1",
        ):
            ip = int(ipaddress.IPv4Address(embedded))
            addr = str(
                ipaddress.IPv6Address(
                    int(ipaddress.IPv6Address("64:ff9b::")) | ip
                )
            )

            with self.subTest(embedded=embedded):
                self.assertFalse(cfg_lab.is_authorized(addr))
                self.assertFalse(
                    ScopeManager(cfg_lab).is_ip_permitted(addr)
                )

                with self.assertRaises(ValueError):
                    AppConfig(authorized_ips=(addr,))

    def test_cidr_blocked_ip_and_mapped_overlap_regression(self):
        blocked_cidrs = [
            "100.100.100.0/24",        # Contains ALWAYS_BLOCKED_IPS entry 100.100.100.200
            "169.254.0.0/16",          # Link-local / IMDS
            "::ffff:169.254.0.0/112",  # IPv4-mapped link-local / IMDS
            "::ffff:100.100.100.200/128",
            "64:ff9b::a9fe:0/112",
            "64:ff9b::6464:64c8/128",
            "2002:a9fe::/32",          # 6to4 link-local / IMDS
            "2002:6464:64c8::/48",     # 6to4 Alibaba metadata
        ]
        for bad_cidr in blocked_cidrs:
            with self.subTest(bad_cidr=bad_cidr):
                with self.assertRaises(ValueError):
                    AppConfig(authorized_ips=(bad_cidr,))
                with self.assertRaises(ValueError):
                    AppConfig(allow_local_lab=True, local_lab_allowed_networks=(bad_cidr,))

    def test_local_lab_loopback_rfc1918_and_ula_enforcement(self):
        local_cases = [
            ("127.0.0.1", "127.0.0.0/8"),
            ("::1", "::1/128"),
            ("10.0.0.1", "10.0.0.0/8"),
            ("172.16.0.1", "172.16.0.0/12"),
            ("192.168.1.1", "192.168.0.0/16"),
            ("fd12:3456:789a::1", "fd12:3456:789a::/48"),
        ]
        for addr, net in local_cases:
            with self.subTest(addr=addr, net=net):
                # Disabled local-lab mode rejects even if listed in authorized_ips
                cfg_disabled = AppConfig(authorized_ips=(addr,), allow_local_lab=False)
                self.assertFalse(cfg_disabled.is_authorized(addr))
                self.assertFalse(ScopeManager(cfg_disabled).is_ip_permitted(addr))

                # Enabled local-lab mode without matching network still rejects
                cfg_wrong_net = AppConfig(
                    authorized_ips=(addr,),
                    allow_local_lab=True,
                    local_lab_allowed_networks=("192.0.2.0/24",),
                )
                self.assertFalse(cfg_wrong_net.is_authorized(addr))
                self.assertFalse(ScopeManager(cfg_wrong_net).is_ip_permitted(addr))

                # Enabled local-lab mode WITH matching network permits both authorization and destination safety
                cfg_allowed = AppConfig(
                    target_domain=addr,
                    allow_local_lab=True,
                    local_lab_allowed_networks=(net,),
                )
                self.assertTrue(cfg_allowed.is_authorized(addr))
                self.assertTrue(ScopeManager(cfg_allowed).is_ip_permitted(addr))

        # Enabling local-lab mode never overrides ALWAYS_BLOCKED destinations
        cfg_lab = AppConfig(allow_local_lab=True)
        for blocked_ip in ALWAYS_BLOCKED_IPS:
            self.assertFalse(cfg_lab.is_authorized(blocked_ip))
            self.assertFalse(ScopeManager(cfg_lab).is_ip_permitted(blocked_ip))
        for blocked_host in ALWAYS_BLOCKED_HOSTS:
            self.assertFalse(cfg_lab.is_authorized(blocked_host))

    def test_teredo_cidr_blocked_overlap_regression(self):
        def make_teredo(
            server_v4: str,
            client_v4: str,
            port: int = 443,
            flags: int = 0x8000,
        ) -> ipaddress.IPv6Address:
            srv_int = int(ipaddress.IPv4Address(server_v4))
            cli_int = int(ipaddress.IPv4Address(client_v4)) ^ 0xFFFFFFFF
            obf_port = port ^ 0xFFFF
            raw_int = (
                (0x20010000 << 96)
                | (srv_int << 64)
                | (flags << 48)
                | (obf_port << 32)
                | cli_int
            )
            return ipaddress.IPv6Address(raw_int)

        def assert_cidr_rejected(cidr_str: str) -> None:
            with self.assertRaises(ValueError):
                AppConfig(authorized_ips=(cidr_str,))
            with self.assertRaises(ValueError):
                AppConfig(allow_local_lab=True, local_lab_allowed_networks=(cidr_str,))

        # Test 1: Broad Teredo prefix (2001::/32) and supernet (2000::/15) must be rejected
        for broad_cidr in ("2001::/32", "2000::/15"):
            with self.subTest(case="broad_prefix", cidr=broad_cidr):
                assert_cidr_rejected(broad_cidr)

        # Test 2: Blocked Teredo server IPv4 address (uncomplemented bits 95..64)
        for blocked_srv, prefixlen in (
            ("169.254.169.254", 48),   # /48 -> server 169.254.0.0/16
            ("169.254.169.254", 64),   # /64 -> server 169.254.169.254/32
            ("100.100.100.200", 64),   # /64 -> server 100.100.100.200/32
            ("100.100.100.200", 56),   # /56 -> server 100.100.100.0/24
            ("169.254.1.1", 128),      # /128 -> exact host with blocked server
        ):
            addr = make_teredo(blocked_srv, "93.184.216.34")
            self.assertEqual(addr.teredo[0], ipaddress.IPv4Address(blocked_srv))
            self.assertEqual(addr.teredo[1], ipaddress.IPv4Address("93.184.216.34"))
            cidr = str(ipaddress.IPv6Network(f"{addr}/{prefixlen}", strict=False))
            with self.subTest(case="blocked_server", server=blocked_srv, cidr=cidr):
                assert_cidr_rejected(cidr)

        # Test 3: Blocked Teredo client IPv4 address (complemented bits 31..0)
        for blocked_cli, prefixlen in (
            ("169.254.169.254", 112),  # /112 -> decoded client 169.254.0.0/16
            ("169.254.169.254", 128),  # /128 -> decoded client 169.254.169.254/32
            ("100.100.100.200", 120),  # /120 -> decoded client 100.100.100.0/24
            ("100.100.100.200", 128),  # /128 -> decoded client 100.100.100.200/32
            ("169.254.1.1", 112),      # /112 -> decoded client 169.254.0.0/16
        ):
            addr = make_teredo("65.54.227.120", blocked_cli)
            self.assertEqual(addr.teredo[0], ipaddress.IPv4Address("65.54.227.120"))
            self.assertEqual(addr.teredo[1], ipaddress.IPv4Address(blocked_cli))
            cidr = str(ipaddress.IPv6Network(f"{addr}/{prefixlen}", strict=False))
            with self.subTest(case="blocked_client", client=blocked_cli, cidr=cidr):
                assert_cidr_rejected(cidr)

        # Test 4: Narrow non-blocked Teredo CIDRs are allowed in authorized_ips
        # while ScopeManager.is_ip_permitted() continues rejecting non-global destination safety
        valid_teredo = make_teredo("65.54.227.120", "93.184.216.34")
        self.assertEqual(
            valid_teredo.teredo,
            (ipaddress.IPv4Address("65.54.227.120"), ipaddress.IPv4Address("93.184.216.34")),
        )
        for prefixlen in (104, 120, 128):
            valid_cidr = str(ipaddress.IPv6Network(f"{valid_teredo}/{prefixlen}", strict=False))
            with self.subTest(case="valid_narrow_teredo", cidr=valid_cidr):
                cfg = AppConfig(authorized_ips=(valid_cidr,))
                self.assertTrue(cfg.is_authorized(str(valid_teredo)))
                self.assertFalse(ScopeManager(cfg).is_ip_permitted(str(valid_teredo)))


        # Test 5: Prefix boundary and field/complement anti-confusion cases
        # 5a. /96 leaves all 32 client bits variable -> spans 0.0.0.0/0 -> must be rejected
        cidr_96 = str(ipaddress.IPv6Network(f"{valid_teredo}/96", strict=False))
        with self.subTest(case="boundary_96", cidr=cidr_96):
            assert_cidr_rejected(cidr_96)

        # 5b. /97 fixes only 1 encoded client bit -> spans 0.0.0.0/1 or 128.0.0.0/1 -> both contain blocked ranges
        cidr_97_low = str(ipaddress.IPv6Network(f"{make_teredo('65.54.227.120', '93.184.216.34')}/97", strict=False))
        cidr_97_high = str(ipaddress.IPv6Network(f"{make_teredo('65.54.227.120', '203.0.113.1')}/97", strict=False))
        for cidr_97 in (cidr_97_low, cidr_97_high):
            with self.subTest(case="boundary_97", cidr=cidr_97):
                assert_cidr_rejected(cidr_97)

        # 5c. Client complement anti-confusion:
        # 100.100.100.200 (0x646464c8) complements to 155.155.155.55 (0x9b9b9b37).
        # An uncomplemented client IP 155.155.155.55 has raw bits 0x646464c8 and is NOT blocked.
        non_blocked_complement_pair = make_teredo("65.54.227.120", "155.155.155.55")
        self.assertEqual(
            non_blocked_complement_pair.teredo[1],
            ipaddress.IPv4Address("155.155.155.55"),
        )
        cidr_non_blocked_120 = str(ipaddress.IPv6Network(f"{non_blocked_complement_pair}/120", strict=False))
        with self.subTest(case="client_complement_not_confused", cidr=cidr_non_blocked_120):
            cfg_comp = AppConfig(authorized_ips=(cidr_non_blocked_120,))
            self.assertTrue(cfg_comp.is_authorized(str(non_blocked_complement_pair)))

        # 5d. Server vs. client field anti-confusion:
        # Server 155.155.155.55 (~100.100.100.200) is NOT blocked because server is uncomplemented.
        non_blocked_srv_teredo = make_teredo("155.155.155.55", "93.184.216.34")
        self.assertEqual(
            non_blocked_srv_teredo.teredo[0],
            ipaddress.IPv4Address("155.155.155.55"),
        )
        cidr_srv_120 = str(ipaddress.IPv6Network(f"{non_blocked_srv_teredo}/120", strict=False))
        with self.subTest(case="server_not_treated_as_complemented", cidr=cidr_srv_120):
            cfg_srv = AppConfig(authorized_ips=(cidr_srv_120,))
            self.assertTrue(cfg_srv.is_authorized(str(non_blocked_srv_teredo)))

    def test_cgnat_destination_safety_and_mapped_regression(self):
        cgnat_net = ipaddress.IPv4Network("100.64.0.0/10")
        cgnat_low = "100.64.0.1"
        cgnat_high = "100.127.255.254"
        cgnat_metadata = "100.100.100.200"

        for addr in (cgnat_low, cgnat_high, cgnat_metadata):
            self.assertIn(ipaddress.IPv4Address(addr), cgnat_net)

        # A. CGNAT addresses without local-lab mode (even if explicitly listed in authorized_ips)
        scope_default = ScopeManager(AppConfig())
        cfg_auth_only = AppConfig(authorized_ips=(cgnat_low, cgnat_high))
        scope_auth_only = ScopeManager(cfg_auth_only)

        for addr in (cgnat_low, cgnat_high, cgnat_metadata):
            with self.subTest(case="no_local_lab", addr=addr):
                self.assertFalse(scope_default.is_ip_permitted(addr))
                self.assertFalse(scope_auth_only.is_ip_permitted(addr))
                self.assertFalse(cfg_auth_only.is_authorized(addr))

        with self.assertRaises(ValueError):
            AppConfig(target_domain=cgnat_low, authorized_ips=(cgnat_low,))

        # B. CGNAT addresses with local-lab mode enabled
        # Default local_lab_allowed_networks (127.0.0.0/8, ::1/128) does NOT permit CGNAT
        cfg_lab_default = AppConfig(allow_local_lab=True)
        scope_lab_default = ScopeManager(cfg_lab_default)
        for addr in (cgnat_low, cgnat_high, cgnat_metadata):
            with self.subTest(case="lab_default_nets", addr=addr):
                self.assertFalse(scope_lab_default.is_ip_permitted(addr))
                self.assertFalse(cfg_lab_default.is_authorized(addr))

        # Broad 100.64.0.0/10 contains ALWAYS_BLOCKED_IPS entry 100.100.100.200 -> rejected
        with self.assertRaises(ValueError):
            AppConfig(allow_local_lab=True, local_lab_allowed_networks=("100.64.0.0/10",))

        # Narrow non-blocked CGNAT sub-CIDR permits only covered non-blocked addresses
        cfg_lab_cgnat = AppConfig(
            allow_local_lab=True,
            local_lab_allowed_networks=("100.64.0.0/24",),
        )
        scope_lab_cgnat = ScopeManager(cfg_lab_cgnat)
        self.assertTrue(scope_lab_cgnat.is_ip_permitted(cgnat_low))
        self.assertTrue(cfg_lab_cgnat.is_authorized(cgnat_low))
        self.assertFalse(scope_lab_cgnat.is_ip_permitted(cgnat_high))
        self.assertFalse(cfg_lab_cgnat.is_authorized(cgnat_high))
        self.assertFalse(scope_lab_cgnat.is_ip_permitted(cgnat_metadata))
        self.assertFalse(cfg_lab_cgnat.is_authorized(cgnat_metadata))

        # C. IPv4-mapped IPv6 CGNAT regression
        mapped_low = "::ffff:100.64.0.1"
        mapped_high = "::ffff:100.127.255.254"
        mapped_metadata = "::ffff:100.100.100.200"

        for mapped_str, raw_v4 in (
            (mapped_low, cgnat_low),
            (mapped_high, cgnat_high),
            (mapped_metadata, cgnat_metadata),
        ):
            ip_obj = ipaddress.ip_address(mapped_str)
            self.assertEqual(ip_obj.ipv4_mapped, ipaddress.IPv4Address(raw_v4))
            with self.subTest(case="mapped_cgnat_blocked_without_lab_net", mapped=mapped_str):
                self.assertFalse(scope_default.is_ip_permitted(mapped_str))
                self.assertFalse(scope_lab_default.is_ip_permitted(mapped_str))

        cfg_mapped_auth = AppConfig(authorized_ips=(mapped_low, mapped_high))
        self.assertFalse(cfg_mapped_auth.is_authorized(mapped_low))
        self.assertFalse(ScopeManager(cfg_mapped_auth).is_ip_permitted(mapped_low))

        # Explicit non-blocked CGNAT lab network allows mapped_low, still rejects mapped_high & mapped_metadata
        self.assertTrue(scope_lab_cgnat.is_ip_permitted(mapped_low))
        self.assertTrue(cfg_lab_cgnat.is_authorized(mapped_low))
        self.assertFalse(scope_lab_cgnat.is_ip_permitted(mapped_high))
        self.assertFalse(scope_lab_cgnat.is_ip_permitted(mapped_metadata))
        self.assertFalse(cfg_lab_cgnat.is_authorized(mapped_metadata))

        # D. Globally routable IPv4 and IPv6 addresses remain permitted
        self.assertTrue(scope_default.is_ip_permitted("93.184.216.34"))
        self.assertTrue(scope_default.is_ip_permitted("2606:2800:220:1:248:1893:25c8:1946"))


if __name__ == "__main__":
    unittest.main()
