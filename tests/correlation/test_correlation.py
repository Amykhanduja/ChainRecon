"""
Genuine integration tests for Stage 3 Finding Correlation.

Uses real HTTP servers and Stage 2 checks to produce real findings,
then tests the correlation engine against those findings.
"""

import http.server
import json
import os
import tempfile
import threading
import unittest

from backend.config import AppConfig
from backend.correlation.engine import (
    correlate_findings,
    load_correlation_rules,
    BUILTIN_RULES,
    CorrelationRule,
    Correlation,
    correlation_to_dict,
    check_rule_match,
)
from backend.correlation.output import save_correlations
from backend.scanner.checks.exposed_env import check_exposed_env
from backend.scanner.checks.exposed_git import check_exposed_git
from backend.scanner.scanner import MisconfigurationScanner
from backend.utils.http import scoped_request_policy


class _EnvAndGitExposureHandler(http.server.BaseHTTPRequestHandler):
    """Real local HTTP server exposing both .env and .git for correlation testing."""

    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        if self.path in ("/", "/.env", "/.git/HEAD", "/.git/config"):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Test App</body></html>")
        elif self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"DB_HOST=127.0.0.1\nDB_PASS=secret123\nAPI_KEY=sk_live_abcdef\n")
        elif self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/main\n")
        elif self.path == "/.git/config":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"[core]\nrepositoryformatversion = 0\n")
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")


class _CleanHandler(http.server.BaseHTTPRequestHandler):
    """Real local HTTP server with no exposures."""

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


class TestCorrelationEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.exposure_server = http.server.HTTPServer(("127.0.0.1", 0), _EnvAndGitExposureHandler)
        cls.exposure_port = cls.exposure_server.server_port
        cls.exposure_thread = threading.Thread(
            target=cls.exposure_server.serve_forever, daemon=True
        )
        cls.exposure_thread.start()

        cls.clean_server = http.server.HTTPServer(("127.0.0.1", 0), _CleanHandler)
        cls.clean_port = cls.clean_server.server_port
        cls.clean_thread = threading.Thread(
            target=cls.clean_server.serve_forever, daemon=True
        )
        cls.clean_thread.start()

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.exposure_server, cls.clean_server):
            srv.shutdown()
            srv.server_close()

    def test_builtin_rules_exist(self):
        """Verify built-in rules are properly defined."""
        self.assertGreater(len(BUILTIN_RULES), 0)
        env_git_rule = next((r for r in BUILTIN_RULES if r.rule_id == "ENV_AND_GIT_EXPOSURE"), None)
        self.assertIsNotNone(env_git_rule)
        self.assertEqual(env_git_rule.required_finding_types, ("EXPOSED_ENV", "EXPOSED_GIT"))
        self.assertEqual(env_git_rule.severity, "CRITICAL")
        self.assertEqual(env_git_rule.confidence, "HIGH")
        self.assertEqual(env_git_rule.asset_grouping, "per_asset")

    def test_load_correlation_rules_from_file(self):
        """Test loading rules from JSON file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "test_rules.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                "description": "A test rule",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "title_template": "Test on {asset}",
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": ["EXPOSED_ENV"],
                "min_finding_count": 1,
                "asset_grouping": "per_asset",
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0].rule_id, "TEST_RULE")

    def test_load_correlation_rules_missing_file_fallback(self):
        """Test fallback to built-in rules when file missing."""
        rules = load_correlation_rules("/nonexistent/path/rules.json")
        self.assertEqual(len(rules), len(BUILTIN_RULES))
        self.assertEqual(rules[0].rule_id, "ENV_AND_GIT_EXPOSURE")

    def test_load_correlation_rules_invalid_json_fallback(self):
        """Test fallback to built-in rules when JSON is invalid."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "bad.json")
            with open(rules_path, "w", encoding="utf-8") as f:
                f.write("{invalid json")

            rules = load_correlation_rules(rules_path)
            self.assertEqual(len(rules), len(BUILTIN_RULES))

    def test_correlate_findings_empty_list(self):
        """Test correlation with empty findings list."""
        correlations = correlate_findings([])
        self.assertEqual(correlations, [])

    def test_correlate_findings_env_and_git_exposure_detected(self):
        """Test ENV_AND_GIT_EXPOSURE correlation detected from real Stage 2 checks."""
        with scoped_request_policy(allow_local_lab=True):
            env_findings = check_exposed_env(
                f"127.0.0.1:{self.exposure_port}", {"protocol": "http"}
            )
            git_findings = check_exposed_git(
                f"127.0.0.1:{self.exposure_port}", {"protocol": "http"}
            )

        all_findings = env_findings + git_findings
        self.assertEqual(len(all_findings), 2)
        finding_types = {f.type for f in all_findings}
        self.assertEqual(finding_types, {"EXPOSED_ENV", "EXPOSED_GIT"})

        rules_path = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', '..', 'rules', 'correlation_rules.json'
        ))
        rules = load_correlation_rules(rules_path)
        correlations = correlate_findings(all_findings, rules)
        self.assertEqual(len(correlations), 1)
        corr = correlations[0]
        self.assertEqual(corr.rule_id, "ENV_AND_GIT_EXPOSURE")
        self.assertEqual(corr.severity, "CRITICAL")
        self.assertEqual(corr.confidence, "HIGH")
        # Asset includes port since checks use asset_domain with port
        self.assertTrue(corr.asset.startswith("127.0.0.1:"))
        self.assertEqual(len(corr.finding_ids), 2)
        self.assertIn("path", corr.evidence)
        self.assertIn("status_code", corr.evidence)
        self.assertIn("content_type", corr.evidence)
        self.assertIn("response_indicator", corr.evidence)

    def test_correlate_findings_no_correlation_on_clean_asset(self):
        """Test no correlation when only one exposure type exists."""
        with scoped_request_policy(allow_local_lab=True):
            # Only .env exposed (simulated by not calling git check)
            env_findings = check_exposed_env(
                f"127.0.0.1:{self.exposure_port}", {"protocol": "http"}
            )

        correlations = correlate_findings(env_findings)
        self.assertEqual(len(correlations), 0)

    def test_correlate_findings_clean_asset_no_findings(self):
        """Test no correlation on clean asset with no findings."""
        with scoped_request_policy(allow_local_lab=True):
            env_findings = check_exposed_env(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )
            git_findings = check_exposed_git(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )

        all_findings = env_findings + git_findings
        self.assertEqual(len(all_findings), 0)

        correlations = correlate_findings(all_findings)
        self.assertEqual(len(correlations), 0)

    def test_correlate_findings_multiple_assets(self):
        """Test correlation works per-asset with multiple assets."""
        with scoped_request_policy(allow_local_lab=True):
            # Asset 1: both exposures
            env_findings_1 = check_exposed_env(
                f"127.0.0.1:{self.exposure_port}", {"protocol": "http"}
            )
            git_findings_1 = check_exposed_git(
                f"127.0.0.1:{self.exposure_port}", {"protocol": "http"}
            )
            # Asset 2: clean
            env_findings_2 = check_exposed_env(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )
            git_findings_2 = check_exposed_git(
                f"127.0.0.1:{self.clean_port}", {"protocol": "http"}
            )

        all_findings = env_findings_1 + git_findings_1 + env_findings_2 + git_findings_2
        rules_path = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', '..', 'rules', 'correlation_rules.json'
        ))
        rules = load_correlation_rules(rules_path)
        correlations = correlate_findings(all_findings, rules)

        # Should only correlate on first asset
        self.assertEqual(len(correlations), 1)
        self.assertTrue(correlations[0].asset.startswith("127.0.0.1:"))

    def test_scanner_integration_with_correlation(self):
        """Full integration: scanner produces findings, correlation runs on them."""
        raw_assets = {
            "assets": [
                {
                    "domain": "127.0.0.1",
                    "web": {
                        "available": True,
                        "protocol": "http",
                        "port": self.exposure_port,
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
            findings = scanner.run_scan()

            # Should find both EXPOSED_ENV and EXPOSED_GIT
            finding_types = {f.type for f in findings}
            self.assertIn("EXPOSED_ENV", finding_types)
            self.assertIn("EXPOSED_GIT", finding_types)

            # Run correlation
            rules_path = os.path.abspath(os.path.join(
                os.path.dirname(__file__), '..', '..', 'rules', 'correlation_rules.json'
            ))
            rules = load_correlation_rules(rules_path)
            correlations = correlate_findings(findings, rules)

            self.assertEqual(len(correlations), 1)
            self.assertEqual(correlations[0].rule_id, "ENV_AND_GIT_EXPOSURE")

    def test_builtin_env_and_git_exposure_works(self):
        """Existing built-in ENV_AND_GIT_EXPOSURE correlation still works."""
        # Load built-in rules (by using nonexistent path)
        builtin_rules = load_correlation_rules("/nonexistent/rules.json")
        self.assertEqual(len(builtin_rules), 1)
        self.assertEqual(builtin_rules[0].rule_id, "ENV_AND_GIT_EXPOSURE")

        # Test with real findings from the exposure server
        from backend.scanner.checks.exposed_env import check_exposed_env
        from backend.scanner.checks.exposed_git import check_exposed_git
        from backend.utils.http import scoped_request_policy

        with scoped_request_policy(allow_local_lab=True):
            env_findings = check_exposed_env(
                f"127.0.0.1:{self.exposure_port}", {"protocol": "http"}
            )
            git_findings = check_exposed_git(
                f"127.0.0.1:{self.exposure_port}", {"protocol": "http"}
            )

        all_findings = env_findings + git_findings
        self.assertEqual(len(all_findings), 2)

        correlations = correlate_findings(all_findings, builtin_rules)
        self.assertEqual(len(correlations), 1)
        corr = correlations[0]
        self.assertEqual(corr.rule_id, "ENV_AND_GIT_EXPOSURE")
        self.assertEqual(corr.severity, "CRITICAL")
        self.assertEqual(corr.confidence, "HIGH")
        # Additional assertions: evidence keys match actual Stage 2 findings
        self.assertIn("path", corr.evidence)
        self.assertIn("status_code", corr.evidence)
        self.assertIn("content_type", corr.evidence)
        self.assertIn("response_indicator", corr.evidence)
        # Verify evidence values are correct
        # status_code appears in both findings, so it's a list
        self.assertEqual(corr.evidence["status_code"], [200, 200])
        # response_indicator only in git finding, so it's a single value
        self.assertEqual(corr.evidence["response_indicator"], "ref:")
        # Assert aggregated path values correspond to actual findings
        self.assertIn("/.env", corr.evidence["path"])
        self.assertIn("/.git/HEAD", corr.evidence["path"])
        # Assert content_type corresponds to actual EXPOSED_ENV finding
        self.assertEqual(corr.evidence["content_type"], env_findings[0].evidence["content_type"])
        # Verify title, description, recommendation are rendered with asset
        self.assertIn("127.0.0.1", corr.title)
        self.assertIn("127.0.0.1", corr.description)
        # Verify recommendation includes new guidance (review Git history and access logs)
        self.assertIn("Review Git history", corr.recommendation)
        self.assertIn("Review access logs", corr.recommendation)
        # Verify correlation ID format
        self.assertTrue(corr.correlation_id.startswith("C-ENV_AND_GIT_EXPOSURE-127.0.0.1:"))

        # Verify new finding_evidence field
        self.assertTrue(hasattr(corr, "finding_evidence"))
        self.assertEqual(len(corr.finding_evidence), 2)
        # Should be ordered by finding_id
        finding_ids_in_evidence = [fe["finding_id"] for fe in corr.finding_evidence]
        self.assertEqual(finding_ids_in_evidence, sorted(finding_ids_in_evidence))
        # Both finding types should be present
        finding_types_in_evidence = {fe["type"] for fe in corr.finding_evidence}
        self.assertEqual(finding_types_in_evidence, {"EXPOSED_ENV", "EXPOSED_GIT"})
        # Each entry should have finding_id, type, url, evidence
        for fe in corr.finding_evidence:
            self.assertIn("finding_id", fe)
            self.assertIn("type", fe)
            self.assertIn("url", fe)
            self.assertIn("evidence", fe)
            self.assertIsInstance(fe["evidence"], dict)
        # Verify finding_evidence maps to correct original findings
        env_fe = next(fe for fe in corr.finding_evidence if fe["type"] == "EXPOSED_ENV")
        git_fe = next(fe for fe in corr.finding_evidence if fe["type"] == "EXPOSED_GIT")
        self.assertEqual(env_fe["url"], env_findings[0].url)
        self.assertEqual(env_fe["evidence"], env_findings[0].evidence)
        self.assertEqual(git_fe["url"], git_findings[0].url)
        self.assertEqual(git_fe["evidence"], git_findings[0].evidence)

        # Verify correlation_to_dict serializes finding_evidence
        corr_dict = correlation_to_dict(corr)
        self.assertIn("finding_evidence", corr_dict)
        self.assertEqual(len(corr_dict["finding_evidence"]), 2)
        self.assertEqual(corr_dict["finding_evidence"], list(corr.finding_evidence))

    def test_save_correlations_atomic_write(self):
        """Test atomic write of correlations output."""
        correlations = correlate_findings([])  # empty list for structure test
        corr = Correlation(
            correlation_id="C-TEST-001",
            rule_id="TEST_RULE",
            asset="test.example.com",
            finding_ids=("F-0001", "F-0002"),
            severity="HIGH",
            confidence="HIGH",
            title="Test Correlation",
            description="Test description",
            evidence={"test": "value"},
            recommendation="Test recommendation",
            detected_at="2026-01-01T00:00:00+00:00",
            finding_evidence=(),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "correlations.json")

            # First write
            self.assertTrue(save_correlations([corr], 2, out_path, asset_count=1))
            with open(out_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["metadata"]["correlation_count"], 1)
            self.assertEqual(data["metadata"]["finding_count"], 2)
            self.assertEqual(data["metadata"]["asset_count"], 1)
            self.assertEqual(data["correlations"][0]["correlation_id"], "C-TEST-001")

            # Second write (atomic replacement)
            corr2 = Correlation(
                correlation_id="C-TEST-002",
                rule_id="TEST_RULE",
                asset="test.example.com",
                finding_ids=("F-0003",),
                severity="MEDIUM",
                confidence="MEDIUM",
                title="Test Correlation 2",
                description="Test description 2",
                evidence={},
                recommendation="Test recommendation 2",
                detected_at="2026-01-01T00:00:00+00:00",
                finding_evidence=(),
            )
            self.assertTrue(save_correlations([corr2], 1, out_path))
            with open(out_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["metadata"]["correlation_count"], 1)
            self.assertEqual(data["correlations"][0]["correlation_id"], "C-TEST-002")

    def test_save_correlations_failure_cleanup(self):
        """Test temp file cleanup on write failure."""
        corr = Correlation(
            correlation_id="C-TEST-001",
            rule_id="TEST_RULE",
            asset="test.example.com",
            finding_ids=("F-0001",),
            severity="HIGH",
            confidence="HIGH",
            title="Test",
            description="Test",
            evidence={},
            recommendation="Test",
            detected_at="2026-01-01T00:00:00+00:00",
            finding_evidence=(),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            # Make directory read-only
            os.chmod(tmpdir, 0o555)
            try:
                out_path = os.path.join(tmpdir, "correlations.json")
                result = save_correlations([corr], 1, out_path)
                self.assertFalse(result)
            finally:
                os.chmod(tmpdir, 0o755)

    def test_save_correlations_validation(self):
        """Test input validation in save_correlations."""
        corr = Correlation(
            correlation_id="C-TEST-001",
            rule_id="TEST_RULE",
            asset="test.example.com",
            finding_ids=("F-0001",),
            severity="HIGH",
            confidence="HIGH",
            title="Test",
            description="Test",
            evidence={},
            recommendation="Test",
            detected_at="2026-01-01T00:00:00+00:00",
            finding_evidence=(),
        )

        # Invalid filepath
        self.assertFalse(save_correlations([corr], 1, ""))
        self.assertFalse(save_correlations([corr], 1, "  "))

        # Invalid finding_count
        self.assertFalse(save_correlations([corr], -1, "/tmp/test.json"))
        self.assertFalse(save_correlations([corr], "not-int", "/tmp/test.json"))

        # Invalid correlations list
        self.assertFalse(save_correlations("not-a-list", 1, "/tmp/test.json"))
        self.assertFalse(save_correlations([{"not": "correlation"}], 1, "/tmp/test.json"))

        # Invalid asset_count
        self.assertFalse(save_correlations([corr], 1, "/tmp/test.json", asset_count=-1))
        self.assertFalse(save_correlations([corr], 1, "/tmp/test.json", asset_count="not-int"))
        self.assertFalse(save_correlations([corr], 1, "/tmp/test.json", asset_count=True))

    def test_save_correlations_existing_output_survives_failed_write(self):
        """Test that existing output file is preserved when write fails."""
        corr = Correlation(
            correlation_id="C-TEST-001",
            rule_id="TEST_RULE",
            asset="test.example.com",
            finding_ids=("F-0001",),
            severity="HIGH",
            confidence="HIGH",
            title="Test",
            description="Test",
            evidence={},
            recommendation="Test",
            detected_at="2026-01-01T00:00:00+00:00",
            finding_evidence=(),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "correlations.json")

            # Write initial valid data
            self.assertTrue(save_correlations([corr], 1, out_path, asset_count=1))
            with open(out_path, "r", encoding="utf-8") as f:
                initial_data = json.load(f)
            self.assertEqual(initial_data["metadata"]["correlation_count"], 1)

            # Make directory read-only to cause write failure
            os.chmod(tmpdir, 0o555)
            try:
                corr2 = Correlation(
                    correlation_id="C-TEST-002",
                    rule_id="TEST_RULE",
                    asset="test.example.com",
                    finding_ids=("F-0002",),
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    title="Test 2",
                    description="Test 2",
                    evidence={},
                    recommendation="Test 2",
                    detected_at="2026-01-01T00:00:00+00:00",
                    finding_evidence=(),
                )
                result = save_correlations([corr2], 1, out_path, asset_count=2)
                self.assertFalse(result)
            finally:
                os.chmod(tmpdir, 0o755)

            # Verify original data is intact
            with open(out_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["metadata"]["correlation_count"], 1)
            self.assertEqual(data["correlations"][0]["correlation_id"], "C-TEST-001")


class TestCorrelationValidation(unittest.TestCase):
    """Tests for correlation rule validation and error handling."""

    def test_duplicate_rule_ids_rejected(self):
        """Duplicate rule_ids should cause fallback to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "dup_rules.json")
            test_rules = [
                {
                    "rule_id": "TEST_RULE",
                    "name": "Test Rule 1",
                    "description": "A test rule",
                    "severity": "HIGH",
                    "confidence": "MEDIUM",
                    "title_template": "Test on {asset}",
                    "description_template": "Test description for {asset}",
                    "recommendation_template": "Fix it on {asset}",
                    "required_finding_types": ["EXPOSED_ENV"],
                    "min_finding_count": 1,
                    "asset_grouping": "per_asset",
                    "evidence_keys": ["exposed_paths"]
                },
                {
                    "rule_id": "TEST_RULE",  # Duplicate
                    "name": "Test Rule 2",
                    "description": "Another test rule",
                    "severity": "MEDIUM",
                    "confidence": "LOW",
                    "title_template": "Test 2 on {asset}",
                    "description_template": "Test 2 description for {asset}",
                    "recommendation_template": "Fix it 2 on {asset}",
                    "required_finding_types": ["EXPOSED_GIT"],
                    "min_finding_count": 1,
                    "asset_grouping": "per_asset",
                    "evidence_keys": ["git_head_ref"]
                },
            ]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            # Should fall back to built-in rules
            self.assertEqual(len(rules), len(BUILTIN_RULES))
            self.assertEqual(rules[0].rule_id, "ENV_AND_GIT_EXPOSURE")

    def test_unsupported_asset_grouping_rejected(self):
        """Unsupported asset_grouping should cause fallback to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "bad_grouping.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                "description": "A test rule",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "title_template": "Test on {asset}",
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": ["EXPOSED_ENV"],
                "min_finding_count": 1,
                "asset_grouping": "invalid_grouping",  # Unsupported
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            # Should fall back to built-in rules
            self.assertEqual(len(rules), len(BUILTIN_RULES))

    def test_missing_required_fields_rejected(self):
        """Missing required fields should cause fallback to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "missing_field.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                # Missing description
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "title_template": "Test on {asset}",
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": ["EXPOSED_ENV"],
                "min_finding_count": 1,
                "asset_grouping": "per_asset",
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            self.assertEqual(len(rules), len(BUILTIN_RULES))

    def test_invalid_severity_rejected(self):
        """Invalid severity should cause fallback to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "bad_severity.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                "description": "A test rule",
                "severity": "INVALID_SEVERITY",
                "confidence": "MEDIUM",
                "title_template": "Test on {asset}",
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": ["EXPOSED_ENV"],
                "min_finding_count": 1,
                "asset_grouping": "per_asset",
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            self.assertEqual(len(rules), len(BUILTIN_RULES))

    def test_invalid_confidence_rejected(self):
        """Invalid confidence should cause fallback to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "bad_confidence.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                "description": "A test rule",
                "severity": "HIGH",
                "confidence": "INVALID_CONFIDENCE",
                "title_template": "Test on {asset}",
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": ["EXPOSED_ENV"],
                "min_finding_count": 1,
                "asset_grouping": "per_asset",
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            self.assertEqual(len(rules), len(BUILTIN_RULES))

    def test_empty_required_finding_types_rejected(self):
        """Empty required_finding_types should cause fallback to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "empty_finding_types.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                "description": "A test rule",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "title_template": "Test on {asset}",
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": [],  # Empty
                "min_finding_count": 1,
                "asset_grouping": "per_asset",
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            self.assertEqual(len(rules), len(BUILTIN_RULES))

    def test_invalid_min_finding_count_rejected(self):
        """Invalid min_finding_count should cause fallback to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "bad_min_count.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                "description": "A test rule",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "title_template": "Test on {asset}",
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": ["EXPOSED_ENV"],
                "min_finding_count": 0,  # Invalid: must be positive
                "asset_grouping": "per_asset",
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            self.assertEqual(len(rules), len(BUILTIN_RULES))

    def test_malformed_template_rejected(self):
        """Malformed template should cause fallback to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "bad_template.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                "description": "A test rule",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "title_template": "Test on {asset",  # Missing closing brace
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": ["EXPOSED_ENV"],
                "min_finding_count": 1,
                "asset_grouping": "per_asset",
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            self.assertEqual(len(rules), len(BUILTIN_RULES))

    def test_per_finding_type_grouping_rejected(self):
        """per_finding_type asset_grouping should be rejected and fall back to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "per_finding_type.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                "description": "A test rule",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "title_template": "Test on {asset}",
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": ["EXPOSED_ENV"],
                "min_finding_count": 1,
                "asset_grouping": "per_finding_type",  # Not supported
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            # Should fall back to built-in rules
            self.assertEqual(len(rules), len(BUILTIN_RULES))
            self.assertEqual(rules[0].rule_id, "ENV_AND_GIT_EXPOSURE")

    def test_cross_asset_grouping_rejected(self):
        """cross_asset asset_grouping should be rejected and fall back to built-in rules."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = os.path.join(tmpdir, "cross_asset.json")
            test_rules = [{
                "rule_id": "TEST_RULE",
                "name": "Test Rule",
                "description": "A test rule",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "title_template": "Test on {asset}",
                "description_template": "Test description for {asset}",
                "recommendation_template": "Fix it on {asset}",
                "required_finding_types": ["EXPOSED_ENV"],
                "min_finding_count": 1,
                "asset_grouping": "cross_asset",  # Not supported
                "evidence_keys": ["exposed_paths"]
            }]
            with open(rules_path, "w", encoding="utf-8") as f:
                json.dump({"rules": test_rules}, f)

            rules = load_correlation_rules(rules_path)
            # Should fall back to built-in rules
            self.assertEqual(len(rules), len(BUILTIN_RULES))
            self.assertEqual(rules[0].rule_id, "ENV_AND_GIT_EXPOSURE")


class TestCorrelationIdStability(unittest.TestCase):
    """Tests for correlation ID determinism across processes."""

    def test_correlation_id_deterministic_same_process(self):
        """Correlation IDs should be identical for same inputs within same process."""
        from backend.correlation.engine import CorrelationRule, check_rule_match
        from backend.scanner.models import Finding
        from datetime import datetime, timezone

        rule = CorrelationRule(
            rule_id="TEST_RULE",
            name="Test",
            description="Test",
            severity="HIGH",
            confidence="HIGH",
            title_template="Test on {asset}",
            description_template="Test on {asset}",
            recommendation_template="Fix on {asset}",
            required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
            min_finding_count=2,
            asset_grouping="per_asset",
            evidence_keys=("path",),
        )

        findings = [
            Finding(
                finding_id="F-0001",
                asset="test.example.com",
                url="http://test.example.com/.env",
                type="EXPOSED_ENV",
                severity="CRITICAL",
                confidence="HIGH",
                title="Exposed Env",
                description="Test",
                evidence={"path": "/.env"},
                recommendation="Fix",
                detected_at=datetime.now(timezone.utc).isoformat()
            ),
            Finding(
                finding_id="F-0002",
                asset="test.example.com",
                url="http://test.example.com/.git/HEAD",
                type="EXPOSED_GIT",
                severity="HIGH",
                confidence="HIGH",
                title="Exposed Git",
                description="Test",
                evidence={"path": "/.git/HEAD"},
                recommendation="Fix",
                detected_at=datetime.now(timezone.utc).isoformat()
            ),
        ]

        corr1 = check_rule_match(rule, findings)
        corr2 = check_rule_match(rule, findings)
        self.assertEqual(corr1.correlation_id, corr2.correlation_id)

    def test_correlation_id_deterministic_across_processes(self):
        """Correlation IDs should be identical across separate Python processes."""
        import subprocess
        import sys

        # Script to run in separate process
        script = '''
import sys
sys.path.insert(0, "/mnt/c/Users/khand/ChainRecon")
from backend.correlation.engine import CorrelationRule, check_rule_match
from backend.scanner.models import Finding
from datetime import datetime, timezone

rule = CorrelationRule(
    rule_id="TEST_RULE",
    name="Test",
    description="Test",
    severity="HIGH",
    confidence="HIGH",
    title_template="Test on {asset}",
    description_template="Test on {asset}",
    recommendation_template="Fix on {asset}",
    required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
    min_finding_count=2,
    asset_grouping="per_asset",
    evidence_keys=("path",),
)

findings = [
    Finding(
        finding_id="F-0001",
        asset="test.example.com",
        url="http://test.example.com/.env",
        type="EXPOSED_ENV",
        severity="CRITICAL",
        confidence="HIGH",
        title="Exposed Env",
        description="Test",
        evidence={"path": "/.env"},
        recommendation="Fix",
        detected_at="2026-01-01T00:00:00+00:00"
    ),
    Finding(
        finding_id="F-0002",
        asset="test.example.com",
        url="http://test.example.com/.git/HEAD",
        type="EXPOSED_GIT",
        severity="HIGH",
        confidence="HIGH",
        title="Exposed Git",
        description="Test",
        evidence={"path": "/.git/HEAD"},
        recommendation="Fix",
        detected_at="2026-01-01T00:00:00+00:00"
    ),
]

corr = check_rule_match(rule, findings)
print(corr.correlation_id)
'''

        result1 = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, cwd="/mnt/c/Users/khand/ChainRecon")
        result2 = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, cwd="/mnt/c/Users/khand/ChainRecon")

        self.assertEqual(result1.returncode, 0)
        self.assertEqual(result2.returncode, 0)
        self.assertEqual(result1.stdout.strip(), result2.stdout.strip())
        # Verify format: C-TEST_RULE-test.example.com-<12-char-hex>
        self.assertTrue(result1.stdout.strip().startswith("C-TEST_RULE-test.example.com-"))
        self.assertEqual(len(result1.stdout.strip().split("-")[-1]), 12)

    def test_correlation_id_different_for_different_inputs(self):
        """Correlation IDs should differ for different rule IDs, assets, or finding IDs."""
        from backend.correlation.engine import CorrelationRule, check_rule_match
        from backend.scanner.models import Finding
        from datetime import datetime, timezone

        base_findings = [
            Finding(
                finding_id="F-0001",
                asset="test.example.com",
                url="http://test.example.com/.env",
                type="EXPOSED_ENV",
                severity="CRITICAL",
                confidence="HIGH",
                title="Exposed Env",
                description="Test",
                evidence={"path": "/.env"},
                recommendation="Fix",
                detected_at=datetime.now(timezone.utc).isoformat()
            ),
            Finding(
                finding_id="F-0002",
                asset="test.example.com",
                url="http://test.example.com/.git/HEAD",
                type="EXPOSED_GIT",
                severity="HIGH",
                confidence="HIGH",
                title="Exposed Git",
                description="Test",
                evidence={"path": "/.git/HEAD"},
                recommendation="Fix",
                detected_at=datetime.now(timezone.utc).isoformat()
            ),
        ]

        rule = CorrelationRule(
            rule_id="TEST_RULE",
            name="Test",
            description="Test",
            severity="HIGH",
            confidence="HIGH",
            title_template="Test on {asset}",
            description_template="Test on {asset}",
            recommendation_template="Fix on {asset}",
            required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
            min_finding_count=2,
            asset_grouping="per_asset",
            evidence_keys=("path",),
        )

        corr1 = check_rule_match(rule, base_findings)

        # Different rule_id
        rule2 = CorrelationRule(
            rule_id="OTHER_RULE",
            name="Test",
            description="Test",
            severity="HIGH",
            confidence="HIGH",
            title_template="Test on {asset}",
            description_template="Test on {asset}",
            recommendation_template="Fix on {asset}",
            required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
            min_finding_count=2,
            asset_grouping="per_asset",
            evidence_keys=("path",),
        )
        corr2 = check_rule_match(rule2, base_findings)
        self.assertNotEqual(corr1.correlation_id, corr2.correlation_id)

        # Different asset
        findings_diff_asset = [
            Finding(
                finding_id="F-0001",
                asset="other.example.com",
                url="http://other.example.com/.env",
                type="EXPOSED_ENV",
                severity="CRITICAL",
                confidence="HIGH",
                title="Exposed Env",
                description="Test",
                evidence={"path": "/.env"},
                recommendation="Fix",
                detected_at=datetime.now(timezone.utc).isoformat()
            ),
            Finding(
                finding_id="F-0002",
                asset="other.example.com",
                url="http://other.example.com/.git/HEAD",
                type="EXPOSED_GIT",
                severity="HIGH",
                confidence="HIGH",
                title="Exposed Git",
                description="Test",
                evidence={"path": "/.git/HEAD"},
                recommendation="Fix",
                detected_at=datetime.now(timezone.utc).isoformat()
            ),
        ]
        corr3 = check_rule_match(rule, findings_diff_asset)
        self.assertNotEqual(corr1.correlation_id, corr3.correlation_id)

        # Different finding IDs
        findings_diff_ids = [
            Finding(
                finding_id="F-0003",
                asset="test.example.com",
                url="http://test.example.com/.env",
                type="EXPOSED_ENV",
                severity="CRITICAL",
                confidence="HIGH",
                title="Exposed Env",
                description="Test",
                evidence={"path": "/.env"},
                recommendation="Fix",
                detected_at=datetime.now(timezone.utc).isoformat()
            ),
            Finding(
                finding_id="F-0004",
                asset="test.example.com",
                url="http://test.example.com/.git/HEAD",
                type="EXPOSED_GIT",
                severity="HIGH",
                confidence="HIGH",
                title="Exposed Git",
                description="Test",
                evidence={"path": "/.git/HEAD"},
                recommendation="Fix",
                detected_at=datetime.now(timezone.utc).isoformat()
            ),
        ]
        corr4 = check_rule_match(rule, findings_diff_ids)
        self.assertNotEqual(corr1.correlation_id, corr4.correlation_id)


class TestCorrelationSaveFailure(unittest.TestCase):
    """
    Tests for save_correlations failure handling.

    LIMITATION: A true end-to-end integration test that executes the actual
    backend.main.main() and triggers the Stage 3 save failure path requires:
    1. A real web server exposing .env and .git on standard ports (80/443) on a
       domain that discovery can find (via subfinder/crt.sh/wayback), OR
    2. Root privileges to bind to ports 80/443 on localhost, OR
    3. Significant refactoring of main.py to accept pre-built asset lists.

    Since none of these are practical for automated testing, this test class
    documents the limitation and tests the save failure path at the output module
    level (which is the actual failure point). The Stage 3 error handling in
    main.py (lines 211-214) is a simple pass-through of save_correlations'
    boolean return value, which is tested below.
    """

    def test_save_correlations_failure_returns_false_on_readonly_dir(self):
        """
        Test that save_correlations returns False when output directory is read-only.
        This is the actual failure path that main.py checks (line 211-214).
        """
        import os
        import stat
        import tempfile
        from backend.correlation.engine import Correlation
        from backend.correlation.output import save_correlations
        from datetime import datetime, timezone

        corr = Correlation(
            correlation_id="C-TEST-001",
            rule_id="TEST_RULE",
            asset="test.example.com",
            finding_ids=("F-0001",),
            severity="HIGH",
            confidence="HIGH",
            title="Test",
            description="Test",
            evidence={},
            recommendation="Fix",
            detected_at=datetime.now(timezone.utc).isoformat(),
            finding_evidence=(),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            # Make directory read-only to cause write failure
            os.chmod(tmpdir, stat.S_IRUSR | stat.S_IXUSR)  # 0o500
            try:
                out_path = os.path.join(tmpdir, "correlations.json")
                result = save_correlations([corr], 1, out_path, asset_count=1)
                self.assertFalse(result, "save_correlations should return False on read-only directory")
            finally:
                os.chmod(tmpdir, stat.S_IRWXU)  # Restore for cleanup

    def test_main_stage3_error_handling_logic(self):
        """
        Verify the Stage 3 error handling logic in main.py by inspecting the source.
        This is a static verification that the error handling code exists and is correct.
        """
        import inspect
        import backend.main

        source = inspect.getsource(backend.main.main)
        # Verify the save_correlations call captures return value
        self.assertIn("save_ok = save_correlations(", source,
            "main.py should capture save_correlations return value")
        # Verify the error check
        self.assertIn("if not save_ok:", source,
            "main.py should check save_ok and handle failure")
        # Verify the error message
        self.assertIn("Stage 3 - Finding Correlation output save failed.", source,
            "main.py should log the specific failure message")
        # Verify sys.exit(1)
        self.assertIn("sys.exit(1)", source,
            "main.py should exit with non-zero on save failure")
        # Verify completion message only after successful save
        # (by checking it appears after the if block in the source order)
        save_ok_idx = source.index("save_ok = save_correlations(")
        if_not_idx = source.index("if not save_ok:")
        complete_idx = source.index("Stage 3 - Finding Correlation Complete.")
        self.assertLess(save_ok_idx, if_not_idx)
        self.assertLess(if_not_idx, complete_idx,
            "Completion message should come after the failure check")


class TestFindingEvidenceProvenance(unittest.TestCase):
    """Tests for finding_evidence field preserving per-finding evidence provenance."""

    def test_finding_evidence_preserves_provenance(self):
        """Test that finding_evidence preserves finding_id, type, url, and original evidence."""
        from backend.scanner.models import Finding
        from datetime import datetime, timezone

        rule = CorrelationRule(
            rule_id="TEST_RULE",
            name="Test",
            description="Test",
            severity="HIGH",
            confidence="HIGH",
            title_template="Test on {asset}",
            description_template="Test on {asset}",
            recommendation_template="Fix on {asset}",
            required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
            min_finding_count=2,
            asset_grouping="per_asset",
            evidence_keys=("path", "status_code", "content_type", "response_indicator"),
        )

        env_finding = Finding(
            finding_id="F-0001",
            asset="test.example.com",
            url="http://test.example.com/.env",
            type="EXPOSED_ENV",
            severity="CRITICAL",
            confidence="HIGH",
            title="Exposed Env",
            description="Test",
            evidence={"path": "/.env", "status_code": 200, "content_type": "text/plain"},
            recommendation="Fix",
            detected_at="2026-01-01T00:00:00+00:00"
        )

        git_finding = Finding(
            finding_id="F-0002",
            asset="test.example.com",
            url="http://test.example.com/.git/HEAD",
            type="EXPOSED_GIT",
            severity="HIGH",
            confidence="HIGH",
            title="Exposed Git",
            description="Test",
            evidence={"path": "/.git/HEAD", "status_code": 200, "response_indicator": "ref:"},
            recommendation="Fix",
            detected_at="2026-01-01T00:00:00+00:00"
        )

        corr = check_rule_match(rule, [env_finding, git_finding])
        self.assertIsNotNone(corr)

        # Verify finding_evidence exists and has correct structure
        self.assertTrue(hasattr(corr, "finding_evidence"))
        self.assertEqual(len(corr.finding_evidence), 2)

        # Verify ordering is deterministic by finding_id
        finding_ids = [fe["finding_id"] for fe in corr.finding_evidence]
        self.assertEqual(finding_ids, sorted(finding_ids))

        # Verify each entry has required fields
        for fe in corr.finding_evidence:
            self.assertIn("finding_id", fe)
            self.assertIn("type", fe)
            self.assertIn("url", fe)
            self.assertIn("evidence", fe)

        # Verify EXPOSED_ENV finding evidence
        env_fe = next(fe for fe in corr.finding_evidence if fe["type"] == "EXPOSED_ENV")
        self.assertEqual(env_fe["finding_id"], "F-0001")
        self.assertEqual(env_fe["url"], "http://test.example.com/.env")
        self.assertEqual(env_fe["evidence"], {"path": "/.env", "status_code": 200, "content_type": "text/plain"})

        # Verify EXPOSED_GIT finding evidence
        git_fe = next(fe for fe in corr.finding_evidence if fe["type"] == "EXPOSED_GIT")
        self.assertEqual(git_fe["finding_id"], "F-0002")
        self.assertEqual(git_fe["url"], "http://test.example.com/.git/HEAD")
        self.assertEqual(git_fe["evidence"], {"path": "/.git/HEAD", "status_code": 200, "response_indicator": "ref:"})

    def test_finding_evidence_only_includes_matching_findings(self):
        """Test that only findings matching the rule are included in finding_evidence."""
        from backend.scanner.models import Finding
        from datetime import datetime, timezone

        rule = CorrelationRule(
            rule_id="TEST_RULE",
            name="Test",
            description="Test",
            severity="HIGH",
            confidence="HIGH",
            title_template="Test on {asset}",
            description_template="Test on {asset}",
            recommendation_template="Fix on {asset}",
            required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
            min_finding_count=2,
            asset_grouping="per_asset",
            evidence_keys=("path",),
        )

        env_finding = Finding(
            finding_id="F-0001",
            asset="test.example.com",
            url="http://test.example.com/.env",
            type="EXPOSED_ENV",
            severity="CRITICAL",
            confidence="HIGH",
            title="Exposed Env",
            description="Test",
            evidence={"path": "/.env"},
            recommendation="Fix",
            detected_at="2026-01-01T00:00:00+00:00"
        )

        git_finding = Finding(
            finding_id="F-0002",
            asset="test.example.com",
            url="http://test.example.com/.git/HEAD",
            type="EXPOSED_GIT",
            severity="HIGH",
            confidence="HIGH",
            title="Exposed Git",
            description="Test",
            evidence={"path": "/.git/HEAD"},
            recommendation="Fix",
            detected_at="2026-01-01T00:00:00+00:00"
        )

        # Extra finding that should NOT be in finding_evidence (wrong type)
        other_finding = Finding(
            finding_id="F-0003",
            asset="test.example.com",
            url="http://test.example.com/other",
            type="OTHER_TYPE",
            severity="LOW",
            confidence="LOW",
            title="Other",
            description="Test",
            evidence={"path": "/other"},
            recommendation="Fix",
            detected_at="2026-01-01T00:00:00+00:00"
        )

        corr = check_rule_match(rule, [env_finding, git_finding, other_finding])
        self.assertIsNotNone(corr)

        # Only the two matching findings should be in finding_evidence
        self.assertEqual(len(corr.finding_evidence), 2)
        finding_ids = {fe["finding_id"] for fe in corr.finding_evidence}
        self.assertEqual(finding_ids, {"F-0001", "F-0002"})

    def test_finding_evidence_deterministic_ordering(self):
        """Test that finding_evidence ordering is deterministic across runs."""
        from backend.scanner.models import Finding
        from datetime import datetime, timezone

        rule = CorrelationRule(
            rule_id="TEST_RULE",
            name="Test",
            description="Test",
            severity="HIGH",
            confidence="HIGH",
            title_template="Test on {asset}",
            description_template="Test on {asset}",
            recommendation_template="Fix on {asset}",
            required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
            min_finding_count=2,
            asset_grouping="per_asset",
            evidence_keys=("path",),
        )

        # Create findings in reverse order
        git_finding = Finding(
            finding_id="F-0002",
            asset="test.example.com",
            url="http://test.example.com/.git/HEAD",
            type="EXPOSED_GIT",
            severity="HIGH",
            confidence="HIGH",
            title="Exposed Git",
            description="Test",
            evidence={"path": "/.git/HEAD"},
            recommendation="Fix",
            detected_at="2026-01-01T00:00:00+00:00"
        )

        env_finding = Finding(
            finding_id="F-0001",
            asset="test.example.com",
            url="http://test.example.com/.env",
            type="EXPOSED_ENV",
            severity="CRITICAL",
            confidence="HIGH",
            title="Exposed Env",
            description="Test",
            evidence={"path": "/.env"},
            recommendation="Fix",
            detected_at="2026-01-01T00:00:00+00:00"
        )

        corr = check_rule_match(rule, [git_finding, env_finding])
        self.assertIsNotNone(corr)

        # Should be ordered by finding_id (F-0001 first, then F-0002)
        self.assertEqual(corr.finding_evidence[0]["finding_id"], "F-0001")
        self.assertEqual(corr.finding_evidence[1]["finding_id"], "F-0002")

    def test_correlation_to_dict_includes_finding_evidence(self):
        """Test that correlation_to_dict serializes finding_evidence."""
        from backend.scanner.models import Finding
        from datetime import datetime, timezone

        rule = CorrelationRule(
            rule_id="TEST_RULE",
            name="Test",
            description="Test",
            severity="HIGH",
            confidence="HIGH",
            title_template="Test on {asset}",
            description_template="Test on {asset}",
            recommendation_template="Fix on {asset}",
            required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
            min_finding_count=2,
            asset_grouping="per_asset",
            evidence_keys=("path",),
        )

        env_finding = Finding(
            finding_id="F-0001",
            asset="test.example.com",
            url="http://test.example.com/.env",
            type="EXPOSED_ENV",
            severity="CRITICAL",
            confidence="HIGH",
            title="Exposed Env",
            description="Test",
            evidence={"path": "/.env"},
            recommendation="Fix",
            detected_at="2026-01-01T00:00:00+00:00"
        )

        git_finding = Finding(
            finding_id="F-0002",
            asset="test.example.com",
            url="http://test.example.com/.git/HEAD",
            type="EXPOSED_GIT",
            severity="HIGH",
            confidence="HIGH",
            title="Exposed Git",
            description="Test",
            evidence={"path": "/.git/HEAD"},
            recommendation="Fix",
            detected_at="2026-01-01T00:00:00+00:00"
        )

        corr = check_rule_match(rule, [env_finding, git_finding])
        self.assertIsNotNone(corr)

        corr_dict = correlation_to_dict(corr)
        self.assertIn("finding_evidence", corr_dict)
        self.assertEqual(len(corr_dict["finding_evidence"]), 2)
        self.assertEqual(corr_dict["finding_evidence"], list(corr.finding_evidence))

if __name__ == "__main__":
    unittest.main()