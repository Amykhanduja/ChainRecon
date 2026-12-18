"""Unit tests for Stage 3 Finding Correlation."""

import json
import os
import tempfile
import unittest

from backend.correlation.engine import (
    correlate_findings,
    load_correlation_rules,
    BUILTIN_RULES,
    CorrelationRule,
    Correlation,
    correlation_to_dict,
    check_rule_match,
    group_findings_by_asset,
)
from backend.correlation.output import save_correlations
from backend.scanner.models import Finding






class TestCorrelationEngine(unittest.TestCase):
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
    def _write_rule_config(self, tmpdir, required_evidence_marker=...):
        rules_path = os.path.join(tmpdir, "test_rules.json")
        rule = {
            "rule_id": "TEST_RULE",
            "name": "Test Rule",
            "description": "A test rule",
            "severity": "HIGH",
            "confidence": "MEDIUM",
            "title_template": "Test on {asset}",
            "description_template": "Test description for {asset}",
            "recommendation_template": "Fix it on {asset}",
            "required_finding_types": ["EXPOSED_ENV", "EXPOSED_GIT"],
            "min_finding_count": 2,
            "asset_grouping": "per_asset",
            "evidence_keys": ["path"],
        }

        if required_evidence_marker is not ...:
            rule["required_evidence"] = required_evidence_marker

        with open(rules_path, "w", encoding="utf-8") as f:
            json.dump({"rules": [rule]}, f)

        return rules_path

    def test_valid_required_evidence_loaded(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = self._write_rule_config(
                tmpdir,
                {
                    "EXPOSED_ENV": ["path", "content_marker"],
                    "EXPOSED_GIT": ["path", "response_indicator"],
                },
            )

            rules = load_correlation_rules(rules_path)

            self.assertEqual(len(rules), 1)
            self.assertEqual(
                rules[0].required_evidence,
                {
                    "EXPOSED_ENV": ("path", "content_marker"),
                    "EXPOSED_GIT": ("path", "response_indicator"),
                },
            )

    def test_invalid_required_evidence_rejected(self):
        invalid_cases = [
            ("string", "invalid"),
            ("integer", 123),
            ("null", None),
            ("not an object", ["path"]),
            ("unknown finding type", {"UNKNOWN_TYPE": ["path"]}),
            ("unrequired finding type", {"DIRECTORY_LISTING": ["path"]}),
            ("empty key list", {
                "EXPOSED_ENV": [],
                "EXPOSED_GIT": ["path"],
            }),
            ("non-string key", {
                "EXPOSED_ENV": ["path", 123],
                "EXPOSED_GIT": ["path"],
            }),
            ("empty key", {
                "EXPOSED_ENV": ["path", " "],
                "EXPOSED_GIT": ["path"],
            }),
            ("duplicate keys", {
                "EXPOSED_ENV": ["path", "path"],
                "EXPOSED_GIT": ["path"],
            }),
        ]

        for label, invalid_value in invalid_cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmpdir:
                    rules_path = self._write_rule_config(
                        tmpdir, invalid_value
                    )

                    rules = load_correlation_rules(rules_path)

                    self.assertEqual(len(rules), len(BUILTIN_RULES))
                    self.assertEqual(
                        rules[0].rule_id,
                        "ENV_AND_GIT_EXPOSURE",
                    )

    def test_required_evidence_optional_for_existing_rules(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_path = self._write_rule_config(tmpdir)

            rules = load_correlation_rules(rules_path)

            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0].required_evidence, {})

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
    def _make_finding(self, finding_id, finding_type, evidence):
        from backend.scanner.models import Finding
        from datetime import datetime, timezone

        return Finding(
            finding_id=finding_id,
            asset="test.example.com",
            url=f"https://test.example.com/{finding_id}",
            type=finding_type,
            severity="HIGH",
            confidence="HIGH",
            title="Test finding",
            description="Test",
            evidence=evidence,
            recommendation="Fix",
            detected_at=datetime.now(timezone.utc).isoformat(),
        )

    def _make_evidence_rule(self):
        from backend.correlation.engine import CorrelationRule

        return CorrelationRule(
            rule_id="EVIDENCE_TEST",
            name="Evidence test",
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
            required_evidence={
                "EXPOSED_ENV": ("path", "marker"),
                "EXPOSED_GIT": ("path", "response_indicator"),
            },
        )

    def test_required_evidence_accepts_valid_findings(self):
        rule = self._make_evidence_rule()
        findings = [
            self._make_finding(
                "F-0001", "EXPOSED_ENV",
                {"path": "/.env", "marker": False},
            ),
            self._make_finding(
                "F-0002", "EXPOSED_GIT",
                {"path": "/.git/HEAD", "response_indicator": 0},
            ),
        ]

        self.assertIsNotNone(check_rule_match(rule, findings))

    def test_required_evidence_rejects_missing_key(self):
        rule = self._make_evidence_rule()
        findings = [
            self._make_finding(
                "F-0001", "EXPOSED_ENV",
                {"path": "/.env"},
            ),
            self._make_finding(
                "F-0002", "EXPOSED_GIT",
                {"path": "/.git/HEAD", "response_indicator": "ref"},
            ),
        ]

        self.assertIsNone(check_rule_match(rule, findings))

    def test_required_evidence_rejects_empty_values(self):
        rule = self._make_evidence_rule()

        for empty_value in (None, "", [], {}):
            with self.subTest(empty_value=empty_value):
                findings = [
                    self._make_finding(
                        "F-0001", "EXPOSED_ENV",
                        {"path": "/.env", "marker": empty_value},
                    ),
                    self._make_finding(
                        "F-0002", "EXPOSED_GIT",
                        {"path": "/.git/HEAD", "response_indicator": "ref"},
                    ),
                ]

                self.assertIsNone(check_rule_match(rule, findings))

    def test_required_evidence_is_checked_per_finding_type(self):
        rule = self._make_evidence_rule()
        findings = [
            self._make_finding(
                "F-0001", "EXPOSED_ENV",
                {"path": "/.env", "response_indicator": "wrong-key"},
            ),
            self._make_finding(
                "F-0002", "EXPOSED_GIT",
                {"path": "/.git/HEAD", "marker": "wrong-key"},
            ),
        ]

        self.assertIsNone(check_rule_match(rule, findings))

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
        repo_root = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        # Script to run in separate process
        script = '''
import sys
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

        result1 = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, cwd=repo_root,)
        result2 = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, cwd=repo_root,)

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
    Unit tests for save_correlations failure handling.

    These tests verify output-module behavior, including write failures.
    They do not execute backend.main.main() or claim end-to-end scan coverage.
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
        Statically verify that main.py checks the Stage 3 save result,
        logs a failure, exits non-zero, and reports completion afterward.
        Does not execute main() or test runtime failure behavior.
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
    def test_evidence_mutation_does_not_affect_original_findings(self):
        from backend.scanner.models import Finding

        rule = CorrelationRule(
            rule_id="ISOLATION_RULE",
            name="Isolation",
            description="Evidence isolation test",
            severity="HIGH",
            confidence="HIGH",
            title_template="Test on {asset}",
            description_template="Test on {asset}",
            recommendation_template="Review {asset}",
            required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
            min_finding_count=2,
            asset_grouping="per_asset",
            evidence_keys=("path",),
        )

        env_finding = Finding(
            finding_id="F-3001",
            asset="isolation.example.com",
            url="http://isolation.example.com/.env",
            type="EXPOSED_ENV",
            severity="HIGH",
            confidence="HIGH",
            title="Environment exposure",
            description="Unit test",
            evidence={"path": "/.env", "details": {"status": "exposed"}},
            recommendation="Review exposure",
        )
        git_finding = Finding(
            finding_id="F-3002",
            asset="isolation.example.com",
            url="http://isolation.example.com/.git/HEAD",
            type="EXPOSED_GIT",
            severity="HIGH",
            confidence="HIGH",
            title="Git exposure",
            description="Unit test",
            evidence={"path": "/.git/HEAD"},
            recommendation="Review exposure",
        )

        corr = check_rule_match(rule, [env_finding, git_finding])
        self.assertIsNotNone(corr)

        # Mutating correlation evidence must not mutate original findings.
        corr.evidence["path"].append("/mutated")
        corr.finding_evidence[0]["evidence"]["details"]["status"] = "changed"

        self.assertEqual(env_finding.evidence["path"], "/.env")
        self.assertEqual(env_finding.evidence["details"]["status"], "exposed")

        # Mutating original findings must not mutate the correlation.
        env_finding.evidence["details"]["status"] = "original changed"
        self.assertEqual(
            corr.finding_evidence[0]["evidence"]["details"]["status"],
            "changed",
        )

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
        # Serialized output must be isolated from the original correlation.
        corr_dict["finding_evidence"][0]["evidence"]["path"] = "/mutated"
        self.assertEqual(
            corr.finding_evidence[0]["evidence"]["path"],
            "/.env",
        )

        corr_dict["evidence"]["path"][0] = "/mutated"
        self.assertEqual(corr.evidence["path"][0], "/.env")

if __name__ == "__main__":
    unittest.main()


class TestGroupFindingsByAsset(unittest.TestCase):
    def make_finding(self, finding_id, asset):
        return Finding(
            finding_id=finding_id,
            asset=asset,
            url=f"http://{asset}/",
            type="EXPOSED_ENV",
            severity="HIGH",
            confidence="HIGH",
            title="Unit test finding",
            description="Grouping unit test",
            evidence={"path": "/"},
            recommendation="Review exposure",
        )


class TestCheckRuleMatchEdgeCases(unittest.TestCase):
    def setUp(self):
        self.rule = CorrelationRule(
            rule_id="EDGE_CASE_RULE",
            name="Edge Case",
            description="Edge case validation",
            severity="HIGH",
            confidence="HIGH",
            title_template="Test on {asset}",
            description_template="Test on {asset}",
            recommendation_template="Review {asset}",
            required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
            min_finding_count=2,
            asset_grouping="per_asset",
            evidence_keys=("path",),
        )

    def make_finding(self, finding_id, asset, finding_type="EXPOSED_ENV"):
        return Finding(
            finding_id=finding_id,
            asset=asset,
            url=f"http://{asset}/",
            type=finding_type,
            severity="HIGH",
            confidence="HIGH",
            title="Unit test finding",
            description="Correlation edge case",
            evidence={"path": "/"},
            recommendation="Review exposure",
        )

    def test_empty_findings_returns_none(self):
        self.assertIsNone(check_rule_match(self.rule, []))

    def test_missing_required_type_returns_none(self):
        findings = [
            self.make_finding("F-2001", "one.example.com", "EXPOSED_ENV"),
            self.make_finding("F-2002", "one.example.com", "EXPOSED_ENV"),
        ]
        self.assertIsNone(check_rule_match(self.rule, findings))

    def test_minimum_finding_count_not_met_returns_none(self):
        findings = [
            self.make_finding("F-2001", "one.example.com", "EXPOSED_ENV"),
        ]
        self.assertIsNone(check_rule_match(self.rule, findings))

    def test_mixed_assets_returns_none(self):
        findings = [
            self.make_finding("F-2001", "one.example.com", "EXPOSED_ENV"),
            self.make_finding("F-2002", "two.example.com", "EXPOSED_GIT"),
        ]
        self.assertIsNone(check_rule_match(self.rule, findings))

    def test_empty_findings_returns_empty_dict(self):
        self.assertEqual(group_findings_by_asset([]), {})

    def test_findings_for_same_asset_are_grouped_together(self):
        findings = [
            self.make_finding("F-1001", "one.example.com"),
            self.make_finding("F-1002", "one.example.com"),
        ]

        grouped = group_findings_by_asset(findings)

        self.assertEqual(list(grouped), ["one.example.com"])
        self.assertEqual(
            [finding.finding_id for finding in grouped["one.example.com"]],
            ["F-1001", "F-1002"],
        )

    def test_findings_for_multiple_assets_are_separated(self):
        findings = [
            self.make_finding("F-1001", "one.example.com"),
            self.make_finding("F-1002", "two.example.com"),
            self.make_finding("F-1003", "one.example.com"),
        ]

        grouped = group_findings_by_asset(findings)

        self.assertEqual(set(grouped), {"one.example.com", "two.example.com"})
        self.assertEqual(
            [finding.finding_id for finding in grouped["one.example.com"]],
            ["F-1001", "F-1003"],
        )
        self.assertEqual(
            [finding.finding_id for finding in grouped["two.example.com"]],
            ["F-1002"],
        )
