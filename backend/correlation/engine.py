"""
Stage 3: Finding Correlation Engine

Implements deterministic, rule-based correlation logic to identify attack-chain
patterns from Stage 2 findings. Pure Python with zero external dependencies.
"""

import hashlib
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from backend.logger import get_logger
from backend.scanner.models import Finding

logger = get_logger("correlation.engine")

# Valid values for rule validation
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
VALID_CONFIDENCES = {"HIGH", "MEDIUM", "LOW"}
VALID_ASSET_GROUPINGS = {"per_asset"}
REQUIRED_RULE_FIELDS = (
    "rule_id", "name", "description", "severity", "confidence",
    "title_template", "description_template", "recommendation_template",
    "required_finding_types", "min_finding_count", "asset_grouping", "evidence_keys"
)


@dataclass(frozen=True)
class Correlation:
    """Represents a correlated attack-chain pattern."""
    correlation_id: str
    rule_id: str
    asset: str
    finding_ids: Tuple[str, ...]
    severity: str
    confidence: str
    title: str
    description: str
    evidence: Dict[str, Any]
    recommendation: str
    detected_at: str
    finding_evidence: Tuple[Dict[str, Any], ...] = ()


@dataclass(frozen=True)
class CorrelationRule:
    """Defines a correlation rule for finding patterns."""
    rule_id: str
    name: str
    description: str
    severity: str
    confidence: str
    title_template: str
    description_template: str
    recommendation_template: str
    required_finding_types: Tuple[str, ...]
    min_finding_count: int
    asset_grouping: str  # "per_asset" only; cross-asset correlation is not supported
    evidence_keys: Tuple[str, ...]
    required_evidence: Dict[str, Tuple[str, ...]] = field(default_factory=dict)

# Built-in correlation rules
BUILTIN_RULES: Tuple[CorrelationRule, ...] = (
    CorrelationRule(
        rule_id="ENV_AND_GIT_EXPOSURE",
        name="Environment File and Git Repository Exposure",
        description=(
            "Both an exposed .env file and an exposed .git directory are present "
            "on the same asset. The scanner has confirmed HTTP accessibility of "
            "both paths and a Git reference indicator, but has not retrieved "
            "repository contents or verified secret values. Actual contents and "
            "impact have not been verified."
        ),
        severity="CRITICAL",
        confidence="HIGH",
        title_template="Environment and Git Exposure on {asset}",
        description_template=(
            "The asset {asset} exposes both a .env configuration file and a .git "
            "directory. The .env file was confirmed accessible (HTTP 200) and may "
            "contain sensitive configuration. The .git directory was confirmed "
            "accessible with a valid Git reference indicator. The scanner has not "
            "retrieved repository contents or verified secret values. Actual "
            "contents and impact have not been verified."
        ),
        recommendation_template=(
            "Remove .env and .git directories from web-accessible paths. "
            "Rotate any secrets that may have been in the exposed .env file. "
            "Review Git history for additional exposed credentials. "
            "Review access logs for potential exploitation. "
            "Configure the web server to deny access to hidden files and "
            "version control directories."
        ),
        required_finding_types=("EXPOSED_ENV", "EXPOSED_GIT"),
        min_finding_count=2,
        asset_grouping="per_asset",
        evidence_keys=("path", "status_code", "content_type", "response_indicator"),
    ),
)


def load_correlation_rules(rules_path: str) -> List[CorrelationRule]:
    """
    Load correlation rules from JSON file.

    Falls back to built-in rules if file doesn't exist or is invalid.
    Validates all rules for required fields, types, and supported values.
    """
    import json
    import os

    if not os.path.exists(rules_path):
        logger.info(f"Rules file not found at {rules_path}, using built-in rules")
        return list(BUILTIN_RULES)

    try:
        with open(rules_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        if not isinstance(data, dict):
            raise TypeError("Root JSON must be an object")

        rules_list = data.get("rules")
        if not isinstance(rules_list, list):
            raise TypeError("'rules' must be a list")

        rules = []
        seen_rule_ids = set()

        for idx, rule_data in enumerate(rules_list):
            if not isinstance(rule_data, dict):
                raise TypeError(f"Rule at index {idx} must be an object")

            # Check required fields
            for field in REQUIRED_RULE_FIELDS:
                if field not in rule_data:
                    raise KeyError(f"Rule at index {idx} missing required field: {field}")

            rule_id = rule_data["rule_id"]
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ValueError(f"Rule at index {idx}: rule_id must be a non-empty string")
            if rule_id in seen_rule_ids:
                raise ValueError(f"Duplicate rule_id: {rule_id}")
            seen_rule_ids.add(rule_id)

            name = rule_data["name"]
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"Rule {rule_id}: name must be a non-empty string")

            description = rule_data["description"]
            if not isinstance(description, str):
                raise ValueError(f"Rule {rule_id}: description must be a string")

            severity = rule_data["severity"]
            if severity not in VALID_SEVERITIES:
                raise ValueError(
                    f"Rule {rule_id}: invalid severity '{severity}'. "
                    f"Must be one of {sorted(VALID_SEVERITIES)}"
                )

            confidence = rule_data["confidence"]
            if confidence not in VALID_CONFIDENCES:
                raise ValueError(
                    f"Rule {rule_id}: invalid confidence '{confidence}'. "
                    f"Must be one of {sorted(VALID_CONFIDENCES)}"
                )

            title_template = rule_data["title_template"]
            if not isinstance(title_template, str) or not title_template.strip():
                raise ValueError(f"Rule {rule_id}: title_template must be a non-empty string")

            description_template = rule_data["description_template"]
            if not isinstance(description_template, str) or not description_template.strip():
                raise ValueError(f"Rule {rule_id}: description_template must be a non-empty string")

            recommendation_template = rule_data["recommendation_template"]
            if not isinstance(recommendation_template, str) or not recommendation_template.strip():
                raise ValueError(f"Rule {rule_id}: recommendation_template must be a non-empty string")

            # Validate template formatting
            try:
                title_template.format(asset="test")
                description_template.format(asset="test")
                recommendation_template.format(asset="test")
            except (KeyError, IndexError, ValueError) as e:
                raise ValueError(f"Rule {rule_id}: template formatting error - {e}")
            required_finding_types = rule_data["required_finding_types"]
            if not isinstance(required_finding_types, list) or len(required_finding_types) == 0:
                raise ValueError(f"Rule {rule_id}: required_finding_types must be a non-empty list")
            for ft in required_finding_types:
                if not isinstance(ft, str) or not ft.strip():
                    raise ValueError(f"Rule {rule_id}: finding types must be non-empty strings")

            min_finding_count = rule_data.get("min_finding_count", 2)
            if not isinstance(min_finding_count, int) or isinstance(min_finding_count, bool) or min_finding_count < 1:
                raise ValueError(f"Rule {rule_id}: min_finding_count must be a positive integer")

            asset_grouping = rule_data.get("asset_grouping", "per_asset")
            if asset_grouping not in VALID_ASSET_GROUPINGS:
                raise ValueError(
                    f"Rule {rule_id}: invalid asset_grouping '{asset_grouping}'. "
                    f"Must be one of {sorted(VALID_ASSET_GROUPINGS)}"
                )

            evidence_keys = rule_data.get("evidence_keys", [])
            if not isinstance(evidence_keys, list):
                raise ValueError(f"Rule {rule_id}: evidence_keys must be a list")
            for ek in evidence_keys:
                if not isinstance(ek, str) or not ek.strip():
                    raise ValueError(f"Rule {rule_id}: evidence_keys must be non-empty strings")
            required_evidence_data = rule_data.get("required_evidence", {})

            if not isinstance(required_evidence_data, dict):
                raise ValueError(
                    f"Rule {rule_id}: required_evidence must be an object"
                )

            required_evidence = {}

            for finding_type, required_keys in required_evidence_data.items():
                if finding_type not in required_finding_types:
                    raise ValueError(
                        f"Rule {rule_id}: required_evidence contains "
                        f"unrequired finding type '{finding_type}'"
                    )

                if not isinstance(required_keys, list) or not required_keys:
                    raise ValueError(
                        f"Rule {rule_id}: required evidence for "
                        f"'{finding_type}' must be a non-empty list"
                    )

                if any(
                    not isinstance(key, str) or not key.strip()
                    for key in required_keys
                ):
                    raise ValueError(
                        f"Rule {rule_id}: required evidence keys must "
                        "be non-empty strings"
                    )

                if len(required_keys) != len(set(required_keys)):
                    raise ValueError(
                        f"Rule {rule_id}: duplicate required evidence "
                        f"keys for '{finding_type}'"
                    )

                required_evidence[finding_type] = tuple(required_keys)
            rule = CorrelationRule(
                rule_id=rule_id,
                name=name,
                description=description,
                severity=severity,
                confidence=confidence,
                title_template=title_template,
                description_template=description_template,
                recommendation_template=recommendation_template,
                required_finding_types=tuple(required_finding_types),
                min_finding_count=min_finding_count,
                asset_grouping=asset_grouping,
                evidence_keys=tuple(evidence_keys),
                required_evidence=required_evidence,
            )
            rules.append(rule)

        logger.info(f"Loaded {len(rules)} correlation rules from {rules_path}")
        return rules

    except (json.JSONDecodeError, KeyError, TypeError, ValueError, OSError, AttributeError) as e:
        logger.warning(f"Failed to load rules from {rules_path}: {type(e).__name__}: {e}, using built-in rules")
        return list(BUILTIN_RULES)


def group_findings_by_asset(findings: List[Finding]) -> Dict[str, List[Finding]]:
    """Group findings by their asset identifier."""
    grouped: Dict[str, List[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.asset, []).append(finding)
    return grouped


def check_rule_match(
    rule: CorrelationRule,
    asset_findings: List[Finding],
) -> Optional[Correlation]:
    """
    Check if a rule matches the given findings for a single asset.
    Returns a Correlation if matched, None otherwise.
    """
    # Reject findings belonging to multiple assets.
    if len({finding.asset for finding in asset_findings}) > 1:
        logger.warning("Correlation rule rejected: findings contain multiple assets.")
        return None

    # Filter findings by required types
    matching_findings = [
        f for f in asset_findings
        if f.type in rule.required_finding_types
    ]

    if len(matching_findings) < rule.min_finding_count:
        return None

    # Check that all required finding types are present
    found_types = {f.type for f in matching_findings}
    if not set(rule.required_finding_types).issubset(found_types):
        return None
    # Validate required evidence independently for each finding type.
    for finding in matching_findings:
        required_keys = rule.required_evidence.get(finding.type, ())

        for key in required_keys:
            value = finding.evidence.get(key)

            if value is None or value == "" or value == [] or value == {}:
                logger.debug(
                    "Correlation rule %s rejected: finding %s "
                    "is missing required evidence key %s",
                    rule.rule_id,
                    finding.finding_id,
                    key,
                )
                return None
    # Build evidence from matching findings
    evidence = {}
    for f in matching_findings:
        for key in rule.evidence_keys:
            if key in f.evidence:
                if key not in evidence:
                    evidence[key] = []
                evidence[key].append(deepcopy(f.evidence[key]))

    # Simplify single-item lists
    for key, value in evidence.items():
        if isinstance(value, list) and len(value) == 1:
            evidence[key] = value[0]

    # Build finding_evidence preserving per-finding provenance
    # Order by finding_id for deterministic output
    sorted_matching_findings = sorted(matching_findings, key=lambda f: f.finding_id)
    finding_evidence = tuple(
        {
            "finding_id": f.finding_id,
            "type": f.type,
            "url": f.url,
            "evidence": deepcopy(f.evidence),
        }
        for f in sorted_matching_findings
    )

    asset = asset_findings[0].asset if asset_findings else "unknown"

    # Generate correlation ID using stable SHA-256 digest
    finding_ids = tuple(sorted(f.finding_id for f in matching_findings))
    # Create deterministic input: rule_id + asset + sorted finding_ids
    id_input = f"{rule.rule_id}|{asset}|{'|'.join(finding_ids)}"
    digest = hashlib.sha256(id_input.encode("utf-8")).hexdigest()[:12]
    correlation_id = f"C-{rule.rule_id}-{asset}-{digest}"

    return Correlation(
        correlation_id=correlation_id,
        rule_id=rule.rule_id,
        asset=asset,
        finding_ids=finding_ids,
        severity=rule.severity,
        confidence=rule.confidence,
        title=rule.title_template.format(asset=asset),
        description=rule.description_template.format(asset=asset),
        evidence=evidence,
        recommendation=rule.recommendation_template.format(asset=asset),
        detected_at=datetime.now(timezone.utc).isoformat(),
        finding_evidence=finding_evidence,
    )


def correlate_findings(
    findings: List[Finding],
    rules: Optional[List[CorrelationRule]] = None,
) -> List[Correlation]:
    """
    Run correlation engine on a list of findings.

    Args:
        findings: List of Finding objects from Stage 2
        rules: Optional list of CorrelationRule objects. Uses built-in rules if None.

    Returns:
        List of Correlation objects representing detected attack-chain patterns.
    """
    if not findings:
        logger.info("No findings provided, skipping correlation")
        return []

    if rules is None:
        rules = list(BUILTIN_RULES)

    logger.info(f"Running correlation on {len(findings)} findings with {len(rules)} rules")

    # Group findings by asset
    grouped = group_findings_by_asset(findings)

    correlations = []
    for asset, asset_findings in grouped.items():
        for rule in rules:
            if rule.asset_grouping == "per_asset":
                match = check_rule_match(rule, asset_findings)
                if match:
                    correlations.append(match)
                    logger.info(f"Correlation detected: {match.correlation_id} ({rule.rule_id})")

    logger.info(f"Correlation complete: {len(correlations)} correlations found")
    return correlations


def correlation_to_dict(correlation: Correlation) -> Dict[str, Any]:
    """Convert a Correlation to a JSON-serializable dictionary."""
    return {
        "correlation_id": correlation.correlation_id,
        "rule_id": correlation.rule_id,
        "asset": correlation.asset,
        "finding_ids": list(correlation.finding_ids),
        "severity": correlation.severity,
        "confidence": correlation.confidence,
        "title": correlation.title,
        "description": correlation.description,
        "evidence": deepcopy(correlation.evidence),
        "recommendation": correlation.recommendation,
        "detected_at": correlation.detected_at,
        "finding_evidence": deepcopy(list(correlation.finding_evidence)),
    }
