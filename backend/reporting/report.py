"""Unified report data construction for ChainRecon stages 1–3."""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List

from backend.correlation.engine import Correlation, correlation_to_dict
from backend.discovery.models import Asset
from backend.scanner.models import Finding


def build_report(
    assets: List[Asset],
    findings: List[Finding],
    correlations: List[Correlation],
) -> Dict[str, Any]:
    """Build a JSON-safe unified report from pipeline model objects."""
    collections = (
        ("assets", assets, Asset),
        ("findings", findings, Finding),
        ("correlations", correlations, Correlation),
    )

    for name, items, expected_type in collections:
        if not isinstance(items, list):
            raise TypeError(f"{name} must be a list.")
        for index, item in enumerate(items):
            if not isinstance(item, expected_type):
                raise TypeError(
                    f"{name}[{index}] must be an {expected_type.__name__} instance."
                )

    serialized_assets = [asset.to_dict() for asset in assets]
    serialized_findings = [finding.to_dict() for finding in findings]
    serialized_correlations = [
        correlation_to_dict(item) for item in correlations
    ]

    report: Dict[str, Any] = {
        "metadata": {
            "schema_version": 1,
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "asset_count": len(serialized_assets),
            "finding_count": len(serialized_findings),
            "correlation_count": len(serialized_correlations),
        },
        "assets": serialized_assets,
        "findings": serialized_findings,
        "correlations": serialized_correlations,
    }

    # Validate the complete report before any writer touches the filesystem.
    json.dumps(report, ensure_ascii=False, allow_nan=False)
    return report
