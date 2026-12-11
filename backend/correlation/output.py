"""
Stage 3: Correlation Output Module

Provides atomic write functionality for correlation results, following
the same pattern as backend.scanner.output.save_findings.
"""

from datetime import datetime, timezone
import json
import os
import tempfile
from typing import Any, Dict, List, Optional

from backend.logger import get_logger
from backend.correlation.engine import Correlation, correlation_to_dict

logger = get_logger("correlation.output")


def save_correlations(
    correlations: List[Correlation],
    finding_count: int,
    filepath: str,
    *,
    asset_count: Optional[int] = None,
) -> bool:
    """
    Safely and atomically writes correlation results and run metadata to a JSON file.

    - Handles bare filenames (no directory component) as well as nested paths.
    - Validates all Correlation objects and JSON serializability before touching disk.
    - Writes to a UTF-8 temporary file in the target directory, flushes/fsyncs,
      and atomically replaces filepath via os.replace() so existing output files
      are never corrupted if writing fails midway.
    """
    if not isinstance(filepath, str) or not filepath.strip():
        logger.error("Failed to save correlations: filepath must be a non-empty string.")
        return False

    if (
        not isinstance(finding_count, int)
        or isinstance(finding_count, bool)
        or finding_count < 0
    ):
        logger.error("Failed to save correlations: finding_count must be a non-negative integer.")
        return False

    if not isinstance(correlations, list):
        logger.error("Failed to save correlations: correlations must be a list.")
        return False

    if (
        asset_count is not None
        and (
            not isinstance(asset_count, int)
            or isinstance(asset_count, bool)
            or asset_count < 0
        )
    ):
        logger.error("Failed to save correlations: asset_count must be a non-negative integer.")
        return False

    tmp_path: Optional[str] = None
    try:
        serialized_correlations: List[Dict[str, Any]] = []
        for idx, item in enumerate(correlations):
            if not isinstance(item, Correlation):
                raise TypeError(
                    f"Element at index {idx} is not a Correlation instance (got {type(item).__name__})."
                )
            serialized_correlations.append(correlation_to_dict(item))

        metadata: Dict[str, Any] = {
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "finding_count": finding_count,
            "correlation_count": len(serialized_correlations),
        }
        if (
            asset_count is not None
            and isinstance(asset_count, int)
            and not isinstance(asset_count, bool)
            and asset_count >= 0
        ):
            metadata["asset_count"] = asset_count

        data = {
            "metadata": metadata,
            "correlations": serialized_correlations,
        }

        # Pre-serialize in memory to guarantee complete, valid JSON before touching disk
        json_payload = json.dumps(data, indent=4, ensure_ascii=False, allow_nan=False)

        parent_dir = os.path.dirname(filepath)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
        target_dir = parent_dir if parent_dir else "."

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_dir,
            prefix=".correlations_",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write(json_payload)
            tmp_file.write("\n")
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        os.replace(tmp_path, filepath)
        tmp_path = None

        logger.info(
            f"Successfully saved {len(serialized_correlations)} correlations to {filepath}"
        )
        return True
    except Exception as e:
        logger.error(f"Failed to save correlations to {filepath}: {e}")
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        return False