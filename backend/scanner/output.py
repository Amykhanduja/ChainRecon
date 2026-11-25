from datetime import datetime, timezone
import json
import os
import tempfile
from typing import Any, Dict, List, Optional

from backend.logger import get_logger
from backend.scanner.models import Finding

logger = get_logger("scanner.output")


def save_findings(
    findings: List[Finding],
    asset_count: int,
    filepath: str,
    *,
    web_asset_count: Optional[int] = None,
) -> bool:
    """
    Safely and atomically writes scanner findings and run metadata to a JSON file.

    - Handles bare filenames (no directory component) as well as nested paths.
    - Validates all Finding objects and JSON serializability before touching disk.
    - Writes to a UTF-8 temporary file in the target directory, flushes/fsyncs,
      and atomically replaces filepath via os.replace() so existing output files
      are never corrupted if writing fails midway.
    """
    if not isinstance(filepath, str) or not filepath.strip():
        logger.error("Failed to save findings: filepath must be a non-empty string.")
        return False

    if (
        not isinstance(asset_count, int)
        or isinstance(asset_count, bool)
        or asset_count < 0
    ):
        logger.error("Failed to save findings: asset_count must be a non-negative integer.")
        return False

    if not isinstance(findings, list):
        logger.error("Failed to save findings: findings must be a list.")
        return False

    tmp_path: Optional[str] = None
    try:
        serialized_findings: List[Dict[str, Any]] = []
        for idx, item in enumerate(findings):
            if not isinstance(item, Finding):
                raise TypeError(
                    f"Element at index {idx} is not a Finding instance (got {type(item).__name__})."
                )
            serialized_findings.append(item.to_dict())

        metadata: Dict[str, Any] = {
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "asset_count": asset_count,
            "finding_count": len(serialized_findings),
        }
        if (
            web_asset_count is not None
            and isinstance(web_asset_count, int)
            and not isinstance(web_asset_count, bool)
            and web_asset_count >= 0
        ):
            metadata["web_asset_count"] = web_asset_count

        data = {
            "metadata": metadata,
            "findings": serialized_findings,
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
            prefix=".findings_",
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
            f"Successfully saved {len(serialized_findings)} findings to {filepath}"
        )
        return True
    except Exception as e:
        logger.error(f"Failed to save findings to {filepath}: {e}")
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        return False
