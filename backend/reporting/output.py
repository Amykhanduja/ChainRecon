"""Atomic JSON output for unified ChainRecon reports."""

import json
import os
import tempfile
from typing import Any, Dict, Optional

from backend.logger import get_logger

logger = get_logger("reporting.output")


def save_report(report: Dict[str, Any], filepath: str) -> bool:
    """Validate and atomically save a unified JSON report."""
    if not isinstance(filepath, str) or not filepath.strip():
        logger.error("Failed to save report: filepath must be a non-empty string.")
        return False

    if not isinstance(report, dict):
        logger.error("Failed to save report: report must be a dictionary.")
        return False

    tmp_path: Optional[str] = None

    try:
        json_payload = json.dumps(
            report,
            indent=4,
            ensure_ascii=False,
            allow_nan=False,
        )

        parent_dir = os.path.dirname(filepath)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

        target_dir = parent_dir if parent_dir else "."

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_dir,
            prefix=".report_",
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

        logger.info("Successfully saved unified report to %s", filepath)
        return True

    except Exception as exc:
        logger.error("Failed to save report to %s: %s", filepath, exc)

        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

        return False


def save_html_report(html_content: str, filepath: str) -> bool:
    """Atomically save a rendered HTML report."""
    if not isinstance(filepath, str) or not filepath.strip():
        logger.error("Failed to save HTML report: invalid filepath.")
        return False

    if not isinstance(html_content, str) or not html_content.strip():
        logger.error("Failed to save HTML report: content must be non-empty.")
        return False

    tmp_path: Optional[str] = None

    try:
        parent_dir = os.path.dirname(filepath)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

        target_dir = parent_dir if parent_dir else "."

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_dir,
            prefix=".html_report_",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write(html_content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        os.replace(tmp_path, filepath)
        tmp_path = None

        logger.info("Successfully saved HTML report to %s", filepath)
        return True

    except Exception as exc:
        logger.error("Failed to save HTML report to %s: %s", filepath, exc)

        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

        return False
