from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import re
from typing import Any, Dict, Tuple

from backend.utils.http import parse_and_validate_url

VALID_SEVERITIES: Tuple[str, ...] = (
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO",
    "INFORMATIONAL",
)

VALID_CONFIDENCES: Tuple[str, ...] = (
    "HIGH",
    "MEDIUM",
    "LOW",
)

# Evidence keys prohibited to prevent accidental storage of secrets, cookies, or full bodies
PROHIBITED_EVIDENCE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "secret_key",
        "private_key",
        "api_key",
        "access_token",
        "refresh_token",
        "auth_token",
        "authorization",
        "cookie",
        "cookies",
        "set-cookie",
        "set_cookie",
        "raw_cookie",
        "raw_body",
        "full_body",
        "response_body",
    }
)

MAX_EVIDENCE_STRING_LENGTH: int = 2048

_FINDING_TYPE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_FINDING_ID_RE = re.compile(r"^F-\d{4,}$")


def normalize_utc_timestamp(value: str) -> str:
    """
    Validates and normalizes an ISO-8601 timestamp string to a timezone-aware
    UTC ISO-8601 string (ending with +00:00). If value is empty, returns the
    current UTC timestamp.
    """
    if not isinstance(value, str):
        raise ValueError("detected_at must be a string.")

    cleaned = value.strip()
    if not cleaned:
        return datetime.now(timezone.utc).isoformat()

    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"

    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as e:
        raise ValueError(f"Invalid ISO-8601 timestamp for detected_at: {value!r}") from e

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)

    return dt.isoformat()


def _validate_evidence_structure(obj: Any, _depth: int = 0) -> None:
    """
    Recursively verifies that evidence does not contain prohibited secret keys
    or excessively large string dumps.
    """
    if _depth > 10:
        raise ValueError("Evidence structure exceeds maximum nesting depth.")

    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str) or not k.strip():
                raise ValueError("Evidence dictionary keys must be non-empty strings.")
            if k.strip().lower() in PROHIBITED_EVIDENCE_KEYS:
                raise ValueError(
                    f"Prohibited sensitive key {k!r} is not permitted in finding evidence."
                )
            _validate_evidence_structure(v, _depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _validate_evidence_structure(item, _depth + 1)
    elif isinstance(obj, str):
        if len(obj) > MAX_EVIDENCE_STRING_LENGTH:
            raise ValueError(
                f"Evidence string value exceeds maximum safe length ({MAX_EVIDENCE_STRING_LENGTH})."
            )


@dataclass
class Finding:
    finding_id: str
    asset: str
    url: str
    type: str
    severity: str
    confidence: str
    title: str
    description: str
    evidence: Dict[str, Any]
    recommendation: str
    detected_at: str = ""

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """
        Validates and normalizes all Finding fields in-place.
        Raises ValueError or TypeError if any field is invalid or unsafe.
        """
        if not isinstance(self.finding_id, str):
            raise ValueError("finding_id must be a string.")
        self.finding_id = self.finding_id.strip()
        if self.finding_id and not _FINDING_ID_RE.match(self.finding_id):
            raise ValueError(f"Invalid finding_id format: {self.finding_id!r}")

        if not isinstance(self.asset, str) or not self.asset.strip():
            raise ValueError("asset must be a non-empty string.")
        self.asset = self.asset.strip().lower()

        if not isinstance(self.url, str) or not self.url.strip():
            raise ValueError("url must be a non-empty string.")
        parsed_url = parse_and_validate_url(self.url.strip())
        if parsed_url is None:
            raise ValueError(f"Invalid or unsafe finding URL: {self.url!r}")
        self.url = self.url.strip()

        if not isinstance(self.type, str) or not self.type.strip():
            raise ValueError("type must be a non-empty string.")
        self.type = self.type.strip().upper()
        if not _FINDING_TYPE_RE.match(self.type):
            raise ValueError(f"Invalid finding type identifier: {self.type!r}")

        if not isinstance(self.severity, str) or not self.severity.strip():
            raise ValueError("severity must be a non-empty string.")
        self.severity = self.severity.strip().upper()
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity {self.severity!r}. Must be one of {VALID_SEVERITIES}."
            )

        if not isinstance(self.confidence, str) or not self.confidence.strip():
            raise ValueError("confidence must be a non-empty string.")
        self.confidence = self.confidence.strip().upper()
        if self.confidence not in VALID_CONFIDENCES:
            raise ValueError(
                f"Invalid confidence {self.confidence!r}. Must be one of {VALID_CONFIDENCES}."
            )

        for field_name in ("title", "description", "recommendation"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{field_name} must be a non-empty string.")
            setattr(self, field_name, val.strip())

        if not isinstance(self.evidence, dict):
            raise ValueError("evidence must be a dictionary.")

        _validate_evidence_structure(self.evidence)

        try:
            json.dumps(self.evidence, allow_nan=False)
        except (TypeError, ValueError, OverflowError) as e:
            raise ValueError(f"evidence is not JSON-serializable: {e}") from e

        self.detected_at = normalize_utc_timestamp(self.detected_at)

    def to_dict(self) -> Dict[str, Any]:
        self.validate()
        return asdict(self)
