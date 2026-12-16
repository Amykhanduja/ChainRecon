import re

from backend.scanner.models import Finding
from backend.utils.http import safe_request
from backend.logger import get_logger

logger = get_logger("scanner.checks.backup_database_exposure")

BACKUP_PATHS = [
    "backup.sql",
    "db.sql",
    "database.sql",
    "dump.sql",
    "backup.zip",
    "backup.tar.gz",
    "backup.tgz",
    "backup.rar",
    "db.zip",
    "data.sql",
    "dump.zip",
    "backup.sql.gz",
    ".sql",
    ".bak",
    "config.php.bak",
    "wp-config.php.bak",
]

# Require recognizable SQL statement structure, not generic keywords.
_IDENTIFIER = (
    r"(?:`[^`\r\n]+`|\"[^\"\r\n]+\"|\[[^\]\r\n]+\]|"
    r"[A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)?)"
)

_SQL_SIGNATURES = (
    (
        "CREATE TABLE",
        re.compile(
            rf"^[ \t]*CREATE\s+(?:TEMPORARY\s+)?TABLE\s+"
            rf"(?:IF\s+NOT\s+EXISTS\s+)?{_IDENTIFIER}\s*\(",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "INSERT INTO",
        re.compile(
            rf"^[ \t]*INSERT\s+INTO\s+{_IDENTIFIER}"
            rf"(?:\s*\([^;\r\n]*\))?\s+"
            rf"(?:VALUES\b|SELECT\b|SET\b)",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
)



def _detect_sql_dump_signature(content: str):
    """Return a strong SQL dump signature, or None."""
    if not isinstance(content, str) or not content.strip():
        return None

    normalized = content.lstrip().lower()
    if (
        normalized.startswith(("<!doctype html", "<html", "<head", "<body"))
        or "<html" in normalized[:512]
    ):
        return None

    # Ignore blank lines and recognized SQL dump comments.
    meaningful_lines = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("--", "/*", "*", "*/")):
            continue
        meaningful_lines.append(stripped)

    if not meaningful_lines:
        return None

    # A genuine SQL dump should begin with SQL syntax, not explanatory prose.
    first_line = meaningful_lines[0]
    if not re.match(
        r"^(?:SET|CREATE|INSERT|REPLACE|DROP|ALTER|LOCK|UNLOCK|"
        r"USE|BEGIN|COMMIT|START TRANSACTION)\b",
        first_line,
        re.IGNORECASE,
    ):
        return None

    for signature, pattern in _SQL_SIGNATURES:
        if pattern.search(content):
            return signature

    return None


def check_backup_database_exposure(
    domain: str, web_info: dict, asset: dict
) -> list:
    findings = []

    base_url = web_info.get("url") if isinstance(web_info, dict) else None
    if not isinstance(base_url, str) or not base_url.strip():
        logger.debug("Skipping backup checks: missing or invalid base URL.")
        return findings

    base_url = base_url.rstrip("/")
    app_config = web_info.get("app_config")
    if app_config is None:
        logger.warning("Skipping backup checks: missing AppConfig.")
        return findings

    for path in BACKUP_PATHS:
        check_url = f"{base_url}/{path}"

        try:
            resp = safe_request(
                check_url,
                "GET",
                timeout=5,
                app_config=app_config,
            )

            if not resp or resp.get("status_code") != 200:
                continue

            content_sample = resp.get("body", "")[:1024]
            signature = _detect_sql_dump_signature(content_sample)

            if not signature:
                continue

            findings.append(
                Finding(
                    finding_id="",
                    asset=domain,
                    url=check_url,
                    type="BACKUP_DATABASE_EXPOSURE",
                    severity="HIGH",
                    confidence="HIGH",
                    title="Publicly Accessible Backup or Database File",
                    description=(
                        f"Publicly accessible SQL backup content detected "
                        f"at {check_url}."
                    ),
                    evidence={
                        "path": path,
                        "content_signature": signature,
                    },
                    recommendation=(
                        "Remove or restrict access to backup and database "
                        "files. Ensure they are not served from the web root."
                    ),
                )
            )

        except Exception as e:
            logger.debug(f"Error checking {check_url}: {e}")

    return findings
