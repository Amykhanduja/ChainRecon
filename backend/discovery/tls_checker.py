import ssl
import socket
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from urllib.parse import urlparse
from backend.config import AppConfig
from backend.discovery.models import Asset
from backend.logger import get_logger
from backend.utils.http import resolve_and_validate_host
from cryptography import x509
from cryptography.hazmat.backends import default_backend

logger = get_logger("discovery.tls_checker")

def _get_name_string(name_obj: x509.Name) -> str:
    """
    Parses a cryptography x509 Name object into a comma-separated string.
    """
    parts = []
    for attr in name_obj:
        oid_name = attr.oid._name if attr.oid._name else attr.oid.dotted_string
        parts.append(f"{oid_name}={attr.value}")
    return ", ".join(parts)

def fetch_tls_info(hostname: str, port: int = 443, timeout: int = 3, config: Optional[AppConfig] = None) -> Dict[str, Any]:
    """
    Connects to the given hostname and port using TLS to retrieve certificate
    and connection metadata safely. Does not verify the certificate during retrieval
    to ensure we can collect metadata even from expired or self-signed certs.

    Uses resolve_and_validate_host for DNS resolution with pinned IP connection
    to prevent DNS rebinding and ensure all resolved IPs are policy-compliant.

    Args:
        hostname: Target hostname
        port: Target port (default 443)
        timeout: Connection timeout in seconds
        config: Required AppConfig for scope authorization checks.
                Without config, no network connection is attempted (fail-closed).

    Returns:
        Dictionary with TLS certificate information
    """
    # Fail closed: require explicit AppConfig with authorization
    if config is None:
        logger.debug(f"No AppConfig provided for {hostname}:{port}, skipping TLS check (fail-closed)")
        return {"available": False, "error": "scope_rejected"}

    # Check scope authorization before connecting
    if not config.is_authorized(hostname):
        logger.debug(f"Hostname {hostname} not authorized by scope, skipping TLS check")
        return {"available": False, "error": "scope_rejected"}

    # Resolve hostname with full IP validation and pinning
    # This replaces the direct socket.create_connection call to prevent DNS rebinding
    validated_ips = resolve_and_validate_host(
        hostname,
        port,
        allow_local_lab=config.allow_local_lab,
        local_lab_networks=config.local_lab_allowed_networks,
    )

    if not validated_ips:
        logger.debug(f"DNS resolution or IP validation failed for {hostname}:{port}")
        return {"available": False, "error": "dns_or_policy_rejected"}

    # Use the first validated IP for pinned connection
    pinned_ip = validated_ips[0]

    context = ssl.create_default_context()
    # We disable verification specifically to collect metadata on self-signed/expired certs.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    tls_data: Dict[str, Any] = {
        "available": False
    }

    try:
        # Connect to the pinned IP while preserving SNI for hostname verification
        with socket.create_connection((pinned_ip, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                tls_version = ssock.version()

                if der_cert:
                    cert = x509.load_der_x509_certificate(der_cert, default_backend())

                    subject = _get_name_string(cert.subject)
                    issuer = _get_name_string(cert.issuer)

                    # Cryptography < 42 uses not_valid_after (naive), >= 42 uses not_valid_after_utc
                    if hasattr(cert, 'not_valid_after_utc'):
                        not_after = cert.not_valid_after_utc
                        not_before = cert.not_valid_before_utc
                    else:
                        not_after = cert.not_valid_after
                        not_before = cert.not_valid_before
                        # Older versions return naive UTC datetimes; attach timezone explicitly
                        if not_after.tzinfo is None:
                            not_after = not_after.replace(tzinfo=timezone.utc)
                        if not_before.tzinfo is None:
                            not_before = not_before.replace(tzinfo=timezone.utc)

                    now = datetime.now(timezone.utc)
                    expired = now > not_after

                    tls_data["available"] = True
                    tls_data["version"] = tls_version
                    tls_data["certificate"] = {
                        "subject": subject,
                        "issuer": issuer,
                        "not_before": not_before.isoformat(),
                        "not_after": not_after.isoformat(),
                        "expired": expired
                    }

    except (socket.timeout, ConnectionRefusedError, socket.gaierror, ssl.SSLError, OSError) as e:
        logger.debug(f"Failed to establish TLS connection to {hostname}:{port} (pinned IP {pinned_ip}) - {e}")

    return tls_data

def enrich_asset_with_tls(asset: Asset, timeout: int = 3, config: Optional[AppConfig] = None) -> None:
    """
    Checks if an asset has an available HTTPS service and populates its tls_info.

    Args:
        asset: Asset to enrich with TLS info
        timeout: Connection timeout in seconds
        config: Required AppConfig for scope authorization checks.
                Missing or unauthorized config causes fail-closed rejection (no network connection attempted).
    """
    # Only connect if web is available and it's HTTPS
    if not asset.web or not asset.web.get("available"):
        return

    url = asset.web.get("url", "")
    if not url.startswith("https://"):
        return

    parsed = urlparse(url)
    hostname = parsed.hostname
    port = parsed.port or 443

    if not hostname:
        return

    logger.debug(f"Fetching TLS info for {hostname}:{port}")
    asset.tls_info = fetch_tls_info(hostname, port, timeout=timeout, config=config)
