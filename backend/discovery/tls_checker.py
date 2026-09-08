import ssl
import socket
from datetime import datetime, timezone
from typing import Dict, Any
from urllib.parse import urlparse
from backend.discovery.models import Asset
from backend.logger import get_logger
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

def fetch_tls_info(hostname: str, port: int = 443, timeout: int = 3) -> Dict[str, Any]:
    """
    Connects to the given hostname and port using TLS to retrieve certificate 
    and connection metadata safely. Does not verify the certificate during retrieval 
    to ensure we can collect metadata even from expired or self-signed certs.
    """
    context = ssl.create_default_context()
    # We disable verification specifically to collect metadata on self-signed/expired certs.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    tls_data: Dict[str, Any] = {
        "available": False
    }
    
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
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
                        now = datetime.now(timezone.utc)
                    else:
                        not_after = cert.not_valid_after
                        not_before = cert.not_valid_before
                        now = datetime.utcnow()
                        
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
        logger.debug(f"Failed to establish TLS connection to {hostname}:{port} - {e}")
        
    return tls_data

def enrich_asset_with_tls(asset: Asset, timeout: int = 3) -> None:
    """
    Checks if an asset has an available HTTPS service and populates its tls_info.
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
    asset.tls_info = fetch_tls_info(hostname, port, timeout=timeout)
