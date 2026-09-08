import urllib.request
import urllib.error
import re
from typing import Dict, Any, Optional
from backend.discovery.models import Asset
from backend.logger import get_logger

logger = get_logger("discovery.cloud_storage")

CLOUD_PROVIDERS = [
    {
        "provider": "AWS S3",
        "domain_regex": r"(?i)(\.s3(-\w+)?\.amazonaws\.com|\.s3-website(-\w+)?\.amazonaws\.com)$",
        "header_key": "server",
        "header_regex": r"(?i)AmazonS3"
    },
    {
        "provider": "Google Cloud Storage",
        "domain_regex": r"(?i)\.storage\.googleapis\.com$",
        "header_key": "server",
        "header_regex": r"(?i)UploadServer"
    },
    {
        "provider": "Azure Blob Storage",
        "domain_regex": r"(?i)\.blob\.core\.windows\.net$",
        "header_key": "server",
        "header_regex": r"(?i)Windows-Azure-Blob"
    }
]

def _identify_provider_by_domain(domain: str) -> Optional[str]:
    for cp in CLOUD_PROVIDERS:
        if re.search(cp["domain_regex"], domain):
            return cp["provider"]
    return None

def _identify_provider_by_headers(headers: Dict[str, str]) -> Optional[str]:
    # Normalizing to lower case
    lower_headers = {k.lower(): v for k, v in headers.items()}
    for cp in CLOUD_PROVIDERS:
        key = cp["header_key"]
        if key in lower_headers and re.search(cp["header_regex"], lower_headers[key]):
            return cp["provider"]
    return None

def check_cloud_storage(asset: Asset, timeout: int = 5) -> None:
    """
    Checks if a discovered asset is a cloud storage endpoint and attempts 
    a safe metadata request to determine public exposure.
    """
    provider = _identify_provider_by_domain(asset.domain)
    
    # If not identified by domain, try identifying by existing HTTP probe headers if web is available
    if not provider and asset.web and asset.web.get("available"):
        # Synthesize a headers dictionary from the stored 'server' info 
        # (Assuming http_probe.py populated 'server' in web dict)
        server_val = asset.web.get("server")
        if server_val:
            provider = _identify_provider_by_headers({"server": server_val})
            
    if not provider:
        return
        
    logger.info(f"Potential {provider} endpoint identified: {asset.domain}")
    
    endpoint_url = asset.web.get("url") if (asset.web and asset.web.get("url")) else f"https://{asset.domain}"
    
    # Safe HEAD request to check accessibility
    req = urllib.request.Request(endpoint_url, method="HEAD", headers={
        "User-Agent": "ChainRecon-Cloud-Probe/1.0"
    })
    
    publicly_accessible = False
    evidence = "Unknown"
    status_code = None
    headers_found = {}
    
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            status_code = response.getcode()
            evidence = f"HTTP {status_code} OK (Public access permitted)"
            publicly_accessible = True
            
            # Extract relevant headers for evidence
            for k, v in response.getheaders():
                headers_found[k.lower()] = v
                
    except urllib.error.HTTPError as e:
        status_code = e.code
        if e.code in (401, 403):
            evidence = f"HTTP {e.code} (Access Denied/Private)"
            publicly_accessible = False
        elif e.code == 404:
            evidence = f"HTTP 404 (Bucket/Endpoint not found or hidden)"
            publicly_accessible = False
        else:
            evidence = f"HTTP {e.code} (Unexpected response)"
            
        for k, v in e.headers.items():
            headers_found[k.lower()] = v
            
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        evidence = f"Connection failed: {str(e)}"
        
    except Exception as e:
        evidence = f"Unexpected error: {str(e)}"
        
    # If the domain check didn't definitively identify the provider but we got a response,
    # let's confirm the provider via the headers just to be sure
    confirmed_provider = _identify_provider_by_headers(headers_found) or provider
    
    asset.cloud_storage = {
        "detected": True,
        "provider": confirmed_provider,
        "endpoint": endpoint_url,
        "status_code": status_code,
        "publicly_accessible": publicly_accessible,
        "evidence": evidence
    }
