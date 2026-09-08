import urllib.request
import urllib.error
import re
import time
from typing import Dict, List, Set, Any
from backend.discovery.models import Asset
from backend.logger import get_logger

logger = get_logger("discovery.fingerprint")

HEADER_SIGNATURES = [
    ("Server", r"(?i)apache", "Apache (Server header)"),
    ("Server", r"(?i)nginx", "Nginx (Server header)"),
    ("Server", r"(?i)iis", "IIS (Server header)"),
    ("X-Powered-By", r"(?i)php", "PHP (X-Powered-By header)"),
    ("X-Powered-By", r"(?i)asp\.net", "ASP.NET (X-Powered-By header)"),
    ("Set-Cookie", r"(?i)django", "Django (Cookie)"),
    ("Set-Cookie", r"(?i)laravel", "Laravel (Cookie)"),
    ("Set-Cookie", r"(?i)session_id", "Generic Session (Cookie)"),
    ("Server", r"(?i)python", "Python (Server header)"),
]

HTML_SIGNATURES = [
    (r'(?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\'][^"\'>]*WordPress', "WordPress (meta generator)"),
    (r'(?i)<div[^>]+id=["\']___gatsby', "Gatsby (HTML id)"),
    (r'(?i)<div[^>]+id=["\']__next', "Next.js (HTML id)"),
    (r'(?i)data-reactroot', "React (HTML attribute)"),
    (r'(?i)data-v-[a-z0-9]+', "Vue.js (scoped attribute)"),
]

def analyze_web_response(headers: Dict[str, str], html_body: str) -> List[str]:
    """
    Offline analysis of HTTP headers and HTML body to detect web technologies.
    Returns a list of structured indicator strings.
    """
    detected: Set[str] = set()
    
    # Normalize headers for case-insensitive lookup, but keep original values for regex
    # Some responses might have multiple headers with same name (like Set-Cookie), 
    # but dict usually overwrites. We handle what we have.
    norm_headers = {k.lower(): v for k, v in headers.items()}
    
    # Check headers
    for header_name, pattern, tech in HEADER_SIGNATURES:
        val = norm_headers.get(header_name.lower())
        if val and re.search(pattern, str(val)):
            detected.add(tech)
            
    # Check HTML
    if html_body:
        for pattern, tech in HTML_SIGNATURES:
            if re.search(pattern, html_body):
                detected.add(tech)
                
    return sorted(list(detected))

def _safe_fetch_web_content(url: str, timeout: int = 5) -> tuple[Dict[str, str], str]:
    """
    Performs a safe, read-only GET request to fetch headers and body.
    Returns (headers_dict, html_body)
    """
    req = urllib.request.Request(url, method="GET", headers={
        "User-Agent": "ChainRecon-Discovery-Fingerprint/1.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    })
    
    headers: Dict[str, str] = {}
    html_body = ""
    
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            # Safely extract headers (combining multiples like Set-Cookie is supported by HTTPMessage in Python, but we'll take string representation)
            for k, v in response.getheaders():
                # Append if multiple (e.g. Set-Cookie)
                if k.lower() in headers:
                    headers[k.lower()] += f"; {v}"
                else:
                    headers[k.lower()] = v
                    
            # Read safely up to 2MB to prevent memory exhaustion on huge files
            body_bytes = response.read(2 * 1024 * 1024)
            html_body = body_bytes.decode('utf-8', errors='ignore')
            
    except Exception as e:
        logger.debug(f"Failed to fetch content from {url}: {e}")
        
    return headers, html_body

def fingerprint_asset(asset: Asset) -> None:
    """
    Examines an asset's web availability and applies technology fingerprinting.
    Uses existing probe info, and makes a single safe GET request if necessary.
    Updates the asset.web_technologies field in-place.
    """
    if not asset.web or not asset.web.get("available") or not asset.web.get("url"):
        return
        
    url = asset.web.get("url")
    
    # Fetch content
    logger.debug(f"Fingerprinting {url}")
    headers, html_body = _safe_fetch_web_content(url)
    
    # If the GET request failed completely, we can still fall back to the HEAD info 
    # captured during the initial http probe.
    if not headers and not html_body:
        fallback_headers = {}
        if asset.web.get("server"):
            fallback_headers["server"] = asset.web["server"]
        headers = fallback_headers

    detected = analyze_web_response(headers, html_body)
    
    if detected:
        if asset.web_technologies is None:
            asset.web_technologies = []
        # Merge without duplicates
        existing = set(asset.web_technologies)
        for d in detected:
            if d not in existing:
                asset.web_technologies.append(d)
        logger.info(f"Detected technologies for {url}: {', '.join(detected)}")
