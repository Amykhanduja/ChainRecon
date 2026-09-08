import urllib.request
import urllib.error
import time
from typing import Dict, Any, Optional
from backend.logger import get_logger

logger = get_logger("discovery.http_probe")

def _make_request(url: str, timeout: int = 3) -> Optional[Dict[str, Any]]:
    """
    Makes a simple HEAD request to the given URL to gather basic HTTP information.
    """
    start_time = time.time()
    
    # We use a custom Request to specify HEAD and a generic User-Agent
    # to avoid being blocked by simple bot protections.
    req = urllib.request.Request(url, method="HEAD", headers={
        "User-Agent": "ChainRecon-Discovery-Probe/1.0"
    })
    
    try:
        # We don't want to follow redirects automatically so we can capture the redirect location
        class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def http_error_302(self, req, fp, code, msg, headers):
                return urllib.error.HTTPError(req.full_url, code, msg, headers, fp)
            http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

        opener = urllib.request.build_opener(NoRedirectHandler)
        
        with opener.open(req, timeout=timeout) as response:
            duration = time.time() - start_time
            return {
                "available": True,
                "url": url,
                "status_code": response.getcode(),
                "server": response.headers.get("Server"),
                "content_type": response.headers.get("Content-Type"),
                "redirect_location": None,
                "protocol": url.split("://")[0],
                "response_time_ms": int(duration * 1000)
            }
            
    except urllib.error.HTTPError as e:
        duration = time.time() - start_time
        # HTTPError is raised for 4xx, 5xx, and redirects because of our NoRedirectHandler
        result = {
            "available": True,
            "url": url,
            "status_code": e.code,
            "server": e.headers.get("Server"),
            "content_type": e.headers.get("Content-Type"),
            "redirect_location": e.headers.get("Location") if e.code in (301, 302, 303, 307, 308) else None,
            "protocol": url.split("://")[0],
            "response_time_ms": int(duration * 1000)
        }
        return result
    except (urllib.error.URLError, TimeoutError, ConnectionResetError, ConnectionRefusedError) as e:
        logger.debug(f"Connection failed to {url}: {e}")
        return None
    except Exception as e:
        logger.debug(f"Unexpected error when probing {url}: {e}")
        return None

def probe_http(domain: str) -> Dict[str, Any]:
    """
    Probes a domain for HTTP/HTTPS availability.
    Tries HTTPS first, falls back to HTTP.
    """
    https_url = f"https://{domain}"
    http_url = f"http://{domain}"
    
    logger.debug(f"Probing HTTPS for {domain}")
    result = _make_request(https_url)
    
    if result:
        return result
        
    logger.debug(f"HTTPS unavailable, probing HTTP for {domain}")
    result = _make_request(http_url)
    
    if result:
        return result
        
    return {"available": False}
