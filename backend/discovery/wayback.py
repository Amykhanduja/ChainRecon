import json
import urllib.request
import urllib.error
from typing import List
from backend.logger import get_logger
from backend.discovery.normalization import normalize_hostname

logger = get_logger("discovery.wayback")

def query_wayback(root_domain: str, timeout: int = 20) -> List[str]:
    """
    Queries Wayback Machine CDX API for historical URLs and extracts hostnames.
    """
    logger.info(f"Querying Wayback Machine for {root_domain}...")
    url = f"https://web.archive.org/cdx/search/cdx?url=*.{root_domain}/*&output=json&fl=original&collapse=urlkey"
    
    req = urllib.request.Request(url, headers={"User-Agent": "ChainRecon-Discovery/1.0"})
    
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            if response.getcode() != 200:
                logger.warning(f"Wayback Machine returned status code {response.getcode()}")
                return []
                
            body = response.read().decode('utf-8')
            if not body:
                return []
                
            data = json.loads(body)
            # data is a list of lists: [["original"], ["http://test.example.com/foo"], ...]
            if not data or len(data) < 2:
                return []
                
            hostnames = set()
            for row in data[1:]: # Skip header row
                if row and row[0]:
                    original_url = row[0]
                    # Extract just the hostname part to limit memory usage
                    hostname = normalize_hostname(original_url)
                    if hostname:
                        hostnames.add(hostname)
                        
            logger.info(f"Wayback Machine found {len(hostnames)} unique hostnames for {root_domain}.")
            return list(hostnames)
            
    except urllib.error.URLError as e:
        logger.warning(f"Failed to connect to Wayback Machine: {e.reason}")
        return []
    except json.JSONDecodeError:
        logger.warning("Wayback Machine returned invalid JSON.")
        return []
    except Exception as e:
        logger.error(f"Unexpected error querying Wayback Machine: {e}")
        return []
