import json
import urllib.request
import urllib.error
from typing import List
from backend.logger import get_logger

logger = get_logger("discovery.crtsh")

def query_crtsh(root_domain: str, timeout: int = 15) -> List[str]:
    """
    Queries crt.sh JSON endpoint for certificate-associated hostnames.
    """
    logger.info(f"Querying crt.sh for {root_domain}...")
    url = f"https://crt.sh/?q=%.{root_domain}&output=json"
    
    req = urllib.request.Request(url, headers={"User-Agent": "ChainRecon-Discovery/1.0"})
    
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            if response.getcode() != 200:
                logger.warning(f"crt.sh returned status code {response.getcode()}")
                return []
                
            body = response.read().decode('utf-8')
            if not body:
                return []
                
            data = json.loads(body)
            
            hostnames = set()
            for entry in data:
                name_value = entry.get("name_value", "")
                # name_value can contain multiple hostnames separated by newlines
                for name in name_value.splitlines():
                    if name.strip():
                        hostnames.add(name.strip())
                        
            logger.info(f"crt.sh found {len(hostnames)} results for {root_domain}.")
            return list(hostnames)
            
    except urllib.error.URLError as e:
        logger.warning(f"Failed to connect to crt.sh: {e.reason}")
        return []
    except json.JSONDecodeError:
        logger.warning("crt.sh returned invalid JSON.")
        return []
    except Exception as e:
        logger.error(f"Unexpected error querying crt.sh: {e}")
        return []
