import re
from urllib.parse import urlparse

def normalize_hostname(hostname: str) -> str:
    """
    Normalizes a hostname:
    - lowercase
    - strip whitespace
    - remove trailing dot
    - extract hostname if it is a URL
    - remove wildcard prefix if present
    """
    hostname = hostname.strip().lower()
    
    # If it looks like a URL, parse it
    if "://" in hostname:
        try:
            parsed = urlparse(hostname)
            hostname = parsed.hostname or hostname
        except:
            pass
            
    # Remove port if present
    if ":" in hostname:
        hostname = hostname.split(":")[0]
        
    if hostname.endswith("."):
        hostname = hostname[:-1]
        
    if hostname.startswith("*."):
        hostname = hostname[2:]
        
    return hostname

def is_valid_subdomain(hostname: str, root_domain: str) -> bool:
    """
    Strictly validates if a hostname belongs to the root domain.
    Ensures domain boundaries are respected.
    """
    if not hostname or not root_domain:
        return False
        
    if hostname == root_domain:
        return True
        
    # Valid: sub.example.com -> must end with ".example.com"
    if hostname.endswith(f".{root_domain}"):
        return True
        
    return False
