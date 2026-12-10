from dataclasses import dataclass, asdict
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone

@dataclass
class Asset:
    domain: str
    ip_address: Optional[str] = None
    ports: Optional[List[int]] = None
    services: Optional[Dict[int, str]] = None
    environment: Optional[str] = None
    web_technologies: Optional[List[str]] = None
    tls_info: Optional[Dict[str, Any]] = None
    cloud_storage: Optional[Dict[str, Any]] = None
    web: Optional[Dict[str, Any]] = None
    status: str = "unknown"
    discovery_sources: Optional[List[str]] = None
    discovered_at: str = ""

    def __post_init__(self):
        if not self.discovered_at:
            self.discovered_at = datetime.now(timezone.utc).isoformat()
        if self.discovery_sources is None:
            self.discovery_sources = ["manual"]
        if self.ports is None:
            self.ports = []
        if self.services is None:
            self.services = {}
        if self.web_technologies is None:
            self.web_technologies = []
        if self.tls_info is None:
            self.tls_info = {}
        if self.cloud_storage is None:
            self.cloud_storage = {}
        if self.web is None:
            self.web = {"available": False}

    def to_dict(self):
        return asdict(self)
