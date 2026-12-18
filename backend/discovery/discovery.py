from typing import List, Set, Dict, Optional
from backend.config import AppConfig
from backend.discovery.models import Asset
from backend.discovery.dns_resolver import resolve_domain
from backend.discovery.http_probe import probe_http
from backend.discovery.subfinder import run_subfinder
from backend.discovery.crtsh import query_crtsh
from backend.discovery.wayback import query_wayback
from backend.discovery.normalization import normalize_hostname, is_valid_subdomain
from backend.logger import get_logger

logger = get_logger("discovery.core")

def classify_environment(domain: str, root_domain: str) -> str:
    """
    Classifies the environment based on deterministic rules.
    """
    if domain == root_domain or domain.startswith("www."):
        return "production"

    subdomain_part = domain.replace(f".{root_domain}", "").lower()

    if any(p in subdomain_part.split('.') for p in ["dev", "development"]):
        return "development"
    if any(p in subdomain_part.split('.') for p in ["test", "testing", "qa", "uat"]):
        return "testing"
    if any(p in subdomain_part.split('.') for p in ["staging", "stage", "preprod"]):
        return "staging"
    if any(p in subdomain_part.split('.') for p in ["prod", "production"]):
        return "production"

    return "unknown"

class AssetDiscovery:
    def __init__(self, root_domain: str, config: Optional[AppConfig] = None):
        self.root_domain = root_domain
        self.config = config
        self.assets: List[Asset] = []

    def run_discovery(self) -> List[Asset]:
        logger.info(f"Starting multi-source asset discovery for root domain: {self.root_domain}")

        # 1. Gather from enabled sources
        raw_sources: Dict[str, List[str]] = {
            "base_domain": [self.root_domain],
            "subfinder": run_subfinder(self.root_domain, config=self.config),
        }

        # Preserve existing behavior when AssetDiscovery is used without an AppConfig.
        if self.config is None or self.config.enable_crtsh:
            raw_sources["crt.sh"] = query_crtsh(
                self.root_domain, config=self.config
            )
        else:
            logger.info("Skipping crt.sh discovery (disabled in configuration).")

        if self.config is None or self.config.enable_wayback:
            raw_sources["wayback"] = query_wayback(
                self.root_domain, config=self.config
            )
        else:
            logger.info("Skipping Wayback discovery (disabled in configuration).")
        # 2. Normalize, Validate, and Merge
        merged_hosts: Dict[str, Set[str]] = {}

        for source_name, hostnames in raw_sources.items():
            for raw_host in hostnames:
                normalized = normalize_hostname(raw_host)
                if is_valid_subdomain(normalized, self.root_domain):
                    if normalized not in merged_hosts:
                        merged_hosts[normalized] = set()
                    merged_hosts[normalized].add(source_name)
                else:
                    logger.debug(f"Rejected invalid or out-of-scope hostname: {raw_host}")

        logger.info(f"Merged and deduplicated down to {len(merged_hosts)} unique valid hostnames.")

        # 3. DNS Resolution & Object Creation
        logger.info("Starting DNS resolution...")
        for domain, sources in merged_hosts.items():
            ip_addr = resolve_domain(domain, config=self.config)
            if ip_addr:
                env = classify_environment(domain, self.root_domain)
                asset = Asset(
                    domain=domain,
                    ip_address=ip_addr,
                    status="active",
                    discovery_sources=sorted(list(sources)),
                    environment=env
                )
                self.assets.append(asset)
            else:
                logger.debug(f"Failed to resolve {domain}, dropping from final active assets (or could be marked inactive).")

        # 4. HTTP Probing
        logger.info(f"Starting HTTP probing for {len(self.assets)} resolved assets...")
        for asset in self.assets:
            web_info = probe_http(asset.domain, config=self.config)
            asset.web = web_info

        # 5. Port/Service Discovery (Nmap Enrichment)
        logger.info("Starting Nmap offline enrichment...")
        from backend.discovery.nmap_scanner import ingest_nmap_file
        # Look for nmap_results.xml in common places or just try to ingest if present
        import os
        nmap_file = "nmap_results.xml"
        if os.path.exists(nmap_file):
            ingest_nmap_file(self.assets, nmap_file)
        else:
            logger.info("No nmap_results.xml found. Skipping Nmap enrichment.")

        # 6. Web Technology Fingerprinting
        logger.info("Starting Web Technology Fingerprinting...")
        from backend.discovery.fingerprint import fingerprint_asset
        for asset in self.assets:
            fingerprint_asset(asset, config=self.config)

        # 7. TLS/Certificate Checks
        logger.info("Starting TLS configuration checks...")
        from backend.discovery.tls_checker import enrich_asset_with_tls
        for asset in self.assets:
            enrich_asset_with_tls(asset, config=self.config)

        # 8. Cloud Storage Exposure Checks
        logger.info("Starting Cloud Storage exposure checks...")
        from backend.discovery.cloud_storage import check_cloud_storage
        for asset in self.assets:
            check_cloud_storage(asset, config=self.config)

        logger.info(f"Discovery completed. Found {len(self.assets)} final active assets.")
        return self.assets
