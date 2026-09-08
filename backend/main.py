import sys
import os
from unittest.mock import patch

# Ensure backend module can be imported properly
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.discovery.discovery import AssetDiscovery
from backend.discovery.output import save_assets
from backend.logger import get_logger

logger = get_logger("chainrecon.main")

def _mock_dns_for_localhost(domain):
    if domain in ("localhost", "www.localhost", "api.localhost"):
        return "127.0.0.1"
    return None

@patch('backend.discovery.discovery.query_wayback', return_value=["https://localhost/v1"])
@patch('backend.discovery.discovery.query_crtsh', return_value=["localhost"])
@patch('backend.discovery.discovery.run_subfinder', return_value=["localhost"])
@patch('backend.discovery.discovery.resolve_domain', side_effect=_mock_dns_for_localhost)
def main(mock_resolve, mock_subfinder, mock_crtsh, mock_wayback):
    logger.info("ChainRecon - Starting up...")
    
    # 1. Asset Discovery Stage
    target_domain = "localhost"
    output_file = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'assets', 'asset_list.json'))
    
    discovery_engine = AssetDiscovery(target_domain)
    discovered_assets = discovery_engine.run_discovery()
    
    save_assets(discovered_assets, output_file)
    
    logger.info("Stage 1 - Asset Discovery Complete.")
    
    # 2. Misconfiguration Scanner Stage
    findings_output_file = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'findings', 'findings.json'))
    
    from backend.scanner.scanner import MisconfigurationScanner
    from backend.scanner.output import save_findings
    
    scanner = MisconfigurationScanner(output_file)
    findings = scanner.run_scan()
    save_findings(findings, len(discovered_assets), findings_output_file)
    
    logger.info("Stage 2 - Misconfiguration Scanner Complete.")

if __name__ == "__main__":
    main()
