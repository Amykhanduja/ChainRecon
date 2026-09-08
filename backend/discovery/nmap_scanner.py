import xml.etree.ElementTree as ET
from typing import List, Dict, Any
import logging

from backend.discovery.models import Asset

logger = logging.getLogger("discovery.nmap_scanner")

def parse_nmap_xml(xml_content: str) -> Dict[str, Dict[str, Any]]:
    """
    Parses Nmap XML output string and extracts port and service information.
    Does not execute Nmap or use subprocess.
    
    Returns a dictionary mapping IP addresses to their discovered ports and services:
    {
        "192.168.1.1": {
            "ports": [22, 80],
            "services": {
                22: "tcp|open|ssh|OpenSSH|8.2p1",
                80: "tcp|open|http|Apache httpd|2.4.41"
            },
            "raw_services": {
                22: {"protocol": "tcp", "state": "open", "name": "ssh", "product": "OpenSSH", "version": "8.2p1"}
            }
        }
    }
    """
    results: Dict[str, Dict[str, Any]] = {}
    
    if not xml_content or not xml_content.strip():
        logger.warning("Empty XML content provided to Nmap parser.")
        return results
        
    try:
        root = ET.fromstring(xml_content)
        
        for host in root.findall('host'):
            # Extract IP address
            ip = None
            for address in host.findall('address'):
                if address.get('addrtype') == 'ipv4':
                    ip = address.get('addr')
                    break
                    
            if not ip:
                continue
                
            ports: List[int] = []
            services: Dict[int, str] = {}
            raw_services: Dict[int, Dict[str, str]] = {}
            
            ports_node = host.find('ports')
            if ports_node is not None:
                for port_node in ports_node.findall('port'):
                    portid = int(port_node.get('portid', 0))
                    protocol = port_node.get('protocol', 'unknown')
                    
                    state_node = port_node.find('state')
                    state = state_node.get('state', 'unknown') if state_node is not None else 'unknown'
                    
                    service_node = port_node.find('service')
                    name = ''
                    product = ''
                    version = ''
                    
                    if service_node is not None:
                        name = service_node.get('name', '')
                        product = service_node.get('product', '')
                        version = service_node.get('version', '')
                    
                    ports.append(portid)
                    
                    raw_service_info = {
                        "protocol": protocol,
                        "state": state,
                        "name": name,
                        "product": product,
                        "version": version
                    }
                    raw_services[portid] = raw_service_info
                    
                    # Format as a string for the existing Asset model type hint (Dict[int, str])
                    service_parts = [protocol, state, name]
                    if product:
                        service_parts.append(product)
                    if version:
                        service_parts.append(version)
                        
                    services[portid] = "|".join(p for p in service_parts if p)

            results[ip] = {
                "ports": ports,
                "services": services,
                "raw_services": raw_services
            }
            
    except ET.ParseError as e:
        logger.error(f"Malformed Nmap XML encountered during parsing: {e}")
    except Exception as e:
        logger.error(f"Unexpected error parsing Nmap XML: {e}")
        
    return results

def enrich_assets_with_nmap(assets: List[Asset], nmap_xml: str) -> None:
    """
    Takes a list of Asset objects and Nmap XML text.
    Parses the XML and updates the assets in-place.
    """
    parsed_data = parse_nmap_xml(nmap_xml)
    
    for asset in assets:
        if asset.ip_address and asset.ip_address in parsed_data:
            ip_data = parsed_data[asset.ip_address]
            asset.ports = ip_data["ports"].copy()
            asset.services = ip_data["services"].copy()

def ingest_nmap_file(assets: List[Asset], file_path: str) -> bool:
    """
    Reads an Nmap XML file from disk and enriches the provided assets.
    Returns True if successfully ingested, False otherwise.
    """
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            xml_content = f.read()
            
        enrich_assets_with_nmap(assets, xml_content)
        logger.info(f"Successfully ingested Nmap results from {file_path}")
        return True
    except FileNotFoundError:
        logger.error(f"Nmap XML file not found: {file_path}")
        return False
    except Exception as e:
        logger.error(f"Error reading Nmap XML file {file_path}: {e}")
        return False
