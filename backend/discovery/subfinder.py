import subprocess
import os
import shutil
from typing import List
from backend.logger import get_logger

logger = get_logger("discovery.subfinder")

def run_subfinder(root_domain: str, timeout: int = 60) -> List[str]:
    """
    Executes Subfinder passively for a given root domain.
    Returns a list of raw discovered hostnames.
    Handles unavailability or failure gracefully.
    """
    logger.info(f"Running Subfinder for {root_domain}...")
    
    subfinder_path = shutil.which("subfinder")
    if not subfinder_path:
        local_bin = os.path.expanduser("~/.local/bin/subfinder")
        if os.path.exists(local_bin):
            subfinder_path = local_bin
            
    if not subfinder_path:
        logger.warning("Subfinder binary not found in PATH or ~/.local/bin. Skipping subfinder discovery.")
        return []
        
    try:
        # Note: -silent outputs only the hostnames to stdout
        cmd = [subfinder_path, "-d", root_domain, "-silent"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        
        if result.returncode != 0:
            logger.warning(f"Subfinder exited with non-zero code {result.returncode}. Stderr: {result.stderr.strip()}")
            return []
            
        hostnames = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        logger.info(f"Subfinder found {len(hostnames)} results for {root_domain}.")
        return hostnames
        
    except subprocess.TimeoutExpired:
        logger.warning(f"Subfinder execution timed out after {timeout} seconds.")
        return []
    except Exception as e:
        logger.error(f"Unexpected error executing Subfinder: {e}")
        return []
