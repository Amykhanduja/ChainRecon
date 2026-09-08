import json
import os
from typing import List
from backend.discovery.models import Asset
from backend.logger import get_logger

logger = get_logger("discovery.output")

def save_assets(assets: List[Asset], filepath: str) -> bool:
    """
    Saves a list of Asset objects to a JSON file.
    """
    try:
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        
        data = {
            "metadata": {
                "count": len(assets)
            },
            "assets": [asset.to_dict() for asset in assets]
        }
        
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=4)
            
        logger.info(f"Successfully saved {len(assets)} assets to {filepath}")
        return True
    except Exception as e:
        logger.error(f"Failed to save assets to {filepath}: {e}")
        return False
