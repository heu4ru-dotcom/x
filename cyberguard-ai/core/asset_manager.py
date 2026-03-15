"""
AssetManager — Long-term asset inventory tracking for CyberGuard-AI.

Maintains a persistent record of all discovered assets (Hosts, Services, Endpoints, Technologies)
across multiple scan sessions.
"""

import json
import logging
import os
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional

logger = logging.getLogger(__name__)

class AssetManager:
    """
    Manages the inventory and lifecycle of discovered assets.
    """

    def __init__(self, storage_path: str = "storage/asset_inventory.json"):
        self.storage_path = storage_path
        self._inventory = self._load_inventory()

    def _load_inventory(self) -> Dict[str, Any]:
        if os.path.exists(self.storage_path):
            try:
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Failed to load asset inventory: {e}")
        return {"assets": {}, "last_updated": None}

    def save_inventory(self):
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        try:
            self._inventory["last_updated"] = datetime.now(timezone.utc).isoformat()
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(self._inventory, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save asset inventory: {e}")

    def update_assets_from_scan(self, scan_result: Dict[str, Any], graph: Any = None):
        """Update inventory based on the latest scan discoveries."""
        timestamp = datetime.now(timezone.utc).isoformat()
        
        # 1. Update Hosts and Services from ASG if available
        if graph:
            from core.graph_entities import NodeType
            hosts = graph.repo.get_nodes_by_type(NodeType.HOST)
            for host in hosts:
                self._register_asset(
                    asset_id=f"host:{host.hostname}",
                    asset_type="host",
                    metadata={"hostname": host.hostname},
                    timestamp=timestamp
                )
                
            services = graph.repo.get_nodes_by_type(NodeType.SERVICE)
            for svc in services:
                self._register_asset(
                    asset_id=f"service:{svc.service_name}:{svc.port_id}",
                    asset_type="service",
                    metadata={
                        "product": svc.service_name,
                        "version": svc.version,
                        "port_id": svc.port_id
                    },
                    timestamp=timestamp
                )

    def _register_asset(self, asset_id: str, asset_type: str, metadata: Dict[str, Any], timestamp: str):
        if asset_id not in self._inventory["assets"]:
            self._inventory["assets"][asset_id] = {
                "id": asset_id,
                "type": asset_type,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "scan_count": 1,
                "metadata": metadata
            }
        else:
            asset = self._inventory["assets"][asset_id]
            asset["last_seen"] = timestamp
            asset["scan_count"] += 1
            asset["metadata"].update(metadata)

    def get_all_assets(self) -> List[Dict[str, Any]]:
        return list(self._inventory["assets"].values())
