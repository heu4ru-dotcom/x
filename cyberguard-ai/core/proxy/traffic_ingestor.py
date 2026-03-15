"""
TrafficIngestor — Bridges proxy intelligence with the AttackSurfaceGraph.

Responsible for converting passive traffic analysis results into
graph nodes and relationships.
"""

import logging
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlparse

if TYPE_CHECKING:
    from core.attack_surface_graph import AttackSurfaceGraph
    from core.proxy.request_analyzer import AnalysisResult

logger = logging.getLogger(__name__)

class TrafficIngestor:
    """
    Graph bridge for proxy traffic.
    
    Observes AnalysisResult streams and performs real-time graph updates.
    """

    def __init__(self, graph: Optional["AttackSurfaceGraph"]):
        self._graph = graph

    def ingest(self, result: "AnalysisResult"):
        """Update the AttackSurfaceGraph with discovered traffic artifacts."""
        if not self._graph:
            return

        parsed = urlparse(result.url)
        host_name = parsed.netloc
        
        # 1. Register Host
        host_node = self._graph.register_host(
            hostname=host_name,
            source_tool="traffic_proxy"
        )

        # 2. Register Port/Service
        # Guess port from scheme if not explicit
        port_num = parsed.port or (443 if parsed.scheme == "https" else 80)
        port_node = self._graph.register_port(
            host_node, port_num, source_tool="traffic_proxy"
        )
        
        service_node = self._graph.register_service(
            port_node, 
            service_name=parsed.scheme or "http",
            source_tool="traffic_proxy"
        )

        # 3. Register Endpoint
        ep_node = self._graph.register_endpoint(
            service_node,
            path=result.path,
            method=result.method,
            source_tool="traffic_proxy"
        )

        # 4. Register Parameters
        for p in result.parameters:
            self._graph.register_parameter(
                ep_node,
                param_name=p["name"],
                param_type=p["type"],
                sample_value=p.get("value", ""),
                source_tool="traffic_proxy"
            )

        # 5. Link Technology (if API detected)
        if result.is_api:
            self._graph.register_technology(
                service_node,
                tech_name="REST/JSON API",
                tech_category="architecture",
                source_tool="traffic_proxy"
            )

        logger.debug(f"Ingested traffic for {result.url} into graph.")
