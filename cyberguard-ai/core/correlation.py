"""
Cross-Tool Correlation Engine for CyberGuard-AI.

Builds an Attack Graph by linking observations from different tools
(nmap, curl, sqlmap, etc.) into coherent attack paths.

Example:
    PORT_OPEN(80) --leads_to--> HTTP_STATUS(200) --exploits--> VULNERABLE_PARAMETER(id)
"""

import json
import logging
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------

@dataclass
class AttackNode:
    """A single node in the attack graph, wrapping one observation."""
    observation_id: str
    obs_type: str           # PORT_OPEN, HTTP_STATUS, etc.
    target: str             # IP or domain
    port: Optional[int] = None
    service: Optional[str] = None
    value: str = ""
    file_path: str = ""
    tool: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AttackEdge:
    """A directed relationship between two attack nodes."""
    source_id: str
    target_id: str
    relation: str           # leads_to, confirms, exploits, identifies, contains
    confidence: float = 1.0
    rule: str = ""          # Which correlation rule created this edge

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AttackGraph:
    """Complete attack graph with nodes and edges."""
    nodes: Dict[str, AttackNode] = field(default_factory=dict)
    edges: List[AttackEdge] = field(default_factory=list)

    def add_node(self, node: AttackNode) -> None:
        self.nodes[node.observation_id] = node

    def add_edge(self, edge: AttackEdge) -> None:
        self.edges.append(edge)

    def get_paths(self) -> List[List[str]]:
        """Extract all attack paths (chains of connected nodes) via DFS."""
        # Build adjacency list
        adj: Dict[str, List[str]] = {}
        incoming: Set[str] = set()
        for e in self.edges:
            adj.setdefault(e.source_id, []).append(e.target_id)
            incoming.add(e.target_id)

        # Find root nodes (no incoming edges)
        roots = [nid for nid in self.nodes if nid not in incoming]
        if not roots:
            roots = list(self.nodes.keys())[:1]  # fallback

        paths: List[List[str]] = []

        def _dfs(current: str, path: List[str], visited: Set[str]):
            path.append(current)
            visited.add(current)
            children = adj.get(current, [])
            if not children:
                paths.append(list(path))
            else:
                for child in children:
                    if child not in visited:
                        _dfs(child, path, visited)
            path.pop()
            visited.discard(current)

        for root in roots:
            _dfs(root, [], set())

        return paths

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": {k: v.to_dict() for k, v in self.nodes.items()},
            "edges": [e.to_dict() for e in self.edges],
            "paths": self.get_paths(),
            "stats": {
                "total_nodes": len(self.nodes),
                "total_edges": len(self.edges),
                "total_paths": len(self.get_paths()),
            }
        }

    def export(self, path: str) -> None:
        """Save the attack graph as JSON."""
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)
        logger.info(f"[CORRELATION] Attack graph exported to {path}")


# ---------------------------------------------------------------------------
# Correlation Rules
# ---------------------------------------------------------------------------

# Each rule is a tuple: (source_type, target_type, relation, match_fn_name)
# match_fn receives (source_node, target_node) -> bool

CORRELATION_RULES = [
    # R1: Open port leads to HTTP response on the same port
    ("PORT_OPEN", "HTTP_STATUS", "leads_to", "same_target_and_port", "R1"),
    # R2: HTTP response exploited by a vulnerable parameter on the same target
    ("HTTP_STATUS", "VULNERABLE_PARAMETER", "exploits", "same_target", "R2"),
    # R3: Vulnerable parameter confirmed by DBMS fingerprint (same tool output)
    ("VULNERABLE_PARAMETER", "DBMS_FINGERPRINT", "confirms", "same_file", "R3"),
    # R4: Open port identified by service banner on the same port  
    ("PORT_OPEN", "SERVICE_BANNER", "identifies", "same_target_and_port", "R4"),
    # R5: Discovered path contains a form action
    ("PATH_DISCOVERED", "FORM_ACTION", "contains", "same_target", "R5"),
]


# ---------------------------------------------------------------------------
# Match Functions
# ---------------------------------------------------------------------------

def _same_target(a: AttackNode, b: AttackNode) -> bool:
    """Both nodes refer to the same target host."""
    return bool(a.target and b.target and a.target == b.target)


def _same_target_and_port(a: AttackNode, b: AttackNode) -> bool:
    """Both nodes refer to the same target AND port."""
    if not _same_target(a, b):
        return False
    # If either has no port info, match by target alone (graceful)
    if a.port is None or b.port is None:
        return True
    return a.port == b.port


def _same_file(a: AttackNode, b: AttackNode) -> bool:
    """Both nodes come from the same raw evidence file."""
    return bool(a.file_path and b.file_path and a.file_path == b.file_path)


_MATCH_FNS = {
    "same_target": _same_target,
    "same_target_and_port": _same_target_and_port,
    "same_file": _same_file,
}


# ---------------------------------------------------------------------------
# Helper: Extract target/port from observation dict
# ---------------------------------------------------------------------------

def _extract_target(obs: Dict[str, Any]) -> str:
    """Best-effort extraction of target host from an observation."""
    # Try meta first
    meta = obs.get("meta", {})
    target = meta.get("target") or meta.get("host") or ""
    if target:
        return target
    # Try subject field (e.g. "port:80" or "http://example.com")
    subject = obs.get("subject", "")
    # Strip protocol and path
    cleaned = re.sub(r"^https?://", "", subject).split("/")[0].split(":")[0]
    return cleaned if cleaned else ""


def _extract_port(obs: Dict[str, Any]) -> Optional[int]:
    """Best-effort extraction of port number from an observation."""
    meta = obs.get("meta", {})
    if "port" in meta:
        try:
            return int(meta["port"])
        except (ValueError, TypeError):
            pass
    # Try subject like "port:80"
    subject = obs.get("subject", "")
    m = re.search(r"port:(\d+)", subject)
    if m:
        return int(m.group(1))
    # Try value for port patterns
    value = str(obs.get("value", ""))
    m = re.search(r"^(\d+)$", value)
    if m and 1 <= int(m.group(1)) <= 65535:
        return int(m.group(1))
    return None


# ---------------------------------------------------------------------------
# Main Engine
# ---------------------------------------------------------------------------

class CorrelationEngine:
    """
    Builds an AttackGraph from a list of observations.
    
    Usage:
        engine = CorrelationEngine()
        graph = engine.correlate(observations, target="example.com")
        graph.export("attack_graph.json")
    """

    def __init__(self, rules=None):
        self.rules = rules or CORRELATION_RULES

    def _obs_to_node(self, obs: Dict[str, Any], default_target: str = "") -> AttackNode:
        """Convert a raw observation dict to an AttackNode."""
        obs_id = obs.get("observation_id", "")
        obs_type = obs.get("observation_type", "")
        target = _extract_target(obs) or default_target
        port = _extract_port(obs)
        service = obs.get("meta", {}).get("service", "")
        value = str(obs.get("value", ""))
        file_path = obs.get("raw_ref", {}).get("file", "")
        tool = obs.get("meta", {}).get("tool", "")

        return AttackNode(
            observation_id=obs_id,
            obs_type=obs_type,
            target=target,
            port=port,
            service=service,
            value=value,
            file_path=file_path,
            tool=tool,
        )

    def correlate(
        self,
        observations: List[Dict[str, Any]],
        target: str = "",
    ) -> AttackGraph:
        """
        Build an AttackGraph by applying correlation rules to observations.
        
        Args:
            observations: List of observation dicts (from create_observation).
            target: Default target host to use if not extractable from obs.
        
        Returns:
            AttackGraph with nodes and edges.
        """
        graph = AttackGraph()

        # 1. Convert all observations to nodes
        nodes: List[AttackNode] = []
        for obs in observations:
            node = self._obs_to_node(obs, default_target=target)
            if node.observation_id:
                graph.add_node(node)
                nodes.append(node)

        logger.info(f"[CORRELATION] Built {len(nodes)} nodes from observations")

        # 2. Apply correlation rules (pairwise)
        edges_added = 0
        for src_type, tgt_type, relation, match_fn_name, rule_id in self.rules:
            match_fn = _MATCH_FNS.get(match_fn_name, _same_target)

            sources = [n for n in nodes if n.obs_type == src_type]
            targets = [n for n in nodes if n.obs_type == tgt_type]

            for src in sources:
                for tgt in targets:
                    if src.observation_id == tgt.observation_id:
                        continue
                    if match_fn(src, tgt):
                        edge = AttackEdge(
                            source_id=src.observation_id,
                            target_id=tgt.observation_id,
                            relation=relation,
                            confidence=1.0,
                            rule=rule_id,
                        )
                        graph.add_edge(edge)
                        edges_added += 1
                        logger.debug(
                            f"[CORRELATION] {rule_id}: {src.obs_type} -> {tgt.obs_type} "
                            f"({relation}) target={src.target}"
                        )

        logger.info(f"[CORRELATION] Created {edges_added} edges using {len(self.rules)} rules")
        return graph
