"""
GraphRepository — Directed graph data structure for CyberGuard-AI.

Stores nodes (GraphNode subclasses) and directed edges (GraphEdge)
in an adjacency-list representation with O(1) node lookup by ID.

Thread-safe: all mutations go through a lock for safe parallel use
with async ToolRunner.

Provides:
  - add_node / add_edge / get_node / has_node
  - Traversal: neighbors, predecessors, descendants, ancestors
  - Subgraph extraction by node type or filter
  - Path finding (BFS shortest, DFS all paths)
  - Serialization to/from JSON for evidence pack persistence
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections import defaultdict, deque
from typing import (
    Any, Callable, Dict, List, Optional, Set, Tuple, TYPE_CHECKING,
)

if TYPE_CHECKING:
    pass

from core.graph_entities import (
    GraphNode, GraphEdge, NodeType, EdgeType,
)

logger = logging.getLogger(__name__)


class GraphRepository:
    """
    In-memory directed graph with adjacency-list storage.

    Usage:
        repo = GraphRepository()
        repo.add_node(host_node)
        repo.add_edge(edge)
        services = repo.neighbors(host.node_id, edge_type=EdgeType.HOSTS_PORT)
    """

    def __init__(self):
        self._lock = threading.Lock()
        # node_id → GraphNode
        self._nodes: Dict[str, GraphNode] = {}
        # source_id → list of (target_id, GraphEdge)
        self._adj: Dict[str, List[Tuple[str, GraphEdge]]] = defaultdict(list)
        # target_id → list of (source_id, GraphEdge)  (reverse index)
        self._rev: Dict[str, List[Tuple[str, GraphEdge]]] = defaultdict(list)
        # edge_id → GraphEdge (dedup)
        self._edges: Dict[str, GraphEdge] = {}

    # -----------------------------------------------------------------
    # Node operations
    # -----------------------------------------------------------------

    def add_node(self, node: GraphNode) -> GraphNode:
        """
        Add or update a node. If node_id already exists, properties
        are merged (new values win) but the original node is preserved.
        Returns the stored node.
        """
        with self._lock:
            existing = self._nodes.get(node.node_id)
            if existing:
                # Merge: update properties, keep original metadata
                existing.properties.update(node.properties)
                if node.label and not existing.label:
                    existing.label = node.label
                return existing
            self._nodes[node.node_id] = node
            return node

    def get_node(self, node_id: str) -> Optional[GraphNode]:
        """Get node by ID, or None."""
        return self._nodes.get(node_id)

    def has_node(self, node_id: str) -> bool:
        return node_id in self._nodes

    def get_nodes_by_type(self, node_type: NodeType) -> List[GraphNode]:
        """Return all nodes of a given type."""
        return [
            n for n in self._nodes.values()
            if n.node_type == node_type
        ]

    def node_count(self) -> int:
        return len(self._nodes)

    def all_nodes(self) -> List[GraphNode]:
        return list(self._nodes.values())

    # -----------------------------------------------------------------
    # Edge operations
    # -----------------------------------------------------------------

    def add_edge(self, edge: GraphEdge) -> GraphEdge:
        """
        Add a directed edge. Deduplicates by edge_id.
        Source and target nodes must already exist.
        """
        with self._lock:
            eid = edge.edge_id
            if eid in self._edges:
                # Merge properties
                self._edges[eid].properties.update(edge.properties)
                return self._edges[eid]

            if edge.source_id not in self._nodes:
                logger.warning(
                    f"Edge source {edge.source_id} not in graph, skipping"
                )
                return edge
            if edge.target_id not in self._nodes:
                logger.warning(
                    f"Edge target {edge.target_id} not in graph, skipping"
                )
                return edge

            self._edges[eid] = edge
            self._adj[edge.source_id].append((edge.target_id, edge))
            self._rev[edge.target_id].append((edge.source_id, edge))
            return edge

    def add_edge_safe(
        self,
        source_id: str,
        target_id: str,
        edge_type: EdgeType,
        **props,
    ) -> Optional[GraphEdge]:
        """Convenience: create and add an edge if both nodes exist."""
        if not self.has_node(source_id) or not self.has_node(target_id):
            return None
        edge = GraphEdge(
            source_id=source_id,
            target_id=target_id,
            edge_type=edge_type,
            properties=props,
        )
        return self.add_edge(edge)

    def edge_count(self) -> int:
        return len(self._edges)

    def all_edges(self) -> List[GraphEdge]:
        return list(self._edges.values())

    # -----------------------------------------------------------------
    # Traversal
    # -----------------------------------------------------------------

    def neighbors(
        self,
        node_id: str,
        edge_type: Optional[EdgeType] = None,
    ) -> List[GraphNode]:
        """Return outbound neighbors (optionally filtered by edge type)."""
        result = []
        for target_id, edge in self._adj.get(node_id, []):
            if edge_type and edge.edge_type != edge_type:
                continue
            node = self._nodes.get(target_id)
            if node:
                result.append(node)
        return result

    def predecessors(
        self,
        node_id: str,
        edge_type: Optional[EdgeType] = None,
    ) -> List[GraphNode]:
        """Return inbound predecessors (optionally filtered)."""
        result = []
        for source_id, edge in self._rev.get(node_id, []):
            if edge_type and edge.edge_type != edge_type:
                continue
            node = self._nodes.get(source_id)
            if node:
                result.append(node)
        return result

    def descendants(
        self,
        node_id: str,
        max_depth: int = 10,
    ) -> List[GraphNode]:
        """BFS: all reachable nodes from node_id."""
        visited: Set[str] = set()
        queue = deque([(node_id, 0)])
        result = []

        while queue:
            current, depth = queue.popleft()
            if current in visited or depth > max_depth:
                continue
            visited.add(current)
            if current != node_id:
                node = self._nodes.get(current)
                if node:
                    result.append(node)
            for target_id, _ in self._adj.get(current, []):
                if target_id not in visited:
                    queue.append((target_id, depth + 1))

        return result

    def ancestors(
        self,
        node_id: str,
        max_depth: int = 10,
    ) -> List[GraphNode]:
        """BFS reverse: all nodes that can reach node_id."""
        visited: Set[str] = set()
        queue = deque([(node_id, 0)])
        result = []

        while queue:
            current, depth = queue.popleft()
            if current in visited or depth > max_depth:
                continue
            visited.add(current)
            if current != node_id:
                node = self._nodes.get(current)
                if node:
                    result.append(node)
            for source_id, _ in self._rev.get(current, []):
                if source_id not in visited:
                    queue.append((source_id, depth + 1))

        return result

    # -----------------------------------------------------------------
    # Path finding
    # -----------------------------------------------------------------

    def shortest_path(
        self,
        start_id: str,
        end_id: str,
    ) -> Optional[List[str]]:
        """BFS shortest path (by hop count). Returns list of node_ids or None."""
        if start_id == end_id:
            return [start_id]

        visited: Set[str] = set()
        queue = deque([(start_id, [start_id])])

        while queue:
            current, path = queue.popleft()
            if current in visited:
                continue
            visited.add(current)

            for target_id, _ in self._adj.get(current, []):
                if target_id == end_id:
                    return path + [target_id]
                if target_id not in visited:
                    queue.append((target_id, path + [target_id]))

        return None

    def all_paths(
        self,
        start_id: str,
        end_id: str,
        max_depth: int = 8,
    ) -> List[List[str]]:
        """DFS: find all paths from start to end (up to max_depth)."""
        results: List[List[str]] = []
        stack: List[Tuple[str, List[str]]] = [(start_id, [start_id])]

        while stack:
            current, path = stack.pop()
            if len(path) > max_depth:
                continue

            if current == end_id and len(path) > 1:
                results.append(path)
                continue

            for target_id, _ in self._adj.get(current, []):
                if target_id not in path:  # avoid cycles
                    stack.append((target_id, path + [target_id]))

        return results

    # -----------------------------------------------------------------
    # Subgraph / Filter
    # -----------------------------------------------------------------

    def subgraph(
        self,
        node_filter: Optional[Callable[[GraphNode], bool]] = None,
    ) -> "GraphRepository":
        """
        Extract a subgraph containing only nodes passing the filter.
        Edges are included if both endpoints pass.
        """
        sub = GraphRepository()
        for node in self._nodes.values():
            if node_filter is None or node_filter(node):
                sub.add_node(node)

        for edge in self._edges.values():
            if sub.has_node(edge.source_id) and sub.has_node(edge.target_id):
                sub.add_edge(edge)

        return sub

    # -----------------------------------------------------------------
    # Serialization
    # -----------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the entire graph to a dict."""
        return {
            "nodes": [n.to_dict() for n in self._nodes.values()],
            "edges": [e.to_dict() for e in self._edges.values()],
            "stats": {
                "node_count": self.node_count(),
                "edge_count": self.edge_count(),
            },
        }

    def save(self, path: str):
        """Atomically write graph to JSON file."""
        data = self.to_dict()
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            logger.info(
                f"Graph saved: {self.node_count()} nodes, "
                f"{self.edge_count()} edges → {path}"
            )
        except Exception as e:
            logger.error(f"Failed to save graph: {e}")

    def load(self, path: str) -> bool:
        """Load graph from JSON. Returns True on success."""
        if not os.path.exists(path):
            return False
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)

            for nd in data.get("nodes", []):
                node = GraphNode.from_dict(nd)
                self.add_node(node)

            for ed in data.get("edges", []):
                edge = GraphEdge(
                    source_id=ed["source_id"],
                    target_id=ed["target_id"],
                    edge_type=EdgeType(ed["edge_type"]),
                    properties=ed.get("properties", {}),
                )
                self.add_edge(edge)

            logger.info(
                f"Graph loaded: {self.node_count()} nodes, "
                f"{self.edge_count()} edges ← {path}"
            )
            return True
        except Exception as e:
            logger.error(f"Failed to load graph from {path}: {e}")
            return False

    # -----------------------------------------------------------------
    # Stats
    # -----------------------------------------------------------------

    def summary(self) -> Dict[str, int]:
        """Count nodes by type."""
        counts: Dict[str, int] = {}
        for node in self._nodes.values():
            key = node.node_type.value
            counts[key] = counts.get(key, 0) + 1
        counts["total_nodes"] = self.node_count()
        counts["total_edges"] = self.edge_count()
        return counts
