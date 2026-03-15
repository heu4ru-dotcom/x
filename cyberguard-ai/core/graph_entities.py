"""
Graph Entities — Typed node classes for the CyberGuard-AI Attack Surface Graph.

Each entity represents a real-world asset or finding discovered during a scan.
Entities form a directed hierarchy:

    Host → Port → Service → Endpoint → Parameter → Vulnerability
                       ↘ Technology ↗

Node identity is based on a deterministic `node_id` derived from the
entity's canonical attributes (e.g. host+port for Port nodes).  This
ensures deduplication even when the same asset is discovered by
different tools across different RT phases.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional


# -------------------------------------------------------------------------
# Enums
# -------------------------------------------------------------------------

class NodeType(str, Enum):
    HOST = "host"
    PORT = "port"
    SERVICE = "service"
    ENDPOINT = "endpoint"
    PARAMETER = "parameter"
    TECHNOLOGY = "technology"
    VULNERABILITY = "vulnerability"


class EdgeType(str, Enum):
    """Relationship types between nodes."""
    HOSTS_PORT = "HOSTS_PORT"           # Host → Port
    RUNS_SERVICE = "RUNS_SERVICE"       # Port → Service
    EXPOSES_ENDPOINT = "EXPOSES_ENDPOINT"  # Service → Endpoint
    HAS_PARAMETER = "HAS_PARAMETER"     # Endpoint → Parameter
    HAS_VULNERABILITY = "HAS_VULNERABILITY"  # Parameter/Endpoint/Service → Vulnerability
    USES_TECHNOLOGY = "USES_TECHNOLOGY"  # Service/Endpoint → Technology
    TECH_VULNERABILITY = "TECH_VULNERABILITY"  # Technology → Vulnerability


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POSSIBLE = "possible"
    UNVERIFIED = "unverified"


# -------------------------------------------------------------------------
# Deterministic ID helper
# -------------------------------------------------------------------------

def _make_id(*parts: str) -> str:
    """Generate a deterministic node ID from canonical parts."""
    canonical = "|".join(str(p).lower().strip() for p in parts)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


# -------------------------------------------------------------------------
# Base Node
# -------------------------------------------------------------------------

@dataclass
class GraphNode:
    """Base class for all graph nodes."""
    node_type: NodeType
    node_id: str = ""
    label: str = ""
    properties: Dict[str, Any] = field(default_factory=dict)
    source_phase: str = ""       # RT phase that discovered this node
    source_tool: str = ""        # Tool that discovered this node
    discovered_at: str = ""      # ISO timestamp

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["node_type"] = self.node_type.value
        return d

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "GraphNode":
        nt = NodeType(d.get("node_type", "host"))
        cls_map = {
            NodeType.HOST: HostNode,
            NodeType.PORT: PortNode,
            NodeType.SERVICE: ServiceNode,
            NodeType.ENDPOINT: EndpointNode,
            NodeType.PARAMETER: ParameterNode,
            NodeType.TECHNOLOGY: TechnologyNode,
            NodeType.VULNERABILITY: VulnerabilityNode,
        }
        cls = cls_map.get(nt, GraphNode)
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


# -------------------------------------------------------------------------
# Concrete Node Types
# -------------------------------------------------------------------------

@dataclass
class HostNode(GraphNode):
    """A target host (IP or hostname)."""
    hostname: str = ""
    ip: str = ""
    os_guess: str = ""

    def __post_init__(self):
        self.node_type = NodeType.HOST
        if not self.node_id:
            self.node_id = _make_id("host", self.hostname or self.ip)
        if not self.label:
            self.label = self.hostname or self.ip


@dataclass
class PortNode(GraphNode):
    """A network port on a host."""
    host_id: str = ""
    port_number: int = 0
    protocol: str = "tcp"
    state: str = "open"

    def __post_init__(self):
        self.node_type = NodeType.PORT
        if not self.node_id:
            self.node_id = _make_id("port", self.host_id, str(self.port_number), self.protocol)
        if not self.label:
            self.label = f"{self.port_number}/{self.protocol}"


@dataclass
class ServiceNode(GraphNode):
    """A service running on a port (e.g. http, ssh, mysql)."""
    port_id: str = ""
    service_name: str = ""
    version: str = ""
    banner: str = ""

    def __post_init__(self):
        self.node_type = NodeType.SERVICE
        if not self.node_id:
            self.node_id = _make_id("service", self.port_id, self.service_name)
        if not self.label:
            ver = f" {self.version}" if self.version else ""
            self.label = f"{self.service_name}{ver}"


@dataclass
class EndpointNode(GraphNode):
    """An HTTP endpoint (URL path on a service)."""
    service_id: str = ""
    path: str = ""
    method: str = "GET"
    status_code: int = 0
    content_type: str = ""

    def __post_init__(self):
        self.node_type = NodeType.ENDPOINT
        if not self.node_id:
            self.node_id = _make_id("endpoint", self.service_id, self.method, self.path)
        if not self.label:
            self.label = f"{self.method} {self.path}"


@dataclass
class ParameterNode(GraphNode):
    """A discoverable input parameter (query, form, header, cookie)."""
    endpoint_id: str = ""
    param_name: str = ""
    param_type: str = "query"       # query | form | header | cookie | path
    sample_value: str = ""

    def __post_init__(self):
        self.node_type = NodeType.PARAMETER
        if not self.node_id:
            self.node_id = _make_id("param", self.endpoint_id, self.param_name, self.param_type)
        if not self.label:
            self.label = f"{self.param_name} ({self.param_type})"


@dataclass
class TechnologyNode(GraphNode):
    """A technology stack component (e.g. WordPress, Nginx, jQuery)."""
    tech_name: str = ""
    tech_version: str = ""
    tech_category: str = ""    # cms | server | framework | library | os

    def __post_init__(self):
        self.node_type = NodeType.TECHNOLOGY
        if not self.node_id:
            self.node_id = _make_id("tech", self.tech_name)
        if not self.label:
            ver = f" {self.tech_version}" if self.tech_version else ""
            self.label = f"{self.tech_name}{ver}"


@dataclass
class VulnerabilityNode(GraphNode):
    """A discovered vulnerability or security finding."""
    vuln_id: str = ""           # Internal finding ID
    cve: str = ""               # CVE-XXXX-XXXXX if applicable
    title: str = ""
    severity: str = Severity.INFO.value
    confidence: str = Confidence.UNVERIFIED.value
    description: str = ""
    evidence_snippet: str = ""
    evidence_file: str = ""
    remediation: str = ""

    def __post_init__(self):
        self.node_type = NodeType.VULNERABILITY
        if not self.node_id:
            self.node_id = _make_id("vuln", self.vuln_id or self.title or self.cve)
        if not self.label:
            self.label = self.title or self.cve or self.vuln_id


# -------------------------------------------------------------------------
# Edge
# -------------------------------------------------------------------------

@dataclass
class GraphEdge:
    """A directed relationship between two nodes."""
    source_id: str
    target_id: str
    edge_type: EdgeType
    properties: Dict[str, Any] = field(default_factory=dict)

    @property
    def edge_id(self) -> str:
        return f"{self.source_id}-[{self.edge_type.value}]->{self.target_id}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type.value,
            "properties": self.properties,
        }
