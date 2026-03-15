"""
AttackSurfaceGraph — Main engine for the CyberGuard-AI Attack Surface Graph.

Provides a high-level API to register assets discovered during scans
and query the resulting graph for attack path analysis.

This module sits between the Evidence layer and the Agent layer:
  - EvidenceEngine feeds observations → register_* methods populate the graph
  - Agents (Planner, Scanner, Critic) query the graph for intelligent reasoning

The graph is OPTIONAL.  If not initialized, all existing flows work unchanged.

Public API:
  Register:   register_host, register_port, register_service,
              register_endpoint, register_parameter, register_technology,
              register_vulnerability
  Query:      get_hosts, get_ports, get_services, get_endpoints,
              get_parameters, get_vulnerabilities, get_technologies
  Analysis:   find_attack_paths, get_attack_surface_summary,
              get_vulnerable_chains
  Ingest:     ingest_nmap_output, ingest_http_discovery,
              ingest_observation
  Persist:    save, load
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from core.graph_entities import (
    GraphNode, GraphEdge,
    HostNode, PortNode, ServiceNode, EndpointNode,
    ParameterNode, TechnologyNode, VulnerabilityNode,
    NodeType, EdgeType, Severity, Confidence,
    _make_id,
)
from core.graph_repository import GraphRepository

logger = logging.getLogger(__name__)


class AttackSurfaceGraph:
    """
    High-level attack surface graph engine.

    Usage:
        graph = AttackSurfaceGraph()
        host = graph.register_host("192.168.1.1")
        port = graph.register_port(host, 80, "tcp")
        svc  = graph.register_service(port, "http", "Apache/2.4")
        ep   = graph.register_endpoint(svc, "/login", "POST")
        param = graph.register_parameter(ep, "username", "form")
        vuln = graph.register_vulnerability(
            param, "SQL Injection", severity="high",
            evidence_snippet="... sqlmap ...", evidence_file="rt3_sqlmap_0.txt"
        )
        paths = graph.find_attack_paths()
        graph.save("/path/to/pack/attack_surface_graph.json")
    """

    def __init__(self):
        self._repo = GraphRepository()
        self._phase = ""  # current RT phase for source tracking

    # -----------------------------------------------------------------
    # Context
    # -----------------------------------------------------------------

    def set_phase(self, phase: str):
        """Set the current RT phase for source_phase tagging."""
        self._phase = phase

    @property
    def repo(self) -> GraphRepository:
        """Direct access to the underlying graph repository."""
        return self._repo

    # =================================================================
    # REGISTRATION API
    # =================================================================

    def register_host(
        self,
        hostname: str,
        ip: str = "",
        os_guess: str = "",
        source_tool: str = "",
        **props,
    ) -> HostNode:
        """Register a host node. Deduplicates by hostname/IP."""
        node = HostNode(
            node_type=NodeType.HOST,
            hostname=hostname,
            ip=ip or hostname,
            os_guess=os_guess,
            source_phase=self._phase,
            source_tool=source_tool,
            discovered_at=datetime.now(timezone.utc).isoformat(),
            properties=props,
        )
        return self._repo.add_node(node)

    def register_port(
        self,
        host: HostNode,
        port_number: int,
        protocol: str = "tcp",
        state: str = "open",
        source_tool: str = "",
        **props,
    ) -> PortNode:
        """Register a port on a host. Creates Host → Port edge."""
        node = PortNode(
            node_type=NodeType.PORT,
            host_id=host.node_id,
            port_number=port_number,
            protocol=protocol,
            state=state,
            source_phase=self._phase,
            source_tool=source_tool,
            discovered_at=datetime.now(timezone.utc).isoformat(),
            properties=props,
        )
        stored = self._repo.add_node(node)
        self._repo.add_edge_safe(
            host.node_id, stored.node_id, EdgeType.HOSTS_PORT,
        )
        return stored

    def register_service(
        self,
        port: PortNode,
        service_name: str,
        version: str = "",
        banner: str = "",
        source_tool: str = "",
        **props,
    ) -> ServiceNode:
        """Register a service on a port. Creates Port → Service edge."""
        node = ServiceNode(
            node_type=NodeType.SERVICE,
            port_id=port.node_id,
            service_name=service_name,
            version=version,
            banner=banner,
            source_phase=self._phase,
            source_tool=source_tool,
            discovered_at=datetime.now(timezone.utc).isoformat(),
            properties=props,
        )
        stored = self._repo.add_node(node)
        self._repo.add_edge_safe(
            port.node_id, stored.node_id, EdgeType.RUNS_SERVICE,
        )
        return stored

    def register_endpoint(
        self,
        service: ServiceNode,
        path: str,
        method: str = "GET",
        status_code: int = 0,
        content_type: str = "",
        source_tool: str = "",
        **props,
    ) -> EndpointNode:
        """Register an HTTP endpoint. Creates Service → Endpoint edge."""
        node = EndpointNode(
            node_type=NodeType.ENDPOINT,
            service_id=service.node_id,
            path=path,
            method=method,
            status_code=status_code,
            content_type=content_type,
            source_phase=self._phase,
            source_tool=source_tool,
            discovered_at=datetime.now(timezone.utc).isoformat(),
            properties=props,
        )
        stored = self._repo.add_node(node)
        self._repo.add_edge_safe(
            service.node_id, stored.node_id, EdgeType.EXPOSES_ENDPOINT,
        )
        return stored

    def register_parameter(
        self,
        endpoint: EndpointNode,
        param_name: str,
        param_type: str = "query",
        sample_value: str = "",
        source_tool: str = "",
        **props,
    ) -> ParameterNode:
        """Register an input parameter. Creates Endpoint → Parameter edge."""
        node = ParameterNode(
            node_type=NodeType.PARAMETER,
            endpoint_id=endpoint.node_id,
            param_name=param_name,
            param_type=param_type,
            sample_value=sample_value,
            source_phase=self._phase,
            source_tool=source_tool,
            discovered_at=datetime.now(timezone.utc).isoformat(),
            properties=props,
        )
        stored = self._repo.add_node(node)
        self._repo.add_edge_safe(
            endpoint.node_id, stored.node_id, EdgeType.HAS_PARAMETER,
        )
        return stored

    def register_technology(
        self,
        parent: GraphNode,
        tech_name: str,
        tech_version: str = "",
        tech_category: str = "",
        source_tool: str = "",
        **props,
    ) -> TechnologyNode:
        """
        Register a technology component.
        Creates parent → Technology edge (parent can be Service or Endpoint).
        """
        node = TechnologyNode(
            node_type=NodeType.TECHNOLOGY,
            tech_name=tech_name,
            tech_version=tech_version,
            tech_category=tech_category,
            source_phase=self._phase,
            source_tool=source_tool,
            discovered_at=datetime.now(timezone.utc).isoformat(),
            properties=props,
        )
        stored = self._repo.add_node(node)
        self._repo.add_edge_safe(
            parent.node_id, stored.node_id, EdgeType.USES_TECHNOLOGY,
        )
        return stored

    def register_vulnerability(
        self,
        parent: GraphNode,
        title: str,
        severity: str = "info",
        confidence: str = "unverified",
        cve: str = "",
        description: str = "",
        evidence_snippet: str = "",
        evidence_file: str = "",
        remediation: str = "",
        vuln_id: str = "",
        source_tool: str = "",
        **props,
    ) -> VulnerabilityNode:
        """
        Register a vulnerability finding.
        Creates parent → Vulnerability edge (parent can be any node type).
        """
        node = VulnerabilityNode(
            node_type=NodeType.VULNERABILITY,
            vuln_id=vuln_id or _make_id("vuln", title, parent.node_id),
            cve=cve,
            title=title,
            severity=severity,
            confidence=confidence,
            description=description,
            evidence_snippet=evidence_snippet,
            evidence_file=evidence_file,
            remediation=remediation,
            source_phase=self._phase,
            source_tool=source_tool,
            discovered_at=datetime.now(timezone.utc).isoformat(),
            properties=props,
        )
        stored = self._repo.add_node(node)

        edge_type = EdgeType.HAS_VULNERABILITY
        if parent.node_type == NodeType.TECHNOLOGY:
            edge_type = EdgeType.TECH_VULNERABILITY
        self._repo.add_edge_safe(
            parent.node_id, stored.node_id, edge_type,
        )
        return stored

    # =================================================================
    # QUERY API
    # =================================================================

    def get_hosts(self) -> List[HostNode]:
        """Return all host nodes."""
        return self._repo.get_nodes_by_type(NodeType.HOST)

    def get_ports(self, host: HostNode) -> List[PortNode]:
        """Return all ports for a host."""
        return self._repo.neighbors(host.node_id, EdgeType.HOSTS_PORT)

    def get_services(self, host_or_port: GraphNode) -> List[ServiceNode]:
        """
        Return services. If given a Host, returns all services across
        all ports. If given a Port, returns services on that port.
        """
        if host_or_port.node_type == NodeType.HOST:
            # Host → Ports → Services
            result = []
            for port in self.get_ports(host_or_port):
                result.extend(
                    self._repo.neighbors(port.node_id, EdgeType.RUNS_SERVICE)
                )
            return result
        return self._repo.neighbors(
            host_or_port.node_id, EdgeType.RUNS_SERVICE
        )

    def get_endpoints(self, service: ServiceNode) -> List[EndpointNode]:
        """Return all endpoints for a service."""
        return self._repo.neighbors(
            service.node_id, EdgeType.EXPOSES_ENDPOINT
        )

    def get_parameters(self, endpoint: EndpointNode) -> List[ParameterNode]:
        """Return all parameters for an endpoint."""
        return self._repo.neighbors(
            endpoint.node_id, EdgeType.HAS_PARAMETER
        )

    def get_vulnerabilities(
        self, node: GraphNode
    ) -> List[VulnerabilityNode]:
        """Return vulnerabilities attached to any node."""
        return self._repo.neighbors(
            node.node_id, EdgeType.HAS_VULNERABILITY
        ) + self._repo.neighbors(
            node.node_id, EdgeType.TECH_VULNERABILITY
        )

    def get_technologies(self, node: GraphNode) -> List[TechnologyNode]:
        """Return technologies used by a service or endpoint."""
        return self._repo.neighbors(
            node.node_id, EdgeType.USES_TECHNOLOGY
        )

    def get_all_vulnerabilities(self) -> List[VulnerabilityNode]:
        """Return every vulnerability in the graph."""
        return self._repo.get_nodes_by_type(NodeType.VULNERABILITY)

    # =================================================================
    # ATTACK PATH ANALYSIS
    # =================================================================

    def find_attack_paths(
        self,
        min_severity: str = "low",
    ) -> List[Dict[str, Any]]:
        """
        Discover attack paths: chains from Host down to Vulnerability.

        Returns a list of dicts:
            {
                "path": [node_id, ...],
                "labels": [label, ...],
                "vulnerabilities": [VulnerabilityNode, ...],
                "max_severity": "critical",
                "depth": 5,
            }
        """
        severity_rank = {
            "critical": 5, "high": 4, "medium": 3,
            "low": 2, "info": 1,
        }
        min_rank = severity_rank.get(min_severity, 1)

        vuln_nodes = self.get_all_vulnerabilities()
        if not vuln_nodes:
            return []

        paths = []
        for vuln in vuln_nodes:
            vuln_rank = severity_rank.get(
                getattr(vuln, "severity", "info"), 1
            )
            if vuln_rank < min_rank:
                continue

            # Trace back from vulnerability to all host ancestors
            ancestors = self._repo.ancestors(vuln.node_id, max_depth=10)
            host_ancestors = [
                a for a in ancestors if a.node_type == NodeType.HOST
            ]

            for host in host_ancestors:
                # Find all paths from host to this vulnerability
                chain_paths = self._repo.all_paths(
                    host.node_id, vuln.node_id, max_depth=8
                )
                for chain in chain_paths:
                    labels = []
                    for nid in chain:
                        node = self._repo.get_node(nid)
                        labels.append(
                            node.label if node else nid
                        )
                    paths.append({
                        "path": chain,
                        "labels": labels,
                        "vulnerability": vuln.to_dict(),
                        "max_severity": getattr(vuln, "severity", "info"),
                        "depth": len(chain),
                    })

        # Sort by severity (descending), then depth (ascending)
        paths.sort(
            key=lambda p: (
                -severity_rank.get(p["max_severity"], 0),
                p["depth"],
            )
        )
        return paths

    def get_vulnerable_chains(self) -> List[Dict[str, Any]]:
        """
        Simplified: return high/critical vulnerability paths only.
        Useful for agent reasoning prompts.
        """
        return self.find_attack_paths(min_severity="high")

    def get_attack_surface_summary(self) -> Dict[str, Any]:
        """
        Summary statistics for agents and reporting.
        """
        vulns = self.get_all_vulnerabilities()
        severity_dist = {}
        for v in vulns:
            sev = getattr(v, "severity", "info")
            severity_dist[sev] = severity_dist.get(sev, 0) + 1

        return {
            "graph_stats": self._repo.summary(),
            "vulnerability_count": len(vulns),
            "severity_distribution": severity_dist,
            "attack_paths_count": len(self.find_attack_paths()),
            "critical_paths_count": len(
                self.find_attack_paths(min_severity="critical")
            ),
        }

    # =================================================================
    # OBSERVATION INGESTION (called by EvidenceEngine)
    # =================================================================

    def ingest_nmap_output(
        self,
        stdout: str,
        target_host: str,
        source_tool: str = "nmap",
    ):
        """
        Parse nmap stdout and populate the graph with
        Host → Port → Service nodes.

        Handles standard nmap -sV output format:
            PORT     STATE SERVICE  VERSION
            22/tcp   open  ssh      OpenSSH 8.9p1
            80/tcp   open  http     Apache httpd 2.4.52
        """
        host = self.register_host(
            hostname=target_host, source_tool=source_tool,
        )

        # Parse port lines
        port_re = re.compile(
            r"(\d+)/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)\s*(.*)"
        )
        for match in port_re.finditer(stdout):
            port_num = int(match.group(1))
            proto = match.group(2)
            state = match.group(3)
            svc_name = match.group(4)
            version = match.group(5).strip()

            if state != "open":
                continue

            port = self.register_port(
                host, port_num, proto, state, source_tool=source_tool,
            )
            self.register_service(
                port, svc_name, version=version, source_tool=source_tool,
            )

        # Parse OS detection
        os_match = re.search(r"OS details?:\s*(.+)", stdout)
        if os_match:
            host.os_guess = os_match.group(1).strip()

    def ingest_http_discovery(
        self,
        urls: List[str],
        service: Optional[ServiceNode] = None,
        target_host: str = "",
        source_tool: str = "discovery",
    ):
        """
        Populate graph from discovered URLs.
        Creates Service → Endpoint and Endpoint → Parameter nodes.
        """
        from urllib.parse import urlparse, parse_qs

        # Auto-find http service if not provided
        if not service:
            services = self._repo.get_nodes_by_type(NodeType.SERVICE)
            http_services = [
                s for s in services
                if getattr(s, "service_name", "") in ("http", "https", "http-proxy")
            ]
            service = http_services[0] if http_services else None

        if not service:
            # Create minimal service stub
            host = self.register_host(hostname=target_host, source_tool=source_tool)
            port = self.register_port(host, 80, source_tool=source_tool)
            service = self.register_service(port, "http", source_tool=source_tool)

        for url in urls:
            parsed = urlparse(url)
            path = parsed.path or "/"

            ep = self.register_endpoint(
                service, path, method="GET", source_tool=source_tool,
            )

            # Extract query parameters
            params = parse_qs(parsed.query)
            for name, values in params.items():
                self.register_parameter(
                    ep, name, param_type="query",
                    sample_value=values[0] if values else "",
                    source_tool=source_tool,
                )

    def ingest_observation(
        self,
        observation: Dict[str, Any],
        target_host: str = "",
    ):
        """
        Generic observation → graph node mapper.

        Maps observation types to graph registrations:
          - OPEN_PORT → Port + Service
          - HTTP_HEADER → Technology
          - URL_DISCOVERED → Endpoint
          - FORM_DISCOVERED → Endpoint + Parameters
          - VULNERABILITY → Vulnerability
        """
        obs_type = observation.get("obs_type", "")
        tool = observation.get("tool", "")
        value = observation.get("value", {})

        if isinstance(value, str):
            try:
                value = json.loads(value)
            except Exception:
                value = {"raw": value}

        # Ensure host exists
        host = None
        if target_host:
            host = self.register_host(
                hostname=target_host, source_tool=tool,
            )

        if obs_type == "OPEN_PORT" and host:
            port_num = value.get("port", 0)
            proto = value.get("protocol", "tcp")
            svc_name = value.get("service", "unknown")
            version = value.get("version", "")

            if port_num:
                port = self.register_port(
                    host, int(port_num), proto, source_tool=tool,
                )
                if svc_name and svc_name != "unknown":
                    self.register_service(
                        port, svc_name, version=version, source_tool=tool,
                    )

        elif obs_type == "HTTP_HEADER":
            header_name = value.get("header", "")
            header_value = value.get("value", "")
            # Detect technologies from headers (Server, X-Powered-By)
            if header_name.lower() in ("server", "x-powered-by"):
                services = self._repo.get_nodes_by_type(NodeType.SERVICE)
                http_svc = next(
                    (s for s in services
                     if getattr(s, "service_name", "") in ("http", "https")),
                    None,
                )
                if http_svc:
                    self.register_technology(
                        http_svc, tech_name=header_value,
                        tech_category="server", source_tool=tool,
                    )

        elif obs_type in ("URL_DISCOVERED", "ENDPOINT"):
            url = value.get("url", "") or value.get("path", "")
            if url:
                services = self._repo.get_nodes_by_type(NodeType.SERVICE)
                http_svc = next(
                    (s for s in services
                     if getattr(s, "service_name", "") in ("http", "https")),
                    None,
                )
                if http_svc:
                    from urllib.parse import urlparse
                    path = urlparse(url).path or url
                    self.register_endpoint(
                        http_svc, path, source_tool=tool,
                    )

        elif obs_type == "FORM_DISCOVERED":
            action = value.get("action", "")
            method = value.get("method", "POST")
            inputs = value.get("inputs", [])

            services = self._repo.get_nodes_by_type(NodeType.SERVICE)
            http_svc = next(
                (s for s in services
                 if getattr(s, "service_name", "") in ("http", "https")),
                None,
            )
            if http_svc and action:
                ep = self.register_endpoint(
                    http_svc, action, method=method, source_tool=tool,
                )
                for inp in inputs:
                    name = inp.get("name", "") if isinstance(inp, dict) else str(inp)
                    if name:
                        self.register_parameter(
                            ep, name, param_type="form", source_tool=tool,
                        )

        elif obs_type == "VULNERABILITY":
            title = value.get("title", value.get("vuln_type", "unknown"))
            sev = value.get("severity", "info")
            conf = value.get("confidence", "unverified")
            snippet = value.get("evidence_snippet", "")
            ev_file = value.get("evidence_file", observation.get("file_path", ""))

            # Try to attach to the most specific existing node
            parent = self._find_best_parent_for_vuln(value)
            if parent:
                self.register_vulnerability(
                    parent, title, severity=sev, confidence=conf,
                    evidence_snippet=snippet, evidence_file=ev_file,
                    source_tool=tool,
                    cve=value.get("cve", ""),
                    description=value.get("description", ""),
                )

    def _find_best_parent_for_vuln(
        self, value: Dict[str, Any]
    ) -> Optional[GraphNode]:
        """
        Find the most specific node to attach a vulnerability to.
        Priority: Parameter > Endpoint > Service > Host.
        """
        # Try parameter match
        param_name = value.get("parameter", "")
        if param_name:
            params = self._repo.get_nodes_by_type(NodeType.PARAMETER)
            for p in params:
                if getattr(p, "param_name", "") == param_name:
                    return p

        # Try endpoint match
        url = value.get("url", "") or value.get("path", "")
        if url:
            from urllib.parse import urlparse
            path = urlparse(url).path or url
            endpoints = self._repo.get_nodes_by_type(NodeType.ENDPOINT)
            for ep in endpoints:
                if getattr(ep, "path", "") == path:
                    return ep

        # Try service match
        svc_name = value.get("service", "")
        if svc_name:
            services = self._repo.get_nodes_by_type(NodeType.SERVICE)
            for s in services:
                if getattr(s, "service_name", "") == svc_name:
                    return s

        # Fallback: first host
        hosts = self._repo.get_nodes_by_type(NodeType.HOST)
        return hosts[0] if hosts else None

    # =================================================================
    # AGENT CONTEXT BUILDER
    # =================================================================

    def build_agent_context(self) -> str:
        """
        Build a text summary of the attack surface for agent prompts.

        Returns a structured text block that can be injected into
        Planner/Scanner/Critic contexts for graph-aware reasoning.
        """
        hosts = self.get_hosts()
        if not hosts:
            return "[ATTACK_SURFACE_GRAPH]\nNo assets discovered.\n[/ATTACK_SURFACE_GRAPH]"

        lines = ["[ATTACK_SURFACE_GRAPH]"]

        for host in hosts:
            lines.append(f"\nHost: {host.label} (IP: {host.ip})")
            for port in self.get_ports(host):
                lines.append(f"  Port: {port.label} ({port.state})")
                for svc in self._repo.neighbors(
                    port.node_id, EdgeType.RUNS_SERVICE
                ):
                    lines.append(f"    Service: {svc.label}")
                    for tech in self.get_technologies(svc):
                        lines.append(f"      Tech: {tech.label}")
                    for ep in self.get_endpoints(svc):
                        lines.append(f"    Endpoint: {ep.label}")
                        for param in self.get_parameters(ep):
                            lines.append(f"      Param: {param.label}")
                        for vuln in self.get_vulnerabilities(ep):
                            lines.append(
                                f"      ⚠ VULN: {vuln.label} "
                                f"[{getattr(vuln, 'severity', 'info')}]"
                            )

        # Attack paths
        paths = self.find_attack_paths(min_severity="medium")
        if paths:
            lines.append(f"\nAttack Paths ({len(paths)}):")
            for i, p in enumerate(paths[:10]):
                chain = " → ".join(p["labels"])
                lines.append(
                    f"  [{p['max_severity'].upper()}] {chain}"
                )

        lines.append("[/ATTACK_SURFACE_GRAPH]")
        return "\n".join(lines)

    # =================================================================
    # PERSISTENCE
    # =================================================================

    def save(self, path: str):
        """Save graph to JSON file."""
        self._repo.save(path)

    def load(self, path: str) -> bool:
        """Load graph from JSON file."""
        return self._repo.load(path)

    def save_to_pack(self, pack_path: str):
        """Save graph to the evidence pack directory."""
        graph_path = os.path.join(pack_path, "attack_surface_graph.json")
        self.save(graph_path)

    def summary(self) -> Dict[str, int]:
        """Node count by type."""
        return self._repo.summary()
