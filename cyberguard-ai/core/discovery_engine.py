"""
DiscoveryEngine — Intelligent application discovery orchestrator for CyberGuard-AI.

Orchestrates the full discovery workflow:
  1. Initial seed scan (probe target, detect technologies)
  2. Crawler expansion (Playwright-based dynamic crawling)
  3. Parameter extraction (from all discovered content)
  4. Graph update (register endpoints, params, techs in AttackSurfaceGraph)
  5. Target generation (return ranked targets for scanning phases)

Integration points:
  - AttackSurfaceGraph: all discoveries auto-populate the graph
  - EvidenceEngine: discovery results feed into the RT pipeline
  - PlannerAgent: uses graph context for attack plan generation
  - ScannerAgent: auto-tests discovered parameters

Usage:
    engine = DiscoveryEngine(ctx)
    targets = await engine.discover("https://example.com")
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, TYPE_CHECKING
from urllib.parse import urlparse

from core.web_crawler import WebCrawler, CrawlConfig, CrawlResult
from core.parameter_extractor import (
    ParameterExtractor, ParameterResult, EndpointResult, FormResult,
)

if TYPE_CHECKING:
    from core.execution_context import ExecutionContext
    from core.attack_surface_graph import AttackSurfaceGraph

logger = logging.getLogger(__name__)


# -------------------------------------------------------------------------
# Discovery result
# -------------------------------------------------------------------------

@dataclass
class DiscoveryResult:
    """Aggregate output of the discovery engine."""
    target: str = ""
    urls_count: int = 0
    endpoints_count: int = 0
    parameters_count: int = 0
    forms_count: int = 0
    technologies: List[Dict[str, str]] = field(default_factory=list)
    top_candidates: List[Dict[str, Any]] = field(default_factory=list)
    url_list: List[str] = field(default_factory=list)
    param_templates: List[Dict[str, Any]] = field(default_factory=list)
    auth_flows: List[Dict[str, Any]] = field(default_factory=list)
    crawl_stats: Dict[str, Any] = field(default_factory=dict)
    graph_stats: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "urls_count": self.urls_count,
            "endpoints_count": self.endpoints_count,
            "parameters_count": self.parameters_count,
            "forms_count": self.forms_count,
            "technologies": self.technologies,
            "top_candidates_count": len(self.top_candidates),
            "auth_flows_count": len(self.auth_flows),
            "crawl_stats": self.crawl_stats,
            "graph_stats": self.graph_stats,
        }


# -------------------------------------------------------------------------
# DiscoveryEngine
# -------------------------------------------------------------------------

class DiscoveryEngine:
    """
    Intelligent discovery orchestrator.

    Replaces static nmap+curl enumeration with dynamic
    Playwright-based application crawling and graph-aware
    parameter extraction.
    """

    # Injectable parameter heuristic score weights
    _SCORE_WEIGHTS = {
        "has_params": 5,
        "is_form": 5,
        "injectable_param": 8,
        "api_endpoint": 6,
        "dynamic_route": 4,
        "xhr_discovered": 7,
        "auth_related": 10,
        "js_route": 3,
    }

    def __init__(
        self,
        ctx: Optional["ExecutionContext"] = None,
        crawl_config: Optional[CrawlConfig] = None,
    ):
        self._ctx = ctx
        self._extractor = ParameterExtractor()

        # Build crawl config from context or defaults
        if crawl_config:
            self._crawl_config = crawl_config
        elif ctx and hasattr(ctx, "config"):
            cfg = ctx.config
            discovery_cfg = getattr(cfg, "discovery", {})
            max_urls = 200
            if isinstance(discovery_cfg, dict):
                max_urls = discovery_cfg.get("max_urls", 200)
            elif hasattr(discovery_cfg, "get"):
                max_urls = discovery_cfg.get("max_urls", 200)
            self._crawl_config = CrawlConfig(
                max_depth=3,
                max_pages=min(max_urls, 150),
                delay=0.3,
            )
        else:
            self._crawl_config = CrawlConfig()

        self._crawler = WebCrawler(config=self._crawl_config)

    # -----------------------------------------------------------------
    # Main discovery entry point
    # -----------------------------------------------------------------

    async def discover(self, target_url: str) -> DiscoveryResult:
        """
        Run the full discovery workflow.

        1. Seed scan (probe, technology detection)
        2. Crawler expansion
        3. Parameter extraction
        4. Graph population
        5. Target scoring and ranking

        Returns:
            DiscoveryResult with ranked targets for scanning.
        """
        result = DiscoveryResult(target=target_url)
        t0 = time.monotonic()

        self._emit("discovery.start", target=target_url)

        # Phase 1: Seed scan
        logger.info(f"Discovery Phase 1: Seed scan → {target_url}")
        seed_data = await self._seed_scan(target_url)

        # Phase 2: Crawl expansion
        logger.info("Discovery Phase 2: Crawler expansion")
        crawl_result = await self._crawler.crawl(target_url)
        result.crawl_stats = crawl_result.to_dict()

        # Phase 3: Parameter extraction (deep pass)
        logger.info("Discovery Phase 3: Deep parameter extraction")
        all_endpoints, all_params = self._deep_extract(crawl_result)

        # Phase 4: Graph population
        logger.info("Discovery Phase 4: Graph population")
        self._populate_graph(
            target_url, crawl_result, all_endpoints, all_params
        )

        # Phase 5: Score and rank targets
        logger.info("Discovery Phase 5: Target scoring")
        candidates = self._score_and_rank(
            crawl_result, all_endpoints, all_params
        )

        # Populate result
        result.urls_count = len(crawl_result.urls_discovered)
        result.endpoints_count = len(all_endpoints)
        result.parameters_count = len(all_params)
        result.forms_count = len(crawl_result.forms)
        result.technologies = crawl_result.technologies
        result.top_candidates = candidates[:50]
        result.url_list = crawl_result.urls_discovered[:200]
        result.auth_flows = crawl_result.auth_flows
        result.param_templates = self._build_param_templates(all_params)

        graph = self._get_graph()
        if graph:
            result.graph_stats = graph.summary()

        elapsed = time.monotonic() - t0
        self._emit(
            "discovery.complete",
            urls=result.urls_count,
            endpoints=result.endpoints_count,
            parameters=result.parameters_count,
            duration_sec=round(elapsed, 1),
        )

        # Persist discovery artifacts
        self._save_discovery_artifacts(target_url, result, crawl_result)

        logger.info(
            f"Discovery complete in {elapsed:.1f}s: "
            f"{result.urls_count} URLs, {result.endpoints_count} endpoints, "
            f"{result.parameters_count} params, {result.forms_count} forms"
        )

        return result

    # -----------------------------------------------------------------
    # Phase 1: Seed scan
    # -----------------------------------------------------------------

    async def _seed_scan(
        self, target_url: str
    ) -> Dict[str, Any]:
        """Initial probe of the target to detect basic info."""
        seed_data: Dict[str, Any] = {
            "status_code": 0,
            "technologies": [],
            "headers": {},
        }

        try:
            import requests as _req
            resp = _req.get(
                target_url, timeout=10, verify=False,
                allow_redirects=True,
                headers={"User-Agent": "CyberGuard-AI/1.0"},
            )
            seed_data["status_code"] = resp.status_code
            seed_data["headers"] = dict(resp.headers)
            seed_data["technologies"] = self._extractor.detect_technologies(
                resp.text
            )

            # Extract initial params from landing page
            initial = self._extractor.extract_all(
                url=target_url,
                html=resp.text,
                headers=dict(resp.headers),
                cookie_header=resp.headers.get("set-cookie", ""),
            )
            seed_data["initial_params"] = len(initial.parameters)
            seed_data["initial_forms"] = len(initial.forms)

        except Exception as e:
            logger.warning(f"Seed scan failed: {e}")
            seed_data["error"] = str(e)

        return seed_data

    # -----------------------------------------------------------------
    # Phase 3: Deep parameter extraction
    # -----------------------------------------------------------------

    def _deep_extract(
        self, crawl_result: CrawlResult
    ) -> tuple:
        """
        Second pass: extract parameters from all collected content.
        Merges with crawl-time extractions for completeness.
        """
        all_endpoints = list(crawl_result.endpoints)
        all_params = list(crawl_result.parameters)

        # Extract from XHR payloads
        for xhr in crawl_result.xhr_requests:
            if xhr.get("post_data"):
                parsed = urlparse(xhr["url"])
                json_params = self._extractor.extract_from_json(
                    xhr["post_data"],
                    endpoint=parsed.path,
                    method=xhr.get("method", "POST"),
                )
                all_params.extend(json_params)

        # Extract REST params from JS routes
        for route in crawl_result.js_routes:
            rest_params = self._extractor.extract_rest_params(route["url"])
            all_params.extend(rest_params)

        # Deduplicate
        seen = set()
        unique_params = []
        for p in all_params:
            key = f"{p.name}|{p.param_type}|{p.endpoint_path}"
            if key not in seen:
                seen.add(key)
                unique_params.append(p)

        return all_endpoints, unique_params

    # -----------------------------------------------------------------
    # Phase 4: Graph population
    # -----------------------------------------------------------------

    def _populate_graph(
        self,
        target_url: str,
        crawl_result: CrawlResult,
        endpoints: List[EndpointResult],
        params: List[ParameterResult],
    ):
        """Register all discoveries in the AttackSurfaceGraph."""
        graph = self._get_graph()
        if not graph:
            return

        parsed = urlparse(target_url)
        host = graph.register_host(
            hostname=parsed.netloc,
            source_tool="discovery_engine",
        )

        # Determine port/service
        port_num = parsed.port or (443 if parsed.scheme == "https" else 80)
        port = graph.register_port(
            host, port_num, source_tool="discovery_engine",
        )
        svc = graph.register_service(
            port, parsed.scheme or "http",
            source_tool="discovery_engine",
        )

        # Register technologies
        for tech in crawl_result.technologies:
            graph.register_technology(
                svc,
                tech_name=tech["name"],
                tech_version=tech.get("version", ""),
                tech_category=tech.get("category", ""),
                source_tool="discovery_engine",
            )

        # Register endpoints
        endpoint_map = {}  # path → EndpointNode
        for ep in endpoints:
            ep_node = graph.register_endpoint(
                svc,
                path=ep.path,
                method=ep.method,
                status_code=ep.status_code,
                content_type=ep.content_type,
                source_tool="discovery_engine",
            )
            endpoint_map[ep.path] = ep_node

        # Register parameters
        for param in params:
            ep_path = param.endpoint_path or "/"
            ep_node = endpoint_map.get(ep_path)
            if not ep_node:
                # Create endpoint node on-the-fly
                ep_node = graph.register_endpoint(
                    svc, path=ep_path, method=param.method,
                    source_tool="discovery_engine",
                )
                endpoint_map[ep_path] = ep_node

            graph.register_parameter(
                ep_node,
                param_name=param.name,
                param_type=param.param_type,
                sample_value=param.sample_value,
                source_tool="discovery_engine",
            )

        # Register XHR-discovered endpoints
        for xhr in crawl_result.xhr_requests:
            xhr_parsed = urlparse(xhr["url"])
            if xhr_parsed.netloc == parsed.netloc:
                xhr_path = xhr_parsed.path or "/"
                if xhr_path not in endpoint_map:
                    ep_node = graph.register_endpoint(
                        svc,
                        path=xhr_path,
                        method=xhr.get("method", "GET"),
                        source_tool="xhr_intercept",
                    )
                    endpoint_map[xhr_path] = ep_node

        logger.info(
            f"Graph populated: {graph.summary().get('total_nodes', 0)} nodes"
        )

    # -----------------------------------------------------------------
    # Phase 5: Target scoring
    # -----------------------------------------------------------------

    def _score_and_rank(
        self,
        crawl_result: CrawlResult,
        endpoints: List[EndpointResult],
        params: List[ParameterResult],
    ) -> List[Dict[str, Any]]:
        """
        Score and rank discovered endpoints for scanning.

        Higher score = more likely to be vulnerable.
        """
        candidates = []
        W = self._SCORE_WEIGHTS

        # Build param index by endpoint
        param_index: Dict[str, List[ParameterResult]] = {}
        for p in params:
            key = p.endpoint_path or "/"
            param_index.setdefault(key, []).append(p)

        # Build XHR index
        xhr_paths = set()
        for xhr in crawl_result.xhr_requests:
            parsed = urlparse(xhr["url"])
            xhr_paths.add(parsed.path)

        # Build JS route index
        js_paths = set()
        for route in crawl_result.js_routes:
            js_paths.add(route["url"])

        for ep in endpoints:
            score = 0
            reasons = []
            ep_params = param_index.get(ep.path, [])

            # Has parameters
            if ep_params:
                score += W["has_params"]
                reasons.append("has_params")

            # Has injectable parameters
            injectable = [p for p in ep_params if p.injectable]
            if injectable:
                score += W["injectable_param"] * min(len(injectable), 3)
                reasons.append(f"injectable({len(injectable)})")

            # Is a form target
            if ep.forms:
                score += W["is_form"]
                reasons.append("form_target")

            # Is an API endpoint
            if any(
                seg in ep.path.lower()
                for seg in ("/api/", "/v1/", "/v2/", "/graphql", "/rest/")
            ):
                score += W["api_endpoint"]
                reasons.append("api_endpoint")

            # Discovered via XHR
            if ep.path in xhr_paths:
                score += W["xhr_discovered"]
                reasons.append("xhr_discovered")

            # Dynamic JS route
            if ep.path in js_paths:
                score += W["js_route"]
                reasons.append("js_route")

            # Auth-related
            auth_keywords = {"login", "auth", "sign", "password", "token"}
            if any(kw in ep.path.lower() for kw in auth_keywords):
                score += W["auth_related"]
                reasons.append("auth_related")

            # Build candidate
            first_param = ep_params[0].name if ep_params else ""
            candidate = {
                "url": ep.url or ep.path,
                "path": ep.path,
                "method": ep.method,
                "param": first_param,
                "param_count": len(ep_params),
                "injectable_count": len(injectable),
                "is_form": bool(ep.forms),
                "confidence_score": score,
                "reasons": reasons,
                "status_code": ep.status_code,
                "content_type": ep.content_type,
            }
            candidates.append(candidate)

        # Sort by score descending
        candidates.sort(
            key=lambda c: c["confidence_score"], reverse=True
        )
        return candidates

    # -----------------------------------------------------------------
    # Template generation
    # -----------------------------------------------------------------

    def _build_param_templates(
        self, params: List[ParameterResult]
    ) -> List[Dict[str, Any]]:
        """
        Build SQLMap-compatible parameter templates from discovered params.
        """
        templates = []
        seen = set()

        for p in params:
            if not p.injectable:
                continue

            key = f"{p.endpoint_path}|{p.name}|{p.method}"
            if key in seen:
                continue
            seen.add(key)

            if p.param_type == "query":
                template_url = (
                    f"{p.endpoint_path}?{p.name}=FUZZ"
                )
            elif p.param_type == "form":
                template_url = p.endpoint_path
            elif p.param_type == "path":
                template_url = p.endpoint_path
            else:
                continue

            templates.append({
                "template_url": template_url,
                "param": p.name,
                "param_type": p.param_type,
                "method": p.method,
                "sample_value": p.sample_value,
                "is_form": p.param_type == "form",
            })

        return templates

    # -----------------------------------------------------------------
    # Artifact persistence
    # -----------------------------------------------------------------

    def _save_discovery_artifacts(
        self,
        target_url: str,
        result: DiscoveryResult,
        crawl_result: CrawlResult,
    ):
        """Save discovery results to evidence pack."""
        pack_path = self._get_pack_path()
        if not pack_path:
            return

        raw_dir = os.path.join(pack_path, "raw_outputs")
        os.makedirs(raw_dir, exist_ok=True)

        # Save discovered URLs
        try:
            urls_path = os.path.join(raw_dir, "rt0_discovered_urls.json")
            with open(urls_path, "w", encoding="utf-8") as f:
                json.dump({
                    "target": target_url,
                    "url_list": result.url_list,
                    "param_templates": result.param_templates,
                    "urls_count": result.urls_count,
                    "endpoints_count": result.endpoints_count,
                    "parameters_count": result.parameters_count,
                }, f, indent=2, ensure_ascii=True)
        except Exception as e:
            logger.warning(f"Failed to save discovered URLs: {e}")

        # Save crawl report
        try:
            report_path = os.path.join(raw_dir, "discovery_report.json")
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump({
                    "result": result.to_dict(),
                    "technologies": result.technologies,
                    "auth_flows": result.auth_flows,
                    "top_candidates": result.top_candidates[:20],
                    "crawl_stats": result.crawl_stats,
                    "graph_stats": result.graph_stats,
                }, f, indent=2, ensure_ascii=True)
        except Exception as e:
            logger.warning(f"Failed to save discovery report: {e}")

        # Save graph snapshot
        graph = self._get_graph()
        if graph:
            try:
                graph.save_to_pack(pack_path)
            except Exception as e:
                logger.debug(f"Graph save failed: {e}")

    # -----------------------------------------------------------------
    # Context helpers
    # -----------------------------------------------------------------

    def _get_graph(self) -> Optional["AttackSurfaceGraph"]:
        """Get the attack surface graph from context."""
        if self._ctx:
            return getattr(self._ctx, "attack_graph", None)
        return None

    def _get_pack_path(self) -> Optional[str]:
        """Get the evidence pack path from context."""
        if self._ctx:
            return getattr(self._ctx, "pack_path", None)
        return None

    def _emit(self, event: str, **data):
        """Emit telemetry event if available."""
        if self._ctx:
            telemetry = getattr(self._ctx, "telemetry", None)
            if telemetry:
                telemetry.emit(event, **data)

    # -----------------------------------------------------------------
    # Agent integration helpers
    # -----------------------------------------------------------------

    def build_planner_context(self) -> str:
        """
        Build discovery context for PlannerAgent prompts.

        Returns a structured text block summarizing discovered
        attack surface for intelligent plan generation.
        """
        graph = self._get_graph()
        if not graph:
            return ""

        lines = ["[DISCOVERY_CONTEXT]"]
        stats = graph.summary()
        lines.append(
            f"Discovered: {stats.get('endpoint', 0)} endpoints, "
            f"{stats.get('parameter', 0)} parameters, "
            f"{stats.get('technology', 0)} technologies"
        )

        # High-value targets
        all_vulns = graph.get_all_vulnerabilities()
        if all_vulns:
            lines.append(f"\nKnown vulnerabilities: {len(all_vulns)}")

        # Attack surface from graph
        context = graph.build_agent_context()
        if context:
            lines.append(context)

        lines.append("[/DISCOVERY_CONTEXT]")
        return "\n".join(lines)

    def get_scanner_targets(self) -> List[Dict[str, Any]]:
        """
        Get injectable parameters for ScannerAgent auto-testing.

        Returns list of dicts with url, param, method for each
        injectable parameter discovered.
        """
        graph = self._get_graph()
        if not graph:
            return []

        targets = []
        from core.graph_entities import NodeType

        params = graph.repo.get_nodes_by_type(NodeType.PARAMETER)
        for param in params:
            # Get parent endpoint
            predecessors = graph.repo.predecessors(param.node_id)
            endpoint = next(
                (p for p in predecessors if p.node_type == NodeType.ENDPOINT),
                None,
            )
            if endpoint:
                targets.append({
                    "url": getattr(endpoint, "path", "/"),
                    "param": getattr(param, "param_name", ""),
                    "param_type": getattr(param, "param_type", "query"),
                    "method": getattr(endpoint, "method", "GET"),
                    "source": "discovery_engine",
                })

        return targets
