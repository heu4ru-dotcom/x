"""
TechnologyProfiler — Cache and normalize detected technology stacks.

Phase 11 Rev 3: Prevents repeated technology analysis across hypothesis
generation cycles by caching normalized tech fingerprints extracted
from AttackSurfaceGraph.

Features:
  - Normalizes raw tech strings into structured TechProfile objects
  - Caches profiles for O(1) lookup by tech name / version
  - Maps technologies to known vulnerability classes
  - Provides tech-aware context for HypothesisEngine and PayloadGenerator
"""

import hashlib
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


# ── Data Models ────────────────────────────────────────────────────────

@dataclass
class TechProfile:
    """Normalized technology fingerprint."""
    tech_id: str
    name: str             # e.g. "nginx"
    version: str = ""     # e.g. "1.21.6"
    category: str = ""    # e.g. "web_server", "framework", "language", "database", "cms"
    vendor: str = ""      # e.g. "F5/NGINX"
    node_id: str = ""     # graph node reference
    known_vuln_classes: List[str] = field(default_factory=list)
    confidence: float = 1.0

    @property
    def fingerprint(self) -> str:
        raw = f"{self.name.lower()}|{self.version}|{self.category}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


# ── Technology Mapping ─────────────────────────────────────────────────

# Maps normalized tech name → (category, known vuln classes)
TECH_KNOWLEDGE_BASE: Dict[str, Dict[str, Any]] = {
    "nginx":       {"category": "web_server",  "vulns": ["path_traversal", "ssrf", "header_injection"]},
    "apache":      {"category": "web_server",  "vulns": ["path_traversal", "ssrf", "mod_rewrite_bypass"]},
    "iis":         {"category": "web_server",  "vulns": ["path_traversal", "short_name_disclosure"]},
    "express":     {"category": "framework",   "vulns": ["sqli", "xss", "prototype_pollution"]},
    "django":      {"category": "framework",   "vulns": ["sqli", "xss", "csrf"]},
    "flask":       {"category": "framework",   "vulns": ["ssti", "xss", "path_traversal"]},
    "spring":      {"category": "framework",   "vulns": ["sqli", "deserialization", "spel_injection"]},
    "laravel":     {"category": "framework",   "vulns": ["sqli", "xss", "deserialization"]},
    "rails":       {"category": "framework",   "vulns": ["sqli", "xss", "cmd_injection"]},
    "php":         {"category": "language",    "vulns": ["sqli", "cmd_injection", "file_inclusion", "deserialization"]},
    "python":      {"category": "language",    "vulns": ["ssti", "cmd_injection", "deserialization"]},
    "java":        {"category": "language",    "vulns": ["deserialization", "sqli", "xxe"]},
    "node":        {"category": "language",    "vulns": ["prototype_pollution", "sqli", "cmd_injection"]},
    "nodejs":      {"category": "language",    "vulns": ["prototype_pollution", "sqli", "cmd_injection"]},
    "mysql":       {"category": "database",    "vulns": ["sqli"]},
    "postgres":    {"category": "database",    "vulns": ["sqli"]},
    "postgresql":  {"category": "database",    "vulns": ["sqli"]},
    "mssql":       {"category": "database",    "vulns": ["sqli"]},
    "mongodb":     {"category": "database",    "vulns": ["nosql_injection"]},
    "redis":       {"category": "database",    "vulns": ["cmd_injection", "ssrf"]},
    "wordpress":   {"category": "cms",         "vulns": ["sqli", "xss", "file_upload", "auth_bypass"]},
    "drupal":      {"category": "cms",         "vulns": ["sqli", "xss", "deserialization"]},
    "joomla":      {"category": "cms",         "vulns": ["sqli", "xss"]},
    "jquery":      {"category": "js_library",  "vulns": ["xss", "dom_xss"]},
    "react":       {"category": "js_library",  "vulns": ["xss"]},
    "angular":     {"category": "js_library",  "vulns": ["xss", "csti"]},
    "tomcat":      {"category": "app_server",  "vulns": ["path_traversal", "deserialization", "auth_bypass"]},
    "jetty":       {"category": "app_server",  "vulns": ["path_traversal", "information_disclosure"]},
}

# Version extraction pattern
_VERSION_RE = re.compile(r"[/\s]?(\d+(?:\.\d+){0,3})")


# ── TechnologyProfiler ────────────────────────────────────────────────

class TechnologyProfiler:
    """
    Cache and normalize detected technology stacks.

    Usage:
        profiler = TechnologyProfiler()
        profiler.ingest_from_graph(ctx.attack_graph)
        profile = profiler.get_profile("nginx")
        vuln_classes = profiler.get_vuln_classes_for_tech("express")
    """

    def __init__(self):
        self._cache: Dict[str, TechProfile] = {}   # name_lower → TechProfile
        self._by_node: Dict[str, TechProfile] = {}  # node_id → TechProfile
        self._ingested = False

    def ingest_from_graph(self, graph: Any) -> int:
        """Extract and cache all technology nodes from the graph."""
        if not graph:
            return 0

        try:
            from core.graph_entities import NodeType
            repo = getattr(graph, "repo", None)
            if not repo:
                return 0
            tech_nodes = repo.get_nodes_by_type(NodeType.TECHNOLOGY)
        except Exception as e:
            logger.debug("Tech extraction failed: %s", e)
            return 0

        count = 0
        for node in tech_nodes:
            raw_name = getattr(node, "tech_name", "") or getattr(node, "name", "")
            if not raw_name:
                continue
            profile = self._normalize(raw_name, getattr(node, "node_id", ""))
            self._cache[profile.name.lower()] = profile
            if profile.node_id:
                self._by_node[profile.node_id] = profile
            count += 1

        self._ingested = True
        logger.info("TechnologyProfiler: cached %d technology profiles", count)
        return count

    def get_profile(self, tech_name: str) -> Optional[TechProfile]:
        """Lookup cached profile by technology name (case-insensitive)."""
        return self._cache.get(tech_name.lower())

    def get_profile_by_node(self, node_id: str) -> Optional[TechProfile]:
        """Lookup cached profile by graph node ID."""
        return self._by_node.get(node_id)

    def get_all_profiles(self) -> List[TechProfile]:
        """Return all cached profiles."""
        return list(self._cache.values())

    def get_vuln_classes_for_tech(self, tech_name: str) -> List[str]:
        """Return known vulnerability classes for a technology."""
        profile = self.get_profile(tech_name)
        if profile:
            return list(profile.known_vuln_classes)
        # Fallback to knowledge base
        key = tech_name.lower()
        entry = TECH_KNOWLEDGE_BASE.get(key)
        return list(entry.get("vulns", [])) if entry else []

    def get_techs_by_category(self, category: str) -> List[TechProfile]:
        """Return all profiles matching a category."""
        return [p for p in self._cache.values() if p.category == category]

    def get_tech_stack_summary(self) -> Dict[str, Any]:
        """Return summary of the detected technology stack."""
        by_cat: Dict[str, List[str]] = {}
        all_vulns: Set[str] = set()
        for p in self._cache.values():
            cat = p.category or "unknown"
            by_cat.setdefault(cat, []).append(f"{p.name} {p.version}".strip())
            all_vulns.update(p.known_vuln_classes)

        return {
            "total_technologies": len(self._cache),
            "by_category": by_cat,
            "potential_vuln_classes": sorted(all_vulns),
        }

    # ── Normalization ──────────────────────────────────────────────────

    def _normalize(self, raw: str, node_id: str = "") -> TechProfile:
        """Parse raw tech string into a normalized TechProfile."""
        name = raw.strip()
        version = ""

        # Extract version
        m = _VERSION_RE.search(name)
        if m:
            version = m.group(1)
            name = name[:m.start()].strip().rstrip("/")

        # Normalize name
        name_lower = name.lower().replace("-", "").replace("_", "")

        # Lookup in knowledge base
        category = ""
        vuln_classes: List[str] = []
        for key, info in TECH_KNOWLEDGE_BASE.items():
            if key in name_lower or name_lower in key:
                category = info["category"]
                vuln_classes = list(info.get("vulns", []))
                break

        tech_id = hashlib.sha256(f"{name_lower}|{version}".encode()).hexdigest()[:12]

        return TechProfile(
            tech_id=tech_id,
            name=name,
            version=version,
            category=category,
            node_id=node_id,
            known_vuln_classes=vuln_classes,
        )
