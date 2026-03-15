"""
NodeCapabilityRegistry — Node capability tracking for experiment dispatch
(Phase 12).

Allows the ResearchCoordinator to assign experiments based on node
capabilities: crawler-enabled, heavy-fuzzing, API analysis, etc.

Each node declares its capabilities at registration time. The dispatcher
queries this registry to find the best-fit node for a given experiment.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


# ── Data Models ────────────────────────────────────────────────────────

@dataclass
class NodeCapability:
    """Description of a single node's capabilities."""
    node_id: str
    specializations: List[str] = field(default_factory=list)  # e.g. ["sqli", "xss", "api"]
    max_concurrent_experiments: int = 3
    supported_vuln_classes: List[str] = field(default_factory=list)
    features: Dict[str, bool] = field(default_factory=dict)  # e.g. {"crawler": True, "fuzzer": True}
    payload_strategies: List[str] = field(default_factory=list)
    technology_expertise: List[str] = field(default_factory=list)  # e.g. ["php", "java", "nodejs"]
    resource_tier: str = "standard"  # "light", "standard", "heavy"

    def has_feature(self, feature: str) -> bool:
        return self.features.get(feature, False)

    def supports_vuln_class(self, vuln_class: str) -> bool:
        if not self.supported_vuln_classes:
            return True  # no restrictions = supports all
        return vuln_class in self.supported_vuln_classes

    def specializes_in(self, vuln_class: str) -> bool:
        return vuln_class in self.specializations

    def has_tech_expertise(self, technology: str) -> bool:
        tech_lower = technology.lower()
        return any(t.lower() in tech_lower or tech_lower in t.lower()
                   for t in self.technology_expertise)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "specializations": self.specializations,
            "max_concurrent_experiments": self.max_concurrent_experiments,
            "supported_vuln_classes": self.supported_vuln_classes,
            "features": self.features,
            "payload_strategies": self.payload_strategies,
            "technology_expertise": self.technology_expertise,
            "resource_tier": self.resource_tier,
        }


# ── Default Capability Profiles ───────────────────────────────────────

CAPABILITY_PROFILES: Dict[str, Dict[str, Any]] = {
    "general": {
        "specializations": [],
        "max_concurrent_experiments": 3,
        "features": {"crawler": True, "fuzzer": True, "scanner": True},
        "resource_tier": "standard",
    },
    "crawler": {
        "specializations": ["web_app", "xss", "path_traversal"],
        "max_concurrent_experiments": 5,
        "features": {"crawler": True, "fuzzer": False, "scanner": True, "js_rendering": True},
        "resource_tier": "standard",
    },
    "fuzzer": {
        "specializations": ["sqli", "cmd_injection", "deserialization"],
        "max_concurrent_experiments": 2,
        "features": {"crawler": False, "fuzzer": True, "scanner": True, "heavy_payloads": True},
        "resource_tier": "heavy",
    },
    "api_analyzer": {
        "specializations": ["sqli", "auth_bypass", "nosql_injection"],
        "max_concurrent_experiments": 4,
        "features": {"crawler": False, "fuzzer": True, "scanner": True, "api_discovery": True},
        "resource_tier": "standard",
    },
    "infrastructure": {
        "specializations": ["ssrf", "ssrf_chain", "path_traversal"],
        "max_concurrent_experiments": 3,
        "features": {"crawler": False, "fuzzer": False, "scanner": True, "port_scan": True, "network_probe": True},
        "resource_tier": "light",
    },
}


# ── Registry ───────────────────────────────────────────────────────────

class NodeCapabilityRegistry:
    """
    Central registry for node capabilities.

    Usage:
        registry = NodeCapabilityRegistry()
        registry.register("node-1", NodeCapability(node_id="node-1", specializations=["sqli"]))
        best = registry.find_best_match("sqli", technology="mysql")
    """

    def __init__(self):
        self._capabilities: Dict[str, NodeCapability] = {}

    def register(self, node_id: str, capability: NodeCapability):
        """Register a node's capabilities."""
        self._capabilities[node_id] = capability
        logger.info(
            "Registered capabilities for %s: specializations=%s, features=%s",
            node_id, capability.specializations, list(capability.features.keys()),
        )

    def register_from_profile(self, node_id: str, profile_name: str = "general"):
        """Register using a predefined capability profile."""
        profile = CAPABILITY_PROFILES.get(profile_name, CAPABILITY_PROFILES["general"])
        cap = NodeCapability(
            node_id=node_id,
            specializations=list(profile.get("specializations", [])),
            max_concurrent_experiments=profile.get("max_concurrent_experiments", 3),
            features=dict(profile.get("features", {})),
            resource_tier=profile.get("resource_tier", "standard"),
        )
        self.register(node_id, cap)

    def deregister(self, node_id: str):
        self._capabilities.pop(node_id, None)

    def get_capability(self, node_id: str) -> Optional[NodeCapability]:
        return self._capabilities.get(node_id)

    def get_all(self) -> Dict[str, NodeCapability]:
        return dict(self._capabilities)

    def find_best_match(
        self,
        vuln_class: str,
        technology: str = "",
        requires_feature: str = "",
        healthy_nodes: Optional[List[str]] = None,
    ) -> List[str]:
        """
        Return node IDs ranked by fit for the given experiment profile.

        Scoring:
          specialization match    → +3
          vuln class supported    → +1
          technology expertise    → +2
          feature available       → +1
          resource tier bonus     → heavy=+1, standard=0, light=-1
        """
        scored: List[tuple] = []

        for nid, cap in self._capabilities.items():
            # Skip unhealthy nodes if health list provided
            if healthy_nodes is not None and nid not in healthy_nodes:
                continue

            score = 0.0

            # Specialization match
            if cap.specializes_in(vuln_class):
                score += 3.0

            # Vuln class supported
            if cap.supports_vuln_class(vuln_class):
                score += 1.0
            else:
                continue  # can't run this experiment

            # Technology expertise
            if technology and cap.has_tech_expertise(technology):
                score += 2.0

            # Feature requirement
            if requires_feature:
                if cap.has_feature(requires_feature):
                    score += 1.0
                else:
                    continue  # missing required feature

            # Resource tier
            tier_bonus = {"heavy": 1.0, "standard": 0.0, "light": -0.5}
            score += tier_bonus.get(cap.resource_tier, 0.0)

            scored.append((nid, score))

        scored.sort(key=lambda x: x[1], reverse=True)
        return [nid for nid, _ in scored]

    def get_summary(self) -> Dict[str, Any]:
        by_tier = {"heavy": 0, "standard": 0, "light": 0}
        all_specializations: Set[str] = set()
        for cap in self._capabilities.values():
            by_tier[cap.resource_tier] = by_tier.get(cap.resource_tier, 0) + 1
            all_specializations.update(cap.specializations)

        return {
            "total_nodes": len(self._capabilities),
            "by_resource_tier": by_tier,
            "all_specializations": sorted(all_specializations),
            "profiles_available": list(CAPABILITY_PROFILES.keys()),
        }
