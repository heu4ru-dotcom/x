"""
GlobalResearchMemory — Cluster-wide knowledge store (Phase 12).

Aggregates research findings from all nodes, prevents redundant
experiments across the cluster, and synchronizes learned strategies.

Extends the per-node ResearchMemory pattern for multi-node operation.
"""

import json
import logging
import os
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from core.research_memory import (
    ResearchMemory,
    ResearchHypothesis,
    LearnedStrategy,
    HypothesisStatus,
)

logger = logging.getLogger(__name__)


class GlobalResearchMemory:
    """
    Distributed knowledge store that aggregates research state from
    all cluster nodes.

    Usage:
        gmem = GlobalResearchMemory()
        gmem.merge_node_results("node-1", results)
        gmem.register_hypothesis_hash(hash, "node-1", "testing")
        known = gmem.is_hash_known(hash)
    """

    def __init__(
        self,
        storage_path: str = "knowledge/research/global_research_memory.json",
        node_count: int = 1,
    ):
        self._storage_path = storage_path
        self._node_count = node_count
        self._hash_registry: Dict[str, Dict[str, Any]] = {}  # hash → {node_id, status, ...}
        self._node_results: Dict[str, List[Dict]] = {}
        self._node_strategies: Dict[str, List[Dict]] = {}
        self._cluster_stats: Dict[str, int] = {
            "total_experiments": 0,
            "total_findings": 0,
            "total_strategies": 0,
            "duplicate_prevented": 0,
        }
        self._load()

    # ── Write (from nodes) ─────────────────────────────────────────────

    def merge_node_results(self, node_id: str, results: List[Dict]):
        """Merge experiment results from a node into the global store."""
        self._node_results.setdefault(node_id, [])
        for result in results:
            self._node_results[node_id].append(result)
            self._cluster_stats["total_experiments"] += 1
            self._cluster_stats["total_findings"] += len(result.get("findings", []))

        logger.info(
            "Merged %d results from node %s (total=%d)",
            len(results), node_id, self._cluster_stats["total_experiments"],
        )

    def merge_node_strategies(self, node_id: str, strategies: List[Dict]):
        """Merge learned strategies from a node."""
        self._node_strategies.setdefault(node_id, [])
        for strategy in strategies:
            # Dedup by strategy fingerprint
            existing_ids = {s.get("strategy_id") for s in self._node_strategies[node_id]}
            if strategy.get("strategy_id") not in existing_ids:
                self._node_strategies[node_id].append(strategy)
                self._cluster_stats["total_strategies"] += 1

    def register_hypothesis_hash(self, hash: str, node_id: str, status: str):
        """Register a hypothesis hash as being worked on by a node."""
        if hash in self._hash_registry:
            existing = self._hash_registry[hash]
            if existing.get("status") in (HypothesisStatus.CONFIRMED.value, HypothesisStatus.REFUTED.value):
                return  # Already resolved, don't overwrite
        self._hash_registry[hash] = {
            "node_id": node_id,
            "status": status,
            "registered_at": datetime.now(timezone.utc).isoformat(),
        }

    # ── Read (cluster-wide) ────────────────────────────────────────────

    def is_hash_known(self, hash: str) -> bool:
        """Check if a hypothesis hash is already being processed or completed."""
        return hash in self._hash_registry

    def get_hash_status(self, hash: str) -> Optional[Dict[str, Any]]:
        return self._hash_registry.get(hash)

    def is_hash_resolved(self, hash: str) -> bool:
        """Check if a hypothesis hash has a final resolution."""
        entry = self._hash_registry.get(hash)
        if not entry:
            return False
        return entry.get("status") in (
            HypothesisStatus.CONFIRMED.value,
            HypothesisStatus.REFUTED.value,
        )

    def get_cluster_stats(self) -> Dict[str, Any]:
        return {
            **self._cluster_stats,
            "active_nodes": len(self._node_results),
            "hash_registry_size": len(self._hash_registry),
        }

    def get_all_strategies(self) -> List[Dict]:
        """Return all strategies across all nodes."""
        all_strats = []
        for node_strats in self._node_strategies.values():
            all_strats.extend(node_strats)
        return sorted(all_strats, key=lambda s: s.get("success_rate", 0), reverse=True)

    def get_findings_by_node(self) -> Dict[str, List[Dict]]:
        """Return findings grouped by node."""
        result = {}
        for node_id, results in self._node_results.items():
            findings = []
            for r in results:
                findings.extend(r.get("findings", []))
            if findings:
                result[node_id] = findings
        return result

    def get_all_findings(self) -> List[Dict]:
        """Return all findings from all nodes."""
        findings = []
        for results in self._node_results.values():
            for r in results:
                findings.extend(r.get("findings", []))
        return findings

    # ── Sync ───────────────────────────────────────────────────────────

    def sync_to_lesson_repository(self, lesson_repo: Any):
        """Push all learned strategies to the LessonRepository."""
        if not lesson_repo:
            return
        for strategy in self.get_all_strategies():
            try:
                lesson_repo.add_lesson(
                    "research_strategies",
                    strategy.get("vuln_class", "unknown"),
                    {
                        "strategy_id": strategy.get("strategy_id"),
                        "technology": strategy.get("technology_context", ""),
                        "effective_payloads": strategy.get("effective_payloads", []),
                        "success_rate": strategy.get("success_rate", 0),
                        "source": f"global_research_memory",
                    },
                )
            except Exception as e:
                logger.debug("Strategy sync failed: %s", e)
        try:
            lesson_repo.save_lessons()
        except Exception:
            pass

    def export_for_node(self, node_id: str) -> Dict[str, Any]:
        """Export global knowledge for a specific node to sync locally."""
        # Share all strategies from other nodes
        other_strategies = []
        for nid, strats in self._node_strategies.items():
            if nid != node_id:
                other_strategies.extend(strats)

        return {
            "strategies_from_peers": other_strategies,
            "hash_registry": dict(self._hash_registry),
            "cluster_stats": self.get_cluster_stats(),
        }

    # ── Persistence ────────────────────────────────────────────────────

    def save(self):
        """Persist global state to disk."""
        os.makedirs(os.path.dirname(self._storage_path), exist_ok=True)
        data = {
            "schema_version": 1,
            "last_modified": datetime.now(timezone.utc).isoformat(),
            "hash_registry": self._hash_registry,
            "node_results": {k: v[-50:] for k, v in self._node_results.items()},  # cap per node
            "node_strategies": self._node_strategies,
            "cluster_stats": self._cluster_stats,
        }
        try:
            with open(self._storage_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)
        except Exception as e:
            logger.error("Failed to save global research memory: %s", e)

    def _load(self):
        """Load existing global state."""
        if not os.path.exists(self._storage_path):
            return
        try:
            with open(self._storage_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._hash_registry = data.get("hash_registry", {})
            self._node_results = data.get("node_results", {})
            self._node_strategies = data.get("node_strategies", {})
            self._cluster_stats.update(data.get("cluster_stats", {}))
        except Exception as e:
            logger.warning("Failed to load global research memory: %s", e)

    def create_cluster_snapshot(self, cluster_run_id: str):
        """Create a snapshot of the current cluster state."""
        snapshot_dir = os.path.join(os.path.dirname(self._storage_path), "cluster_snapshots")
        os.makedirs(snapshot_dir, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        path = os.path.join(snapshot_dir, f"cluster_{cluster_run_id}_{ts}.json")
        try:
            data = {
                "cluster_run_id": cluster_run_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "stats": self.get_cluster_stats(),
                "findings_count": len(self.get_all_findings()),
                "strategies_count": len(self.get_all_strategies()),
                "nodes": list(self._node_results.keys()),
            }
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            logger.info("Cluster snapshot: %s", path)
        except Exception as e:
            logger.error("Cluster snapshot failed: %s", e)
