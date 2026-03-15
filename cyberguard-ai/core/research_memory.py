"""
ResearchMemory — Versioned persistent knowledge store for research outcomes.

Phase 11: Autonomous Security Research Engine.

Tracks which hypotheses have been tested, their results, and derived
strategies.  Provides feedback signals to HypothesisEngine to avoid
re-testing refuted hypotheses and to amplify successful patterns.

Storage is JSON-based with:
  - Schema versioning and automatic migration
  - Per-scan snapshots for historical comparison
  - Fingerprint index for O(1) deduplication
  - Configurable retention policies
"""

import copy
import json
import logging
import os
import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ── Enums ──────────────────────────────────────────────────────────────

class HypothesisStatus(str, Enum):
    PENDING = "pending"
    VALIDATED = "validated"
    TESTING = "testing"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    SKIPPED = "skipped"
    TIMEOUT = "timeout"
    REJECTED = "rejected"


class ExperimentStatus(str, Enum):
    DESIGNED = "designed"
    BUDGET_RESERVED = "budget_reserved"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    ABORTED = "aborted"
    BUDGET_EXCEEDED = "budget_exceeded"
    BUDGET_DENIED = "budget_denied"


class ValidationRejectionReason(str, Enum):
    DUPLICATE = "duplicate"
    LOW_CONFIDENCE = "low_confidence"
    STALE = "stale"
    INFEASIBLE = "infeasible"
    REDUNDANT = "redundant"


# ── Data Models ────────────────────────────────────────────────────────

@dataclass
class ResearchHypothesis:
    hypothesis_id: str
    title: str
    vuln_class: str
    target_nodes: List[str]
    rationale: str
    confidence: float = 0.5
    priority: int = 3
    required_payloads: int = 10
    status: str = HypothesisStatus.PENDING.value
    fingerprint: str = ""
    created_at: str = ""
    technology: str = ""     # Rev3: included in deterministic hash
    param_type: str = ""     # Rev3: included in deterministic hash

    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat()
        if not self.fingerprint:
            self.fingerprint = self._compute_fingerprint()

    def _compute_fingerprint(self) -> str:
        """Deterministic semantic hash for cross-scan deduplication (Rev3)."""
        canonical = (
            f"{self.vuln_class}"
            f"|{'|'.join(sorted(self.target_nodes))}"
            f"|{self.technology.lower()}"
            f"|{self.param_type.lower()}"
        )
        return hashlib.sha256(canonical.encode()).hexdigest()[:16]


@dataclass
class LearnedStrategy:
    strategy_id: str
    vuln_class: str
    technology_context: str
    effective_payloads: List[str] = field(default_factory=list)
    effective_mutations: List[str] = field(default_factory=list)
    success_rate: float = 0.0
    sample_size: int = 0
    discovered_at: str = ""
    last_used: str = ""
    schema_version: int = 2

    def __post_init__(self):
        if not self.discovered_at:
            self.discovered_at = datetime.now(timezone.utc).isoformat()
        if not self.last_used:
            self.last_used = self.discovered_at


@dataclass
class MemorySnapshot:
    scan_id: str
    timestamp: str
    schema_version: int
    hypothesis_count: int
    strategy_count: int
    novel_findings: int
    file_path: str


# ── ResearchMemory ─────────────────────────────────────────────────────

class ResearchMemory:
    """Versioned persistent store for research knowledge."""

    CURRENT_SCHEMA_VERSION = 2

    def __init__(
        self,
        storage_path: str = "knowledge/research/research_memory.json",
        max_snapshots: int = 20,
        max_hypotheses: int = 200,
        max_strategies: int = 100,
    ):
        self.storage_path = storage_path
        self._max_snapshots = max_snapshots
        self._max_hypotheses = max_hypotheses
        self._max_strategies = max_strategies
        self._snapshot_dir = os.path.join(os.path.dirname(storage_path), "snapshots")
        self._data = self._load()
        self.migrate()

    # ── Persistence ────────────────────────────────────────────────────

    def _empty_store(self) -> Dict[str, Any]:
        return {
            "schema_version": self.CURRENT_SCHEMA_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "last_modified": datetime.now(timezone.utc).isoformat(),
            "snapshot_count": 0,
            "data": {
                "hypotheses": [],
                "experiments": [],
                "strategies": [],
                "fingerprint_index": {},
                "stats": {
                    "total_hypotheses": 0,
                    "confirmed_hypotheses": 0,
                    "refuted_hypotheses": 0,
                    "rejected_hypotheses": 0,
                    "total_experiments": 0,
                    "total_payloads_sent": 0,
                    "total_budget_consumed": 0,
                    "novel_findings": 0,
                },
            },
        }

    def _load(self) -> Dict[str, Any]:
        if os.path.exists(self.storage_path):
            try:
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.error("Failed to load research memory: %s", e)
        return self._empty_store()

    def save(self):
        """Persist current state to disk."""
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        self._data["last_modified"] = datetime.now(timezone.utc).isoformat()
        self._prune()
        try:
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(self._data, f, indent=2, default=str)
        except Exception as e:
            logger.error("Failed to save research memory: %s", e)

    # ── Schema Migration ───────────────────────────────────────────────

    def get_schema_version(self) -> int:
        return self._data.get("schema_version", 1)

    def migrate(self):
        """Auto-migrate from older schema versions."""
        version = self.get_schema_version()
        if version >= self.CURRENT_SCHEMA_VERSION:
            return

        logger.info("Migrating research memory from v%d to v%d", version, self.CURRENT_SCHEMA_VERSION)

        # Backup before migration
        if os.path.exists(self.storage_path):
            backup_path = self.storage_path + f".v{version}.bak"
            try:
                with open(self.storage_path, "r", encoding="utf-8") as src:
                    with open(backup_path, "w", encoding="utf-8") as dst:
                        dst.write(src.read())
                logger.info("Pre-migration backup: %s", backup_path)
            except Exception as e:
                logger.warning("Backup failed, aborting migration: %s", e)
                return

        try:
            if version < 2:
                self._migrate_v1_to_v2()
            self._data["schema_version"] = self.CURRENT_SCHEMA_VERSION
            self.save()
            logger.info("Migration complete.")
        except Exception as e:
            logger.error("Migration failed: %s — restoring backup", e)
            try:
                with open(backup_path, "r", encoding="utf-8") as f:
                    self._data = json.load(f)
            except Exception:
                self._data = self._empty_store()

    def _migrate_v1_to_v2(self):
        """Add fingerprint_index, snapshot_count, budget tracking, schema_version to strategies."""
        data = self._data.get("data", self._data)
        if "data" not in self._data:
            self._data = {"data": data}

        d = self._data["data"]
        d.setdefault("fingerprint_index", {})
        d.setdefault("stats", {})
        d["stats"].setdefault("rejected_hypotheses", 0)
        d["stats"].setdefault("total_budget_consumed", 0)
        self._data.setdefault("snapshot_count", 0)
        self._data.setdefault("created_at", datetime.now(timezone.utc).isoformat())

        # Add schema_version to existing strategies
        for s in d.get("strategies", []):
            s.setdefault("schema_version", 2)

        # Rebuild fingerprint index
        for h in d.get("hypotheses", []):
            fp = h.get("fingerprint", "")
            if fp:
                d["fingerprint_index"][fp] = h.get("hypothesis_id", "")

    # ── Snapshots ──────────────────────────────────────────────────────

    def create_snapshot(self, scan_id: str):
        """Create an immutable snapshot of the current research state."""
        os.makedirs(self._snapshot_dir, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"scan_{scan_id}_{ts}.json"
        path = os.path.join(self._snapshot_dir, filename)
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._data, f, indent=2, default=str)
            self._data["snapshot_count"] = self._data.get("snapshot_count", 0) + 1
            self.save()
            logger.info("Research memory snapshot: %s", path)
            self._prune_snapshots()
        except Exception as e:
            logger.error("Snapshot creation failed: %s", e)

    def list_snapshots(self) -> List[Dict[str, Any]]:
        if not os.path.isdir(self._snapshot_dir):
            return []
        snapshots = []
        for name in sorted(os.listdir(self._snapshot_dir)):
            if name.endswith(".json"):
                path = os.path.join(self._snapshot_dir, name)
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        d = json.load(f)
                    stats = d.get("data", {}).get("stats", {})
                    snapshots.append({
                        "file": name,
                        "path": path,
                        "schema_version": d.get("schema_version", 1),
                        "last_modified": d.get("last_modified", ""),
                        "total_hypotheses": stats.get("total_hypotheses", 0),
                        "novel_findings": stats.get("novel_findings", 0),
                    })
                except Exception:
                    pass
        return snapshots

    def load_snapshot(self, scan_id: str) -> Optional[Dict[str, Any]]:
        if not os.path.isdir(self._snapshot_dir):
            return None
        for name in os.listdir(self._snapshot_dir):
            if name.startswith(f"scan_{scan_id}") and name.endswith(".json"):
                try:
                    with open(os.path.join(self._snapshot_dir, name), "r", encoding="utf-8") as f:
                        return json.load(f)
                except Exception:
                    return None
        return None

    def diff_snapshots(self, scan_id_a: str, scan_id_b: str) -> Dict[str, Any]:
        """Return a structured diff between two scan snapshots."""
        a = self.load_snapshot(scan_id_a)
        b = self.load_snapshot(scan_id_b)
        if not a or not b:
            return {"error": "One or both snapshots not found"}

        sa = a.get("data", {}).get("stats", {})
        sb = b.get("data", {}).get("stats", {})
        diff = {}
        for key in set(list(sa.keys()) + list(sb.keys())):
            va, vb = sa.get(key, 0), sb.get(key, 0)
            if va != vb:
                diff[key] = {"before": va, "after": vb, "delta": vb - va}

        ha = {h["hypothesis_id"] for h in a.get("data", {}).get("hypotheses", [])}
        hb = {h["hypothesis_id"] for h in b.get("data", {}).get("hypotheses", [])}

        return {
            "stats_diff": diff,
            "new_hypotheses": list(hb - ha),
            "removed_hypotheses": list(ha - hb),
        }

    def _prune_snapshots(self):
        if not os.path.isdir(self._snapshot_dir):
            return
        files = sorted(
            [f for f in os.listdir(self._snapshot_dir) if f.endswith(".json")]
        )
        while len(files) > self._max_snapshots:
            oldest = files.pop(0)
            try:
                os.remove(os.path.join(self._snapshot_dir, oldest))
            except Exception:
                pass

    # ── CRUD ───────────────────────────────────────────────────────────

    def record_hypothesis(self, hypothesis: ResearchHypothesis):
        d = self._data["data"]
        entry = asdict(hypothesis)
        d["hypotheses"].append(entry)
        # Rev3: store rich metadata in fingerprint index for cross-scan dedup
        d["fingerprint_index"][hypothesis.fingerprint] = {
            "hypothesis_id": hypothesis.hypothesis_id,
            "status": hypothesis.status,
            "created_at": hypothesis.created_at,
        }
        d["stats"]["total_hypotheses"] = d["stats"].get("total_hypotheses", 0) + 1
        if hypothesis.status == HypothesisStatus.REJECTED.value:
            d["stats"]["rejected_hypotheses"] = d["stats"].get("rejected_hypotheses", 0) + 1

    def record_result(self, result: Dict[str, Any]):
        d = self._data["data"]
        d["experiments"].append(result)
        d["stats"]["total_experiments"] = d["stats"].get("total_experiments", 0) + 1
        d["stats"]["total_payloads_sent"] = (
            d["stats"].get("total_payloads_sent", 0) + result.get("payloads_sent", 0)
        )
        d["stats"]["total_budget_consumed"] = (
            d["stats"].get("total_budget_consumed", 0) + result.get("budget_consumed", 0)
        )

    def record_strategy(self, strategy: LearnedStrategy):
        d = self._data["data"]
        d["strategies"].append(asdict(strategy))

    def update_hypothesis_status(self, hypothesis_id: str, status: str):
        d = self._data["data"]
        for h in d["hypotheses"]:
            if h["hypothesis_id"] == hypothesis_id:
                old_status = h["status"]
                h["status"] = status
                if status == HypothesisStatus.CONFIRMED.value:
                    d["stats"]["confirmed_hypotheses"] = d["stats"].get("confirmed_hypotheses", 0) + 1
                    d["stats"]["novel_findings"] = d["stats"].get("novel_findings", 0) + 1
                elif status == HypothesisStatus.REFUTED.value:
                    d["stats"]["refuted_hypotheses"] = d["stats"].get("refuted_hypotheses", 0) + 1
                break

    # ── Query ──────────────────────────────────────────────────────────

    def get_tested_hypotheses(self, vuln_class: str = None) -> List[Dict]:
        tested = [
            h for h in self._data["data"]["hypotheses"]
            if h.get("status") in (
                HypothesisStatus.CONFIRMED.value,
                HypothesisStatus.REFUTED.value,
                HypothesisStatus.TIMEOUT.value,
            )
        ]
        if vuln_class:
            tested = [h for h in tested if h.get("vuln_class") == vuln_class]
        return tested

    def get_successful_strategies(self, technology: str = None) -> List[Dict]:
        strategies = self._data["data"]["strategies"]
        if technology:
            strategies = [s for s in strategies if technology in s.get("technology_context", "")]
        return sorted(strategies, key=lambda s: s.get("success_rate", 0), reverse=True)

    def get_research_stats(self) -> Dict[str, Any]:
        return dict(self._data["data"]["stats"])

    def is_hypothesis_tested(self, hypothesis_id: str) -> bool:
        for h in self._data["data"]["hypotheses"]:
            if h["hypothesis_id"] == hypothesis_id:
                return h.get("status") in (
                    HypothesisStatus.CONFIRMED.value,
                    HypothesisStatus.REFUTED.value,
                    HypothesisStatus.TIMEOUT.value,
                )
        return False

    def is_fingerprint_tested(self, fingerprint: str) -> bool:
        """Cross-scan fingerprint check (Rev3). Supports both legacy str and rich dict index entries."""
        entry = self._data["data"]["fingerprint_index"].get(fingerprint)
        if not entry:
            return False
        # Legacy format: plain hypothesis_id string
        if isinstance(entry, str):
            return self.is_hypothesis_tested(entry)
        # Rev3 format: dict with metadata
        if isinstance(entry, dict):
            status = entry.get("status", "")
            if status in (HypothesisStatus.CONFIRMED.value, HypothesisStatus.REFUTED.value, HypothesisStatus.TESTING.value):
                return True
            hid = entry.get("hypothesis_id", "")
            return self.is_hypothesis_tested(hid) if hid else False
        return False

    def update_fingerprint_status(self, fingerprint: str, status: str):
        """Update the status in the fingerprint index (Rev3)."""
        entry = self._data["data"]["fingerprint_index"].get(fingerprint)
        if isinstance(entry, dict):
            entry["status"] = status
        elif isinstance(entry, str):
            # Migrate legacy entry
            self._data["data"]["fingerprint_index"][fingerprint] = {
                "hypothesis_id": entry,
                "status": status,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }

    # ── Retention ──────────────────────────────────────────────────────

    def _prune(self):
        d = self._data["data"]
        if len(d["hypotheses"]) > self._max_hypotheses:
            d["hypotheses"] = d["hypotheses"][-self._max_hypotheses:]
        if len(d["strategies"]) > self._max_strategies:
            d["strategies"] = sorted(
                d["strategies"], key=lambda s: s.get("success_rate", 0), reverse=True
            )[:self._max_strategies]
