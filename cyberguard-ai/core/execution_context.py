"""
ExecutionContext — Shared runtime state for all ScanEngine subsystems.

A single object that holds every dependency needed during a scan,
eliminating the need for long parameter lists across engine modules.

This is intentionally a plain data class (not a God object) —
it carries references but does NOT contain business logic.
"""

import os
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


@dataclass
class ExecutionContext:
    """
    Immutable-ish scan context passed to all engine modules.

    Created once by ScanEngine.__init__() and threaded through
    PhaseEngine, ToolRunner, and EvidenceEngine.

    Attributes:
        target:          Original user-supplied target (may include scheme).
        target_host:     Pure hostname / IP (no scheme, no port, no path).
        base_url:        Fully qualified base URL (http(s)://host[:port]).
        nmap_target:     Hostname suitable for nmap (= target_host).
        scan_id:         8-char unique scan identifier.
        scan_notes:      Optional operator-supplied notes.
        model_name:      LLM model identifier (e.g. "qwen2.5:7b").

        config:          Parsed global config object (core.config).
        docker:          DockerRuntime instance (or None if unavailable).
        model_loader:    ModelLoader instance.
        collector:       EvidenceCollector instance.
        budget:          TrafficBudget instance.
        gate:            InstallApprovalGate instance (or None).
        telemetry:       ScanTelemetry instance.

        agents:          Dict mapping agent name → agent instance.
        pipeline:        LatentMAS pipeline instance.

        evidence_log:    Mutable list accumulating raw evidence dicts.
        all_claims:      Mutable list accumulating validated findings.
        gate_warnings:   Mutable list of quality gate warning strings.
        top_candidates:  Mutable list from RT0 discovery.
    """

    # ---- Target ----
    target: str = ""
    target_host: str = ""
    base_url: str = ""
    nmap_target: str = ""
    scan_id: str = ""
    scan_notes: str = ""
    model_name: str = "qwen2.5:7b"

    # ---- Core Dependencies (set during init) ----
    config: Any = None
    docker: Any = None
    model_loader: Any = None
    collector: Any = None
    budget: Any = None
    gate: Any = None
    telemetry: Any = None

    # ---- Agent Layer ----
    agents: Dict[str, Any] = field(default_factory=dict)
    pipeline: Any = None

    # ---- Attack Surface Graph (optional) ----
    attack_graph: Any = None

    # ---- Proxy Intelligence (optional) ----
    proxy_server: Any = None
    proxy_store: Any = None
    proxy_ingestor: Any = None

    # ---- Attack Engine (optional) ----
    attack_engine: Any = None

    # ---- Intelligence Layer (optional) ----
    correlation_engine: Any = None

    # ---- Security Intelligence Platform (optional) ----
    asset_manager: Any = None
    vuln_tracker: Any = None
    analytics_engine: Any = None

    # ---- Red Team Orchestration (optional) ----
    redteam_orchestrator: Any = None
    redteam_results: List[Dict[str, Any]] = field(default_factory=list)

    # ---- Self-Improving AI (optional) ----
    lesson_repo: Any = None
    learning_engine: Any = None
    strategy_optimizer: Any = None
    fp_filter: Any = None

    # ---- Production & Observability (Phase 10) ----
    obs_engine: Any = None
    fault_tolerance: Any = None
    distributed_scheduler: Any = None
    profile_manager: Any = None
    health_monitor: Any = None
    scan_profile: Dict[str, Any] = field(default_factory=dict)

    # ---- Autonomous Research Engine (Phase 11) ----
    research_engine: Any = None
    research_budget: Any = None
    hypothesis_validator: Any = None

    # ---- Phase 11 Rev3 Extensions ----
    observation_extractor: Any = None
    experiment_queue: Any = None
    technology_profiler: Any = None

    # ---- Distributed Research (Phase 12) ----
    research_coordinator: Any = None
    global_research_memory: Any = None
    node_health_registry: Any = None

    # ---- Mutable Accumulators ----
    evidence_log: List[Dict[str, Any]] = field(default_factory=list)
    all_claims: List[Dict[str, Any]] = field(default_factory=list)
    gate_warnings: List[str] = field(default_factory=list)
    top_candidates: List[Dict[str, Any]] = field(default_factory=list)

    # ---- Runtime State ----
    exit_code: int = 0
    failure_reason: Optional[str] = None
    error_code: Optional[str] = None
    zip_path: Optional[str] = None
    toolchain_status: Dict[str, Any] = field(
        default_factory=lambda: {"docker_required": True, "docker_available": False}
    )

    # ---- Convenience Accessors ----

    @property
    def pack_path(self) -> Optional[str]:
        """Shortcut to collector.pack_path (most-used path)."""
        return getattr(self.collector, "pack_path", None)

    @property
    def planner(self):
        return self.agents.get("planner")

    @property
    def scanner(self):
        return self.agents.get("scanner")

    @property
    def critic(self):
        return self.agents.get("critic")

    @property
    def refiner(self):
        return self.agents.get("refiner")

    @property
    def termination_reason(self) -> Optional[str]:
        return getattr(self.collector, "termination_reason", None)

    @termination_reason.setter
    def termination_reason(self, value: str):
        if self.collector:
            self.collector.termination_reason = value

    # ---- Factory -------------------------------------------------------

    @staticmethod
    def normalize_target(raw_target: str) -> Dict[str, str]:
        """
        Parse raw target into host/base_url/nmap_target.
        Does NOT perform protocol probing (that's PhaseEngine RT0's job).

        Returns dict with keys: target, target_host, base_url, nmap_target.
        """
        from urllib.parse import urlparse

        # Strip pure hostname to apply scheme later
        cleaned = raw_target.strip()

        if "://" in cleaned:
            parsed = urlparse(cleaned)
            host = parsed.hostname or cleaned
            scheme = parsed.scheme
            port = parsed.port
        else:
            host = cleaned.split("/")[0].split(":")[0]
            scheme = ""
            port = None

        if scheme:
            base_url = f"{scheme}://{host}"
            if port:
                base_url += f":{port}"
        else:
            # Will be resolved in RT0 protocol probe
            base_url = ""

        return {
            "target": cleaned,
            "target_host": host,
            "base_url": base_url,
            "nmap_target": host,
        }
