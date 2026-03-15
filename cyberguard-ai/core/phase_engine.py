"""
PhaseEngine — RT pipeline state machine for CyberGuard-AI ScanEngine.

Controls the execution of phases RT0 → RT5:
  - Sequential phase progression with gate checks
  - Operator PAUSE/STOP safe-point polling
  - Phase skip/resume logic
  - Gate decision integration (surface gates, adaptive gates)
  - Protocol auto-detection (RT0 HTTPS probe)
  - Report generation with hallucination pre-check (RT4)

Async-native: all phase methods are coroutines.
"""

import asyncio
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from core.execution_context import ExecutionContext
    from core.tool_runner import ToolRunner
    from core.evidence_engine import EvidenceEngine
    from core.scan_telemetry import ScanTelemetry

logger = logging.getLogger(__name__)


class PhaseEngine:
    """
    RT pipeline state machine.

    Usage:
        engine = PhaseEngine(ctx, tool_runner, evidence_engine)
        await engine.run_all()
    """

    def __init__(
        self,
        ctx: "ExecutionContext",
        tool_runner: "ToolRunner",
        evidence_engine: "EvidenceEngine",
    ):
        self._ctx = ctx
        self._tool_runner = tool_runner
        self._evidence_engine = evidence_engine
        self._telemetry: "ScanTelemetry" = ctx.telemetry

    # -----------------------------------------------------------------
    # Safe-point control
    # -----------------------------------------------------------------

    def check_safe_point(self, phase: str):
        """Poll for operator PAUSE/STOP commands."""
        pack_path = self._ctx.pack_path
        if not pack_path:
            return

        control_path = os.path.join(pack_path, "scan_control.json")
        if not os.path.exists(control_path):
            return

        try:
            with open(control_path, "r", encoding="utf-8", errors="replace") as f:
                ctrl = json.load(f)
                cmd = str(ctrl.get("command", "RUN")).upper()

            if cmd == "PAUSE":
                logger.info(f"Operator PAUSE requested during {phase}.")
                self._telemetry.emit("control.pause", phase=phase)
                self._telemetry._persist_state(
                    phase, 10, status="PAUSED",
                    termination_reason="OPERATOR_PAUSE",
                )
                if self._ctx.docker:
                    self._ctx.docker.stop_session()
                import sys
                sys.exit(10)

            elif cmd == "STOP":
                logger.info(f"Operator STOP requested during {phase}.")
                self._telemetry.emit("control.stop", phase=phase)
                self._telemetry._persist_state(
                    phase, 10, status="STOPPED",
                    termination_reason="OPERATOR_STOP",
                )
                if self._ctx.docker:
                    self._ctx.docker.stop_session()
                import sys
                sys.exit(11)

        except Exception as e:
            logger.debug(f"Control check failed: {e}")

    # -----------------------------------------------------------------
    # Full pipeline
    # -----------------------------------------------------------------

    async def run_all(self):
        """Execute all phases RT0 → RT5 sequentially with observability and checkpoints."""
        ft = self._ctx.fault_tolerance
        obs = self._ctx.obs_engine

        phases = [
            ("_run_rt0", "RT0"),
            ("_run_rt1_wrap", "RT1"),
            ("_run_rt2_wrap", "RT2"),
            ("_run_rt3", "RT3"),
            ("_run_rt4", "RT4"),
        ]

        for method_name, phase_id in phases:
            # Check if we should skip due to checkpoint
            if ft and ft.resume_supported(phase_id):
                logger.info(f"Resuming scan: Skipping {phase_id} (Checkpoint exists)")
                continue

            # Observability hook
            if obs:
                obs.start_phase(phase_id)
            
            # Execute phase
            if method_name == "_run_rt1_wrap":
                await self._run_recon_phase("RT1", iteration=1, progress_start=30, progress_end=40)
            elif method_name == "_run_rt2_wrap":
                await self._run_recon_phase("RT2", iteration=2, progress_start=50, progress_end=65)
            else:
                method = getattr(self, method_name)
                await method()

            # Post-phase hooks
            if obs:
                obs.end_phase(phase_id)
            if ft:
                ft.create_checkpoint(phase_id)

        # RT5 is handled by ScanEngine.finalize()

    def _update_graph_phase(self, phase: str):
        """Update the attack surface graph's current phase tag."""
        graph = getattr(self._ctx, "attack_graph", None)
        if graph:
            graph.set_phase(phase)

    # -----------------------------------------------------------------
    # RT0: Route Discovery + Protocol Probe
    # -----------------------------------------------------------------

    async def _run_rt0(self):
        """RT0: Target normalization, protocol probe, route discovery."""
        ctx = self._ctx
        completed = self._telemetry.completed_phases()

        if ctx.termination_reason or "RT0" in completed:
            return

        self.check_safe_point("RT0")
        self._update_graph_phase("RT0")
        self._telemetry.phase_start("RT0", 10, "Route Discovery")

        # --- Protocol auto-detection (if no scheme) ---
        if not ctx.base_url:
            ctx.base_url = await self._probe_protocol(ctx.target_host)
            ctx.target = ctx.base_url

        # --- Route Discovery ---
        try:
            discovery_cfg = getattr(ctx.config, "discovery", {})
            discovery_mode = "legacy"
            if isinstance(discovery_cfg, dict):
                discovery_mode = discovery_cfg.get("mode", "legacy")
            elif hasattr(discovery_cfg, "get"):
                discovery_mode = discovery_cfg.get("mode", "legacy")

            # Override: check for orchestrator_mode flag (backward compat)
            if getattr(discovery_cfg, "orchestrator_mode", False):
                discovery_mode = "orchestrator"

            if discovery_mode == "smart":
                # Phase 3: Smart Discovery Engine (Playwright + graph)
                from core.discovery_engine import DiscoveryEngine

                logger.info("DISCOVERY_MODE=smart (DiscoveryEngine)")
                disc_engine = DiscoveryEngine(ctx=ctx)
                disc_result = await disc_engine.discover(ctx.base_url)

                discovery_results = {
                    "top_candidates": disc_result.top_candidates,
                    "urls_count": disc_result.urls_count,
                    "url_list": disc_result.url_list,
                    "param_templates": disc_result.param_templates,
                }

            elif discovery_mode == "orchestrator":
                from core.discovery_orchestrator import DiscoveryOrchestrator

                logger.info("DISCOVERY_MODE=orchestrator")
                vector_db_inst = None
                try:
                    from storage.vector_db import get_vector_db
                    vector_db_inst = get_vector_db()
                except Exception:
                    logger.debug("VectorDB not available for orchestrator")

                orchestrator = DiscoveryOrchestrator(
                    ctx.config, ctx.collector, budget=ctx.budget,
                    vector_db=vector_db_inst,
                    install_gate=ctx.gate,
                    runtime=ctx.docker,
                )
                loop = asyncio.get_event_loop()
                discovery_results = await loop.run_in_executor(
                    None, lambda: orchestrator.run(ctx.base_url)
                )
            else:
                from core.discovery import RouteDiscoveryAgent

                logger.info("DISCOVERY_MODE=legacy")
                agent = RouteDiscoveryAgent(
                    ctx.config, ctx.collector, budget=ctx.budget
                )
                loop = asyncio.get_event_loop()
                discovery_results = await loop.run_in_executor(
                    None, lambda: agent.discover(ctx.base_url)
                )

            ctx.top_candidates = discovery_results.get("top_candidates", [])
            ctx.parameter_candidates = discovery_results.get("parameter_candidates", []) # Batch 1 enriched set
            logger.info(
                f"RT0 Complete: Found "
                f"{discovery_results.get('urls_count', 0)} URLs"
            )
            self._telemetry.phase_done("RT0", 20)

        except Exception as e:
            logger.error(f"RT0 Failed: {e}")
            self._telemetry.phase_failed("RT0", str(e), 20)
            ctx.top_candidates = []

        # Write planner traceability artifact
        self._write_plan_artifact()

    async def _probe_protocol(self, host: str) -> str:
        """Probe HTTPS, fall back to HTTP. Returns full base_url."""
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        probe_url = f"https://{host}"
        max_retries = 2
        retry_delays = [1, 2]

        for attempt in range(max_retries + 1):
            timeout = 15 if attempt == 0 else 10
            try:
                import requests as _req
                resp = _req.head(
                    probe_url, timeout=timeout,
                    verify=False, allow_redirects=True,
                )
                if resp.status_code < 400:
                    logger.info(
                        f"Protocol probe: HTTPS OK ({resp.status_code})"
                    )
                    return probe_url
            except Exception as e:
                if attempt < max_retries:
                    await asyncio.sleep(retry_delays[attempt])
                else:
                    logger.info(
                        f"Protocol probe: HTTPS failed → fallback http://"
                    )

        return f"http://{host}"

    def _write_plan_artifact(self):
        """Write RT0 planner traceability artifact."""
        ctx = self._ctx
        try:
            artifact = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "target": ctx.target,
                "selected_targets": [
                    c.get("url", c) if isinstance(c, dict) else str(c)
                    for c in (ctx.top_candidates or [])[:20]
                ],
                "traffic_budget": {
                    "max_requests": getattr(ctx.budget, "max_requests", "N/A"),
                    "used": getattr(ctx.budget, "used", 0),
                } if ctx.budget else {},
                "tool_selection": ["nmap", "curl", "sqlmap"],
            }
            path = os.path.join(
                ctx.pack_path, "raw_outputs", "rt0_plan.json"
            )
            with open(path, "w", encoding="utf-8") as f:
                json.dump(artifact, f, indent=2, ensure_ascii=True)
        except Exception as e:
            logger.warning(f"Failed to write planner artifact: {e}")

    # -----------------------------------------------------------------
    # RT1/RT2: Generic recon phase
    # -----------------------------------------------------------------

    async def _run_recon_phase(
        self,
        phase: str,
        iteration: int,
        progress_start: int,
        progress_end: int,
    ):
        """Generic recon phase handler for RT1 and RT2."""
        ctx = self._ctx
        completed = self._telemetry.completed_phases()

        if ctx.termination_reason or phase in completed:
            return

        self.check_safe_point(phase)
        self._update_graph_phase(phase)
        self._telemetry.phase_start(phase, progress_start)

        # TLS probe (RT1 only)
        if phase == "RT1":
            await self._tls_probe()

        # Get exploration tasks
        from core.exploration_library import ExplorationActionLibrary
        tasks = ExplorationActionLibrary.get_exploration_tasks(
            iteration, ctx.base_url, ctx.target_host
        )

        # Execute tools
        evidence = await self._tool_runner.run_tasks(
            tasks, phase=phase, iteration=iteration,
            safe_point_check=self.check_safe_point,
        )

        if evidence:
            # Ingest evidence → observations → manifest
            self._evidence_engine.ingest_evidence(evidence, iteration)

            # MAS reasoning with retry
            claims = await self._evidence_engine.run_mas_reasoning(
                phase=phase, evidence=evidence, iteration=iteration,
            )
            ctx.all_claims.extend(claims)

        # Gate check
        self._run_gate_check(phase, iteration, progress_end)

        # --- Active Attacks (RT2 only) ---
        if phase == "RT2" and not ctx.termination_reason:
            if ctx.attack_engine:
                logger.info("RT2: Starting automated parameter probing")
                await ctx.attack_engine.run_targeted_attacks(phase="RT2")

    async def _tls_probe(self):
        """RT1 TLS probe (informational, never blocks scan)."""
        ctx = self._ctx
        tls_result = {"target": ctx.base_url, "status": "NOT_ATTEMPTED"}

        if ctx.base_url.startswith("http://"):
            https_url = ctx.base_url.replace("http://", "https://", 1)
            import ssl
            import urllib.request

            for attempt, timeout_sec in enumerate([5, 10], 1):
                try:
                    ssl_ctx = ssl.create_default_context()
                    req = urllib.request.urlopen(
                        https_url, timeout=timeout_sec, context=ssl_ctx
                    )
                    tls_result = {
                        "target": https_url, "status": "SUCCESS",
                        "attempt": attempt, "status_code": req.status,
                    }
                    break
                except Exception as e:
                    tls_result = {
                        "target": https_url, "status": "UNVERIFIABLE",
                        "attempt": attempt, "error": str(e)[:200],
                    }

            if tls_result.get("status") == "UNVERIFIABLE":
                ctx.gate_warnings.append("TLS_PROBE_UNVERIFIABLE")

        try:
            path = os.path.join(
                ctx.pack_path, "raw_outputs", "tls_probe.json"
            )
            with open(path, "w", encoding="utf-8") as f:
                json.dump(tls_result, f, indent=2, ensure_ascii=True)
        except Exception:
            pass

    def _run_gate_check(
        self, phase: str, iteration: int, progress: int
    ):
        """Run surface/adaptive gate and handle STOP/SKIP decisions."""
        ctx = self._ctx
        collector = ctx.collector

        obs_list = collector.load_observations()
        from core import gates

        # Load manifest
        m_path = os.path.join(
            ctx.pack_path, "raw_outputs", f"manifest_it{iteration}.json"
        )
        manifest_data = None
        if os.path.exists(m_path):
            with open(m_path, "r") as f:
                manifest_data = json.load(f)

        decision = gates.gate_decision(
            iteration,
            gates.compute_surface_metrics(obs_list),
            {"ok": 0, "reject": 0},
            manifest=manifest_data,
            pack_path=ctx.pack_path,
        )

        self._telemetry.emit(
            "gate.decision",
            phase=phase, action=decision["action"],
            reason=decision.get("reason", ""),
        )

        if decision["action"] in ("STOP", "SKIP_EXPLOIT"):
            ctx.termination_reason = decision["reason"]
            ctx.gate_warnings.extend(decision.get("warnings", []))
            self._telemetry.phase_done(phase, progress)

            # Skip remaining phases
            remaining = {
                "RT1": ["RT2", "RT3", "RT4", "RT5"],
                "RT2": ["RT3", "RT4", "RT5"],
            }.get(phase, [])
            for p in remaining:
                reason = f"STOPPED_BY_GATE ({decision['reason']})"
                self._telemetry.phase_skipped(p, reason)

            self._telemetry.emit(
                "gate.stop", phase=phase, reason=decision["reason"]
            )
        else:
            ctx.gate_warnings.extend(decision.get("warnings", []))
            self._telemetry.phase_done(phase, progress)

    # -----------------------------------------------------------------
    # RT3: Weakness Validation (SQLMap + Professional Mode)
    # -----------------------------------------------------------------

    async def _run_rt3(self):
        """RT3: SQL injection and weakness validation."""
        ctx = self._ctx
        completed = self._telemetry.completed_phases()

        if ctx.termination_reason or "RT3" in completed:
            return

        self.check_safe_point("RT3")
        self._update_graph_phase("RT3")
        self._telemetry.phase_start("RT3", 70, "Weakness Validation")

        # --- Active Attacks (RT3) ---
        if not ctx.termination_reason:
            if ctx.attack_engine:
                logger.info("RT3: Starting consolidated vulnerability validation")
                await ctx.attack_engine.run_targeted_attacks(phase="RT3")

        # Ingest cumulative evidence from RT3
        evidence = [ev for ev in getattr(ctx, "evidence_log", []) if ev.get("phase") == "RT3"]
        if evidence:
            self._evidence_engine.ingest_evidence(evidence, iteration=3)
            claims = await self._evidence_engine.run_mas_reasoning(
                phase="RT3", evidence=evidence, iteration=3,
            )
            if claims:
                ctx.all_claims.extend(claims)

        self._telemetry.phase_done("RT3", 80)

    def _build_rt3_targets(self) -> List[Dict[str, Any]]:
        """Build scored, sorted RT3 candidate list from RT0/discovery data."""
        ctx = self._ctx
        _STATIC_EXTS = {
            ".js", ".css", ".png", ".jpg", ".jpeg", ".svg",
            ".woff", ".woff2", ".gif", ".ico", ".ttf", ".eot", ".map",
        }
        _INJECTABLE_KW = {
            "login", "search", "id", "user", "product",
            "page", "query", "q", "file", "view", "action",
        }

        rt3_targets = list(ctx.top_candidates) if ctx.top_candidates else []

    # -----------------------------------------------------------------
    # RT4: Report Generation
    # -----------------------------------------------------------------

    async def _run_rt4(self):
        """RT4: Generate final report with hallucination pre-check."""
        ctx = self._ctx
        completed = self._telemetry.completed_phases()

        if "RT4" in completed:
            return

        self.check_safe_point("RT4")
        self._update_graph_phase("RT4")
        self._telemetry.phase_start("RT4", 85, "Exploitation Phase")

        # --- Active Attacks (RT4) ---
        if not ctx.termination_reason:
            if ctx.attack_engine:
                logger.info("RT4: Starting advanced vulnerability confirmation")
                await ctx.attack_engine.run_targeted_attacks(phase="RT4")

        # Build valid token set from evidence
        valid_tokens = set()
        for ev in ctx.evidence_log:
            raw = ev.get("stdout", "") + " " + ev.get("command", "")
            valid_tokens.update(re.findall(r"\b\w+\b", raw.lower()))

        # Build narrative
        if ctx.termination_reason:
            narrative = (
                f"# Adaptive Scan Termination: {ctx.termination_reason}\n\n"
                "The automated assessment has concluded early based on "
                "evidence-driven adaptive gates.\n\n"
                f"**Termination Reason**: {ctx.termination_reason}\n"
            )
        else:
            narrative = "No narrative produced."
            # Try to get from last pipeline response
            # (ScanEngine should set this if available)

        # Sanitize meta-tokens
        forbidden = [
            "iteration", "Phase", "Agent Loop",
            "Starting iteration", "Forced Exploration Mode",
        ]
        for token in forbidden:
            narrative = narrative.replace(token, "")

        # Hallucination pre-check
        hallucinations = []
        narrative_cves = set(re.findall(r"CVE-\d{4}-\d{4,7}", narrative))
        evidence_cves = set(re.findall(
            r"CVE-\d{4}-\d{4,7}",
            " ".join(ev.get("stdout", "") for ev in ctx.evidence_log),
        ))
        for cve in narrative_cves:
            if cve not in evidence_cves:
                hallucinations.append(f"Hallucinated CVE: {cve}")

        if hallucinations:
            error_msg = (
                f"Report Rejected by Pre-Validator: "
                f"{'; '.join(hallucinations)}"
            )
            logger.error(f"RT4 FAIL: {error_msg}")
            with open(
                os.path.join(ctx.pack_path, "report_guard_violations.json"),
                "w",
            ) as f:
                json.dump({"violations": hallucinations}, f, indent=4)

            self._telemetry.phase_failed("RT4", "HALLUCINATION_PRE_VALIDATOR")
        else:
            narrative = narrative.replace("Result", "results")
            narrative = narrative.replace("FINDINGS_JSON", "Findings")
            # Save raw narrative for debugging — NOT as report_final.md.
            # Structured report_final.md is generated in ScanEngine.finalize()
            # after findings.json is persisted.
            ctx.collector.save_narrative_raw(narrative)
            self._telemetry.phase_done("RT4", 90)
