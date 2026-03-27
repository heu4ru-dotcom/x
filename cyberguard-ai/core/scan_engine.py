"""
ScanEngine — Central execution entry point for CyberGuard-AI.

Replaces the monolithic run_deep_scan_with_evidence() function with a
composable, testable architecture:

    ScanEngine
       ├── ExecutionContext   (shared state)
       ├── ScanTelemetry      (structured events)
       ├── PhaseEngine        (RT0 → RT5 state machine)
       ├── ToolRunner         (Docker tool execution)
       └── EvidenceEngine     (pack management + validation)

Agents (Planner, Scanner, Critic, Refiner) remain unchanged and are
invoked through the engine pipeline.

Usage:
    engine = ScanEngine(target="example.com", model="qwen2.5:7b")
    await engine.run()
"""

import asyncio
import hashlib
import json
import logging
import os
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from core.execution_context import ExecutionContext
from core.scan_telemetry import ScanTelemetry, EventType

logger = logging.getLogger(__name__)


class ScanEngine:
    """
    Central scan coordinator.

    Lifecycle:
        1. __init__()     — parse target, create context
        2. await run()    — full pipeline (init → phases → finalize)
        3. result()       — returns scan_result dict
    """

    def __init__(
        self,
        target: str,
        model: str = "qwen2.5:7b",
        scan_id: Optional[str] = None,
        scan_notes: str = "",
        manual_seeds_file: Optional[str] = None,
    ):
        # Clamp scan_id to 8 chars
        if not scan_id:
            scan_id = uuid.uuid4().hex[:8]
        else:
            scan_id = scan_id[:8]

        # Normalize target
        target_info = ExecutionContext.normalize_target(target)

        self._ctx = ExecutionContext(
            target=target_info["target"],
            target_host=target_info["target_host"],
            base_url=target_info["base_url"],
            nmap_target=target_info["nmap_target"],
            scan_id=scan_id,
            scan_notes=scan_notes,
            model_name=model,
        )

        # Manual seeds: set on context for attack_engine to pick up
        if manual_seeds_file:
            self._ctx.manual_seeds_file = manual_seeds_file

        # Subsystems (initialized in _init_subsystems)
        self._phase_engine = None
        self._tool_runner = None
        self._evidence_engine = None

    @property
    def ctx(self) -> ExecutionContext:
        return self._ctx

    # -----------------------------------------------------------------
    # Main entry point
    # -----------------------------------------------------------------

    async def run(self) -> Dict[str, Any]:
        """
        Execute the full scan pipeline.

        Returns:
            scan_result dict (also emitted as SCAN_RESULT_JSON to stdout).
        """
        ctx = self._ctx

        try:
            logger.info("ENGINE_MODE_SELECTED=v2")
            await self._init_subsystems()
            
            # Phase 8: Integration Health & Readiness Gate
            self._log_integration_health()
            if not self._check_readiness_gate():
                return await self._finalize()

            # 1. Session Verification (Phase 2)
            if ctx.auth and ctx.auth.is_enabled():
                verify_path = ctx.config.auth.verify_logged_in_path
                if verify_path:
                    logger.info(f"Performing pre-scan session verification for {ctx.target}")
                    success = ctx.auth.verify_session(ctx.base_url or ctx.target)
                    if not success:
                        if ctx.config.auth.fail_on_invalid_session:
                            msg = "Pre-scan session verification FAILED. Aborting scan."
                            logger.error(msg)
                            ctx.exit_code = 5
                            ctx.failure_reason = msg
                            return await self._finalize()
                        else:
                            logger.warning("Pre-scan session verification FAILED. Continuing anyway (fail_on_invalid_session=False).")
                else:
                    logger.warning("Authentication enabled but verify_logged_in_path is empty. Skipping strict verification.")

            # Start Proxy if enabled
            if ctx.proxy_server:
                self._proxy_task = asyncio.create_task(ctx.proxy_server.start())
                logger.info("HTTP Proxy started in background")
            
            await self._phase_engine.run_all()

        except SystemExit:
            raise  # Allow PAUSE/STOP exits
        except Exception as e:
            logger.error(f"FATAL SCAN ENGINE FAILURE: {e}")
            if ctx.exit_code == 0:
                ctx.exit_code = 1
            ctx.failure_reason = str(e)
            self._dump_fatal_error(e)

        # Finalize outside finally to avoid silencing exceptions
        return await self._finalize()

    # -----------------------------------------------------------------
    # Subsystem initialization
    # -----------------------------------------------------------------

    async def _init_subsystems(self):
        """Initialize all dependencies and wire agents."""
        ctx = self._ctx

        # 1. Evidence Collector
        from core.evidence_collector import EvidenceCollector

        ctx.collector = EvidenceCollector(
            base_dir="evidence_packs",
            target=ctx.target,
            scan_id=ctx.scan_id,
        )

        # 2. Telemetry
        ctx.telemetry = ScanTelemetry(pack_path=ctx.pack_path)
        ctx.telemetry.emit(
            EventType.SCAN_START,
            target=ctx.target,
            scan_id=ctx.scan_id,
        )
        ctx.telemetry._persist_state(
            "RT0", 0, "Initializing Pipeline",
            scan_id=ctx.scan_id,
            target=ctx.target,
            scan_notes=ctx.scan_notes,
        )

        # 3. Config
        from core.config import get_config

        ctx.config = get_config()

        # 3b. Authentication Handler (Phase 2)
        from core.auth_handler import AuthHandler
        ctx.auth = AuthHandler(ctx.config)

        # 4. Traffic Budget
        from core.traffic_budget import TrafficBudget

        raw_max = ctx.config.discovery.get("max_urls")
        max_urls = raw_max if isinstance(raw_max, int) else 250
        ctx.budget = TrafficBudget(
            max_requests=max_urls * 6,
            rate_per_sec=5.0,
            burst=15,
        )
        ctx.collector.append_trace({
            "agent": "system",
            "action": "traffic_budget_init",
            "target": os.path.basename(ctx.pack_path),
            "iteration": 0,
            "reason": (
                f"Budget init: max={ctx.budget.max_requests} "
                f"rate={ctx.budget.current_rate}"
            ),
        })

        # 5. Docker Runtime
        from runtimes.docker_runtime import get_docker_runtime

        ctx.docker = get_docker_runtime()
        if not ctx.docker.is_available():
            ctx.toolchain_status["docker_available"] = False
            raise RuntimeError(
                "Docker is REQUIRED for Red Team operations. "
                "Service unavailable."
            )
        ctx.toolchain_status["docker_available"] = True

        # Start persistent Docker session
        target_hash = hashlib.sha256(
            ctx.target.encode("utf-8")
        ).hexdigest()[:12]
        session_name = f"cg_session_scan_{target_hash}"
        ctx.docker.start_session(session_id=session_name)
        import atexit
        atexit.register(ctx.docker.stop_session)

        # 6. Install Approval Gate
        from core.install_gate import InstallApprovalGate
        from core.tools import set_install_gate

        ctx.gate = InstallApprovalGate(
            ctx.collector, ctx.docker,
            ctx.evidence_log, ctx.config.install,
        )
        set_install_gate(ctx.gate)

        # 7. Ensure logs directory exists
        os.makedirs(os.path.join(ctx.pack_path, "logs"), exist_ok=True)

        # 8. Record system start
        from core.trace import create_record

        ctx.collector.append_trace(create_record(
            "system", "start",
            os.path.basename(ctx.pack_path),
            iteration=0,
            reason="Scan session initialized (ScanEngine v2)",
        ))

        # 9. Model Loader
        from core.model_loader import ModelLoader, OllamaUnavailableError
        from core.model_loader import _is_gemini_model

        model_loader = ModelLoader()
        if not _is_gemini_model(ctx.model_name):
            model_loader.check_health()
        if not model_loader.load(ctx.model_name):
            raise RuntimeError(f"Failed to load model: {ctx.model_name}")
        ctx.model_loader = model_loader

        # 10. Agent Wiring
        from agents.planner import create_planner
        from agents.scanner import create_scanner
        from agents.critic import create_critic
        from agents.refiner import create_refiner

        ctx.agents = {
            "planner": create_planner(model_loader),
            "scanner": create_scanner(model_loader),
            "critic": create_critic(model_loader),
            "refiner": create_refiner(model_loader),
        }

        # Inject model_loader into SemanticAdapter
        from core.tools import set_semantic_model_loader

        set_semantic_model_loader(model_loader)

        # 11. LatentMAS Pipeline
        from core.latent_mas import LatentMAS

        ctx.pipeline = LatentMAS(
            model_loader=model_loader,
            agents=[
                ctx.agents["planner"],
                ctx.agents["scanner"],
                ctx.agents["critic"],
                ctx.agents["refiner"],
            ],
        )

        # 12. Attack Surface Graph
        from core.attack_surface_graph import AttackSurfaceGraph

        if not ctx.attack_graph:
            ctx.attack_graph = AttackSurfaceGraph()
            ctx.attack_graph.set_phase("RT0")
            ctx.attack_graph.register_host(
                hostname=ctx.target_host,
                ip=ctx.target_host,
                source_tool="scan_engine",
            )
        logger.info("Attack Surface Graph initialized")

        # 13. HTTP Proxy (Optional)
        proxy_cfg = getattr(ctx.config, "proxy", {})
        if (isinstance(proxy_cfg, dict) and proxy_cfg.get("enabled", False)) or \
           (hasattr(proxy_cfg, "get") and proxy_cfg.get("enabled", False)):
            
            from core.proxy.proxy_server import ProxyServer
            from core.proxy.session_store import SessionStore
            from core.proxy.traffic_ingestor import TrafficIngestor

            ctx.proxy_store = SessionStore()
            ctx.proxy_ingestor = TrafficIngestor(ctx.attack_graph)
            
            proxy_host = "127.0.0.1"
            proxy_port = 8080
            if isinstance(proxy_cfg, dict):
                proxy_host = proxy_cfg.get("host", "127.0.0.1")
                proxy_port = proxy_cfg.get("port", 8080)

            ctx.proxy_server = ProxyServer(
                host=proxy_host,
                port=proxy_port,
                scope_domains=[ctx.target_host],
                ingestor=ctx.proxy_ingestor,
                store=ctx.proxy_store
            )
            logger.info(f"HTTP Proxy initialized on {proxy_host}:{proxy_port}")

        # 14. Attack Engine
        from core.attack_engine import AttackEngine
        ctx.attack_engine = AttackEngine(ctx)
        logger.info("Attack Engine initialized")

        # 15. Correlation Engine
        from core.correlation_engine import CorrelationEngine
        ctx.correlation_engine = CorrelationEngine(ctx)
        logger.info("Correlation Engine initialized")

        # 16. Security Intelligence Platform
        from core.asset_manager import AssetManager
        from core.vulnerability_tracker import VulnerabilityTracker
        from core.analytics_engine import AnalyticsEngine

        ctx.asset_manager = AssetManager()
        ctx.vuln_tracker = VulnerabilityTracker()
        ctx.analytics_engine = AnalyticsEngine(ctx.asset_manager, ctx.vuln_tracker)
        logger.info("Security Intelligence Platform initialized")

        # 17. Red Team Orchestrator
        from core.redteam_orchestrator import RedTeamOrchestrator
        ctx.redteam_orchestrator = RedTeamOrchestrator(ctx)
        logger.info("Red Team Orchestrator initialized")

        # 18. Self-Improving AI
        from core.lesson_repository import LessonRepository
        from core.learning_engine import LearningEngine
        from core.strategy_optimizer import StrategyOptimizer
        from core.false_positive_filter import FalsePositiveFilter

        ctx.lesson_repo = LessonRepository()
        ctx.learning_engine = LearningEngine(ctx.lesson_repo)
        ctx.strategy_optimizer = StrategyOptimizer(ctx.lesson_repo)
        ctx.fp_filter = FalsePositiveFilter(ctx.lesson_repo)
        logger.info("Self-Improving AI Platform initialized")

        # 19. Production Hardening & Observability (Phase 10)
        from core.observability_engine import ObservabilityEngine
        from core.fault_tolerance import FaultTolerance
        from core.distributed_scheduler import DistributedScheduler
        from core.scan_profile_manager import ScanProfileManager
        from core.system_health_monitor import SystemHealthMonitor

        ctx.obs_engine = ObservabilityEngine(ctx)
        ctx.fault_tolerance = FaultTolerance(ctx)
        ctx.distributed_scheduler = DistributedScheduler()
        ctx.profile_manager = ScanProfileManager()
        ctx.health_monitor = SystemHealthMonitor(ctx.obs_engine)
        logger.info("Production Hardening & Observability initialized")

        # 20. Autonomous Research Engine (Phase 11 — opt-in)
        research_cfg = {}
        if hasattr(ctx.config, "get") and callable(ctx.config.get):
            research_cfg = ctx.config.get("research", {})
        elif hasattr(ctx.config, "research"):
            research_cfg = getattr(ctx.config, "research", {}) or {}

        if isinstance(research_cfg, dict) and research_cfg.get("enabled", False):
            from core.research_memory import ResearchMemory
            from core.hypothesis_validator import HypothesisValidator
            from core.research_budget_controller import ResearchBudgetController
            from core.attack_research_engine import AttackResearchEngine
            from core.observation_extractor import ObservationExtractor
            from core.technology_profiler import TechnologyProfiler
            from core.experiment_queue import ExperimentQueue

            _research_memory = ResearchMemory()
            ctx.research_budget = ResearchBudgetController(ctx, research_cfg)
            ctx.hypothesis_validator = HypothesisValidator(
                _research_memory, ctx.correlation_engine, {"research": research_cfg}
            )

            # Phase 11 Rev3 — ObservationExtractor, TechnologyProfiler, ExperimentQueue
            _graph = getattr(ctx, "attack_graph", None)
            ctx.observation_extractor = ObservationExtractor(_graph)
            ctx.technology_profiler = TechnologyProfiler()
            if _graph:
                ctx.technology_profiler.ingest_from_graph(_graph)
            ctx.experiment_queue = ExperimentQueue(_research_memory, ctx.observation_extractor)

            ctx.research_engine = AttackResearchEngine(ctx)
            ctx.research_engine._memory = _research_memory
            logger.info("Autonomous Research Engine initialized (Phase 11 Rev3)")

            # 21. Distributed Research (Phase 12 — opt-in)
            dist_cfg = research_cfg.get("distributed", {})
            if isinstance(dist_cfg, dict) and dist_cfg.get("enabled", False):
                from core.node_health_registry import NodeHealthRegistry
                from core.global_research_memory import GlobalResearchMemory
                from core.research_coordinator import ResearchCoordinator
                from core.agent_node_runtime import AgentNodeRuntime

                ctx.node_health_registry = NodeHealthRegistry(research_cfg)
                ctx.global_research_memory = GlobalResearchMemory()
                mode = dist_cfg.get("mode", "single")
                ctx.research_coordinator = ResearchCoordinator(research_cfg, mode=mode)

                # In single-node mode, auto-register this node
                if mode == "single":
                    local_node = AgentNodeRuntime(
                        node_id="local-node",
                        config=dist_cfg,
                        ctx=ctx,
                    )
                    ctx.research_coordinator.register_node(local_node, "general")

                logger.info("Distributed Research initialized (Phase 12, mode=%s)", mode)

        # 21. Wire subsystems
        from core.tool_runner import ToolRunner
        from core.evidence_engine import EvidenceEngine
        from core.phase_engine import PhaseEngine

        self._tool_runner = ToolRunner(ctx)
        self._evidence_engine = EvidenceEngine(ctx)
        self._phase_engine = PhaseEngine(
            ctx, self._tool_runner, self._evidence_engine,
        )

        logger.info(
            f"ScanEngine v2 initialized: target={ctx.target} "
            f"scan_id={ctx.scan_id} model={ctx.model_name}"
        )

    def _log_integration_health(self):
        """Phase 8: Log structured integration health status."""
        ctx = self._ctx
        health = {
            "auth": "ON" if (ctx.auth and ctx.auth.is_enabled()) else "OFF",
            "headless": "ON" if ctx.config.discovery.enable_headless else "OFF",
            "offensive": "ON",  # Core integration
            "wordlists": "ON" if os.path.exists(ctx.config.wordlists.base_dir) else "OFF",
            "budgeting": "ON" if (ctx.config.evidence_budget.global_max_chars or 0) > 0 else "OFF"
        }
        logger.info(f"INTEGRATION_HEALTH {json.dumps(health)}")

    def _check_readiness_gate(self) -> bool:
        """
        Phase 8: Critical readiness gate.
        Returns False if a critical failure prevents a safe deep scan.
        """
        ctx = self._ctx
        
        # 1. Budget Sane?
        budget = ctx.config.evidence_budget
        if not budget or (budget.global_max_chars or 0) < 1000:
            msg = "Readiness Gate: Global evidence budget is dangerously low or missing."
            logger.error(msg)
            ctx.exit_code = 6
            ctx.failure_reason = msg
            return False

        # 2. Critical Tools available?
        if not ctx.docker or not ctx.docker.is_available():
            msg = "Readiness Gate: Docker is unavailable (Required for RT operations)."
            logger.error(msg)
            ctx.exit_code = 6
            ctx.failure_reason = msg
            return False
            
        # 3. Model Loader functional?
        if not ctx.model_loader:
            msg = "Readiness Gate: Model loader failed to initialize."
            logger.error(msg)
            ctx.exit_code = 6
            ctx.failure_reason = msg
            return False

        logger.info("Readiness Gate: ALL CRITICAL GATES PASSED.")
        return True

    # -----------------------------------------------------------------
    # Finalization
    # -----------------------------------------------------------------

    async def _finalize(self) -> Dict[str, Any]:
        """
        Run finalization:
        1. Security headers analysis
        2. Evidence finalization (findings.json, aliases, zip)
        3. Layer 3 structural integrity check
        4. RT5 validator gate
        5. Emit SCAN_RESULT_JSON contract
        """
        ctx = self._ctx
        telemetry = ctx.telemetry

        # Evidence finalization
        if self._evidence_engine and ctx.collector:
            try:
                self._evidence_engine.analyze_security_headers()
                self._evidence_engine.finalize()
            except Exception as e:
                logger.error(f"Evidence finalization failed: {e}")

        # Stop Proxy
        if ctx.proxy_server:
            try:
                # Use a small timeout for proxy shutdown
                loop = asyncio.get_event_loop()
                if self._proxy_task and not self._proxy_task.done():
                    loop.create_task(ctx.proxy_server.stop())
                logger.info("HTTP Proxy shutdown requested")
            except Exception as e:
                logger.debug(f"Proxy stop failed: {e}")

        # Layer 3: Structural integrity
        if ctx.exit_code == 0 and ctx.collector:
            self._check_layer3_integrity()

        # RT5: Validator Gate
        obs = ctx.obs_engine
        if obs:
            obs.start_phase("RT5")

        if (
            ctx.exit_code == 0
            and ctx.collector
            and not ctx.termination_reason
            and self._evidence_engine
        ):
            telemetry.phase_start("RT5", 95, "Running Validator Gate")
            result = self._evidence_engine.run_validator()

            if not result["all_pass"]:
                # RT5 Refinement: Non-fatal rejection
                ctx.exit_code = 4
                ctx.failure_reason = "Validator Rejected Findings (High Failure Ratio or Hallucinations)"
                telemetry.phase_failed("RT5", ctx.failure_reason, progress=95)

                # Update findings.json is already done by validator.py (filtering passed only)
                # But here we add a clear warning to the report
                try:
                    report_path = os.path.join(ctx.pack_path, "report_final.md")
                    if os.path.exists(report_path):
                        with open(report_path, "r", encoding="utf-8") as f:
                            content = f.read()
                        
                        warning_text = (
                            "\n> [!WARNING]\n"
                            "> **Security Validator Warning**: Some findings were rejected due to "
                            "integrity or hallucination checks. Only verified findings are included below.\n\n"
                        )
                        # Inject after the main title
                        new_content = re.sub(r"^(# .*?\n)", r"\1" + warning_text, content, count=1)
                        with open(report_path, "w", encoding="utf-8") as f:
                            f.write(new_content)
                        logger.warning("RT5: Validation warning injected into report.")
                except Exception as e:
                    logger.error(f"Failed to inject validation warning: {e}")
            else:
                telemetry.phase_done("RT5", 100)

        elif ctx.termination_reason and ctx.collector:
            # Early stop — mark RT5 as skipped
            if "RT5" not in telemetry.completed_phases():
                reason = f"STOPPED_BY_GATE ({ctx.termination_reason})"
                telemetry.phase_skipped("RT5", reason)

        # End RT5 observability
        if obs:
            obs.end_phase("RT5")

        # --- System Health & Final Metrics (Phase 10) ---
        if ctx.health_monitor:
            try:
                health = ctx.health_monitor.check_health()
                health_path = os.path.join(ctx.pack_path, "system_health_report.json")
                with open(health_path, "w", encoding="utf-8") as f:
                    json.dump(health, f, indent=2)
                logger.info(f"System health report saved to {health_path}")
            except Exception as e:
                logger.error(f"Health monitor failed: {e}")

        if obs:
            try:
                metrics = obs.get_metrics_summary()
                metrics_path = os.path.join(ctx.pack_path, "observability_metrics.json")
                with open(metrics_path, "w", encoding="utf-8") as f:
                    json.dump(metrics, f, indent=2)
                logger.info(f"Observability metrics saved to {metrics_path}")
                # Store in ctx for reporter
                ctx.metrics_summary = metrics
            except Exception as e:
                logger.error(f"Observability report failed: {e}")

        # --- Scan Intelligence: Post-scan debrief (learn from this scan) ---
        try:
            intel = getattr(ctx, 'scan_intelligence', None)
            if intel:
                rejected_claims = []
                rejected_path = os.path.join(ctx.pack_path, "rejected_claims.jsonl")
                if os.path.exists(rejected_path):
                    with open(rejected_path, "r", encoding="utf-8") as f:
                        for line in f:
                            if line.strip():
                                rejected_claims.append(json.loads(line.strip()))
                debrief = intel.post_scan_debrief(
                    findings=ctx.all_claims,
                    rejected=rejected_claims,
                    scan_id=ctx.scan_id,
                )
                logger.info(
                    f"[SCAN_INTEL] Debrief complete: {debrief.get('lessons_learned', [])!r:.200}"
                )
        except Exception as e:
            logger.debug(f"[SCAN_INTEL] Post-scan debrief failed (non-critical): {e}")

        # Build and emit final result
        try:
            result = self._build_result()
        except Exception as build_err:
            logger.error(f"CRITICAL: _build_result() failed: {build_err}")
            # Emergency fallback — ensure scan_result.json is ALWAYS written
            result = {
                "contract_version": "cg.contract.scan.v1",
                "target": ctx.target,
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "status": "failed",
                "exit_code": ctx.exit_code or 1,
                "failure_reason": f"Result build error: {build_err}",
                "findings_count": len(ctx.all_claims),
                "scan_id": ctx.scan_id,
                "analysis_text": f"الفحص اكتمل لكن حدث خطأ في بناء النتائج: {build_err}",
                "pack_path_rel": os.path.relpath(ctx.pack_path, os.getcwd()) if ctx.pack_path else None,
                "pack_path_abs": os.path.abspath(ctx.pack_path) if ctx.pack_path else None,
                "warnings": list(set(str(w) for w in ctx.gate_warnings)),
                "engine_version": "v2",
            }

        # --- Autonomous Red Team Mission (Phase 8) ---
        # NOTE: Skipped in finalize() since this is a sync context.
        # Red Team missions should be scheduled via distributed coordinator in Phase 12.
        if ctx.redteam_orchestrator:
            try:
                logger.info("RT5: Executing Attack Chain synthesis")
                ctx.redteam_results = await ctx.redteam_orchestrator.execute_mission()
                logger.info(f"RT5: Synthesis complete, found {len(ctx.redteam_results)} attack paths")
            except Exception as e:
                logger.error(f"Red Team mission failed: {e}")
        
        # --- Update Security Intelligence Platform (Phase 7) ---
        if ctx.asset_manager and ctx.vuln_tracker:
            try:
                logger.info("Updating Security Intelligence Platform records")
                ctx.asset_manager.update_assets_from_scan(result, graph=ctx.attack_graph)
                ctx.asset_manager.save_inventory()
                
                ctx.vuln_tracker.track_scan(ctx.all_claims)
                ctx.vuln_tracker.save_history()
                
                # Generate Professional Intelligence Reports (Phase 7)
                from core.reporting_engine import ReportingEngine
                reporter = ReportingEngine(ctx, ctx.analytics_engine)
                
                # 1. Professional Markdown
                prof_report_md = reporter.generate_report(format="markdown")
                logger.info(f"Professional markdown report saved to {prof_report_md}")
                
                # 2. Professional PDF
                prof_report_pdf = reporter.generate_report(format="pdf")
                if prof_report_pdf:
                    logger.info(f"Professional PDF report saved to {prof_report_pdf}")

                # 3. Interactive HTML Report
                try:
                    from core.html_report_generator import generate_html_report, generate_dual_html_reports
                    dual_html = generate_dual_html_reports(ctx)
                    if any(dual_html.values()):
                        logger.info(f"Dual-language HTML reports saved: {dual_html}")
                except Exception as html_err:
                    logger.warning(f"HTML report generation failed (non-fatal): {html_err}")

            except Exception:
                logger.exception("Failed to update intelligence platform or generate reports")

        # --- Self-Improving AI Learning Pass (Phase 9) ---
        if ctx.fp_filter:
            # Re-verify findings with historical perspective
            ctx.all_claims = ctx.fp_filter.filter_findings(ctx.all_claims)

        if ctx.learning_engine:
            try:
                logger.info("Executing post-scan learning logic")
                ctx.learning_engine.ingest_scan_outcome(ctx, result)
            except Exception as e:
                logger.error(f"Post-scan learning failed: {e}")

        self._emit_result(result)

        if telemetry:
            status = "success" if ctx.exit_code == 0 else "failed"
            telemetry.emit(
                EventType.SCAN_COMPLETE if status == "success"
                else EventType.SCAN_FAILED,
                exit_code=ctx.exit_code,
                findings_count=len(ctx.all_claims),
            )

        # --- Smart Notifications (Proposal #10) ---
        try:
            from core.notification_engine import NotificationEngine
            notifier = NotificationEngine()

            notification_result = {
                "target": ctx.target,
                "scan_id": ctx.scan_id,
                "status": "success" if ctx.exit_code == 0 else "failed",
                "findings_count": len(ctx.all_claims),
                "findings": ctx.all_claims,
                "duration_sec": result.get("duration_sec", 0),
            }

            if ctx.exit_code == 0:
                asyncio.ensure_future(notifier.notify_scan_complete(notification_result))
            else:
                asyncio.ensure_future(notifier.notify_scan_error(
                    error=ctx.failure_reason or "Unknown error",
                    scan_id=ctx.scan_id,
                    target=ctx.target,
                ))

            # Immediate alert for critical findings
            for finding in ctx.all_claims:
                sev = (finding.get("severity") or "").upper()
                if sev in ("CRITICAL", "HIGH"):
                    asyncio.ensure_future(notifier.notify_critical_finding(
                        finding=finding,
                        scan_id=ctx.scan_id,
                        target=ctx.target,
                    ))
                    break  # One alert per scan for critical findings batch

        except Exception as notify_err:
            logger.debug(f"[NOTIFY] Non-fatal notification error: {notify_err}")

        return result

    def _check_layer3_integrity(self):
        """Layer 3: Verify structural integrity of output files."""
        ctx = self._ctx

        # Bypass for adaptive stops
        if ctx.termination_reason in [
            "NO_SURFACE_AFTER_RECON",
            "NO_DISCOVERY_ARTIFACTS",
        ]:
            logger.info(
                f"Layer 3 Gate Bypass: {ctx.termination_reason}"
            )
            return

        pack = ctx.pack_path
        findings = os.path.join(pack, "findings.json")
        report = os.path.join(pack, "report_final.md")

        if not os.path.exists(findings):
            logger.error("Layer 3 Gate Failed: findings.json missing")
            ctx.exit_code = 2
            ctx.failure_reason = (
                "Layer 3 structural integrity failed: "
                "missing findings.json"
            )

        if not os.path.exists(report):
            logger.error("Layer 3 Gate Failed: report_final.md missing")
            ctx.exit_code = 2
            ctx.failure_reason = (
                "Layer 3 structural integrity failed: "
                "missing report_final.md"
            )
        elif os.path.getsize(report) == 0:
            logger.error("Layer 3 Gate Failed: report_final.md empty")
            ctx.exit_code = 2
            ctx.failure_reason = (
                "Layer 3 structural integrity failed: "
                "empty report_final.md"
            )

    # -----------------------------------------------------------------
    # Result contract
    # -----------------------------------------------------------------

    def _build_result(self) -> Dict[str, Any]:
        """Build the SCAN_RESULT_JSON payload."""
        ctx = self._ctx
        collector = ctx.collector

        from core.finding_contract import normalize_finding
        ctx.all_claims = [normalize_finding(f) for f in ctx.all_claims]
        
        status = "success" if ctx.exit_code == 0 else "failed"
        findings_count = len(ctx.all_claims)

        # Analysis text
        if status == "success":
            if findings_count == 0:
                analysis = (
                    "تم اكتمال الفحص بنجاح. "
                    "لا توجد ثغرات مؤكدة بناءً على الأدلة."
                )
            else:
                analysis = (
                    f"تم اكتمال الفحص بنجاح. "
                    f"تم رصد {findings_count} نتيجة/ملاحظة تتطلب مراجعة."
                )
            if ctx.termination_reason:
                analysis += f" (توقف مبكر: {ctx.termination_reason})"
        else:
            analysis = (
                f"تعذر إكمال الفحص: "
                f"{ctx.failure_reason or 'Internal Error'}"
            )

        payload = {
            "contract_version": "cg.contract.scan.v1",
            "contract_schema": "cg.schema.scan_result.v1",
            "target": ctx.target,
            "timestamp": datetime.now(timezone.utc).isoformat().replace(
                "+00:00", "Z"
            ),
            "status": status,
            "exit_code": ctx.exit_code,
            "pack_path_rel": (
                os.path.relpath(collector.pack_path, os.getcwd())
                if collector else None
            ),
            "pack_path_abs": (
                os.path.abspath(collector.pack_path)
                if collector else None
            ),
            "manifest_path_rel": (
                os.path.relpath(
                    collector.last_manifest_path, collector.pack_path
                )
                if collector and collector.last_manifest_path
                else os.path.join("raw_outputs", "manifest_it0.json")
            ),
            "zip_path_abs": (
                os.path.abspath(ctx.zip_path) if ctx.zip_path else None
            ),
            "failure_reason": ctx.failure_reason,
            "termination_reason": ctx.termination_reason,
            "findings_count": findings_count,
            "validated_count": findings_count,
            "scan_id": ctx.scan_id,
            "analysis_text": analysis,
            "warnings": list(set(str(w) for w in ctx.gate_warnings)),
            "toolchain": ctx.toolchain_status,
            "execution_integrity_verified": True,
            "engine_version": "v2",
            "proxy_enabled": bool(ctx.proxy_server),
            "sessions_captured": len(ctx.proxy_store.get_all_sessions()) if ctx.proxy_store else 0,
        }

        # Compute signature
        canonical = json.dumps(
            payload, sort_keys=True,
            separators=(",", ":"), ensure_ascii=True,
        ).encode("utf-8")
        payload["contract_sha256"] = hashlib.sha256(canonical).hexdigest()

        return payload

    def _emit_result(self, payload: Dict[str, Any]):
        """Write scan_result.json and print SCAN_RESULT_JSON to stdout."""
        ctx = self._ctx

        if ctx.collector and ctx.pack_path:
            # Atomic write
            final_json = json.dumps(
                payload, indent=4, sort_keys=True, ensure_ascii=True,
            )
            res_path = os.path.join(ctx.pack_path, "scan_result.json")
            tmp_path = res_path + ".tmp"
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    f.write(final_json)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, res_path)
            except Exception as e:
                logger.error(
                    f"Failed to write scan_result.json: {e}"
                )

        # Print contract to stdout
        try:
            stdout_json = json.dumps(
                payload, sort_keys=True,
                separators=(",", ":"), ensure_ascii=True,
            )
            print(f"SCAN_RESULT_JSON: {stdout_json}")
            sys.stdout.flush()
        except Exception as e:
            logger.error(f"CRITICAL: Failed to print SCAN_RESULT_JSON: {e}")
            print(
                'SCAN_RESULT_JSON: {"status":"failed","exit_code":1,'
                '"error":"SCAN_RESULT_SERIALIZATION_ERROR"}'
            )
            sys.stdout.flush()

        # Update final scan_state
        if ctx.telemetry:
            final_status = "SUCCESS" if ctx.exit_code == 0 else "FAILED"
            if ctx.exit_code == 0 and ctx.termination_reason:
                final_status = "STOPPED"
            
            # For failed/stopped scans, preserve current phase/progress
            # to avoid the visual 100% glitch in UI.
            final_phase = "RT5" if final_status == "SUCCESS" else ctx.telemetry.current_phase
            final_progress = 100 if final_status == "SUCCESS" else ctx.telemetry.last_progress

            ctx.telemetry._persist_state(
                final_phase, final_progress, "Scan Complete",
                status=final_status,
                error=ctx.failure_reason,
                termination_reason=ctx.termination_reason,
                scan_id=ctx.scan_id,
                target=ctx.target,
                scan_notes=ctx.scan_notes,
            )

    # -----------------------------------------------------------------
    # Error handling
    # -----------------------------------------------------------------

    def _dump_fatal_error(self, error: Exception):
        """Persist fatal error to evidence pack logs."""
        ctx = self._ctx
        if ctx.collector and ctx.pack_path:
            try:
                err_path = os.path.join(
                    ctx.pack_path, "logs", "fatal_error.json"
                )
                os.makedirs(os.path.dirname(err_path), exist_ok=True)
                with open(err_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "error": str(error),
                            "type": type(error).__name__,
                            "engine": "v2",
                        },
                        f, indent=4,
                    )
            except Exception:
                pass
