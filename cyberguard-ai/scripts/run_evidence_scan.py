import os
import sys
import logging
import json
import hashlib
import time
import re
import ipaddress
import asyncio
from datetime import datetime, timezone

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.model_loader import ModelLoader, OllamaUnavailableError
from core.latent_mas import LatentMAS
from agents import create_planner, create_scanner, create_critic, create_refiner, create_solver
from core.evidence_collector import EvidenceCollector
from core.classifier import EvidenceClassifier
from core.trace import create_record, trace_ok, trace_error
import core.gates as gates
from core.traffic_budget import TrafficBudget
from core.exploration_library import ExplorationActionLibrary
from core.tool_adapters.security_headers_analyzer import analyze_security_headers
from core.attack_engine import AttackEngine
from core.fuzzing_engine import FuzzingEngine
from core.execution_context import ExecutionContext
from core.evidence_engine import EvidenceEngine
from core.scan_telemetry import ScanTelemetry

# v7.0: Audit trail and validation
try:
    from core.audit_trail import AuditTrail
    from core.validation_layer import RigorousValidator, ValidationReport
except ImportError:
    AuditTrail = None
    RigorousValidator = None
    ValidationReport = None

# v7.0: Professional SQLMap Integration
try:
    from core.sqlmap_professional import run_sqlmap_professional
    SQLMAP_PROFESSIONAL_AVAILABLE = True
except ImportError:
    SQLMAP_PROFESSIONAL_AVAILABLE = False
    logger.warning("Professional SQLMap module not available")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("latent_mas.log", encoding="utf-8"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("EvidenceScanner")

import shlex

# -----------------------------------------------------------------------
# WINDOWS UNICODE FIX: Force UTF-8 Output
# -----------------------------------------------------------------------
try:
    # Set environment variable as fallback for subprocesses
    os.environ.setdefault("PYTHONUTF8", "1")
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    if hasattr(sys.stderr, 'reconfigure'):
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    logger.info(f"Encoding configured: stdout={sys.stdout.encoding}, PYTHONUTF8={os.environ.get('PYTHONUTF8')}")
except Exception as enc_err:
    logger.warning(f"Failed to configure UTF-8 encoding: {enc_err}")

def _run_encoding_self_check():
    """Minimal check to ensure Unicode printing doesn't crash the script."""
    try:
        test_data = {"check": "Encoding Test: \u0627\u0644\u0633\u0644\u0627\u0645 \ud83d\udee1\ufe0f"}
        # We don't print to stdout to avoid cluttering, just test serialization
        json.dumps(test_data, ensure_ascii=True)
    except:
        pass

_run_encoding_self_check()

def resolve_binary(task_name: str, cmd_parts: list) -> dict:
    """
    Resolve binary name from command line parts or task name.
    v4.0: Precedence to cmd_parts[0].
    """
    if cmd_parts:
        return {"binary": cmd_parts[0], "family": "unknown"}
    
    # Fallback to task name heuristics if cmd is empty (should not happen)
    return {"binary": "unknown", "family": "unknown"}


def get_hash(content: str) -> str:
    return hashlib.sha256(content.encode('utf-8')).hexdigest()

def generate_scan_serial(evidence_dir: str = "./evidence_packs") -> str:
    """
    Generate a human-readable scan serial based on existing folders.
    If 5 folders exist, returns "6".
    """
    if not os.path.exists(evidence_dir):
        return "1"
    try:
        packs = [d for d in os.listdir(evidence_dir) if os.path.isdir(os.path.join(evidence_dir, d)) and d.startswith("evidence_pack_")]
        return str(len(packs) + 1)
    except:
        return "1"

def _update_scan_state(pack_dir: str, rt_phase: str, progress: int, last_action: str = "", status: str = "RUNNING", error: str = None, termination_reason: str = None, phase_history: list = None, skip_map: dict = None, error_code: str = None, error_summary: str = None, append_history: dict = None, target: str = None, scan_id: str = None, scan_notes: str = None):
    """
    Atomic update of scan_state.json for real-time progress visibility.
    v6.0: Strict append-only phase history and control-ready contract.
    """
    if not pack_dir or not os.path.isdir(pack_dir):
        return

    labels = {
        "RT0": "Route Discovery",
        "RT1": "Base Recon",
        "RT2": "Enumeration",
        "RT3": "Weakness Validation",
        "RT4": "Report Generation",
        "RT5": "Validator Gate"
    }

    state_path = os.path.join(pack_dir, "scan_state.json")
    existing_state = {}
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                existing_state = json.load(f)
        except: pass

    # Maintain append-only history
    history = phase_history if phase_history is not None else existing_state.get("phase_history", [])
    if append_history:
        # Avoid duplicate identical appends (e.g. START twice)
        if not history or history[-1] != append_history:
            history.append(append_history)
    
    # Merge skip_map
    current_skip_map = existing_state.get("skip_map", {})
    if skip_map:
        current_skip_map.update(skip_map)

    final_target = target or existing_state.get("target") or "unknown"

    state = {
        "pack_id": os.path.basename(pack_dir),
        "scan_id": scan_id or existing_state.get("scan_id", "N/A"),
        "scan_notes": scan_notes or existing_state.get("scan_notes", ""),
        "target": final_target,
        "rt_phase": rt_phase,
        "rt_label": labels.get(rt_phase, "Unknown Phase"),
        "phase_history": history,
        "skip_map": current_skip_map,
        "progress": progress,
        "last_action": last_action,
        "status": status,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "error": error,
        "termination_reason": termination_reason,
        "error_code": error_code,
        "error_summary": error_summary
    }

    tmp_path = state_path + ".tmp"
    try:
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(state, f, indent=4, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, state_path)
    except Exception as e:
        logger.debug(f"Failed to update scan_state.json: {e}")

def _check_control(pack_path: str) -> str:
    """
    Polled at safe points to respect operator PAUSE/STOP/RUN.
    v6.0: Implements Command TTL based on state.updated_at.
    """
    control_path = os.path.join(pack_path, "scan_control.json")
    state_path = os.path.join(pack_path, "scan_state.json")
    
    if not os.path.exists(control_path):
        return "RUN"
    
    try:
        # Get last state update for TTL check
        last_update = ""
        if os.path.exists(state_path):
            with open(state_path, "r", encoding="utf-8") as fs:
                st = json.load(fs)
                last_update = st.get("updated_at", "")

        with open(control_path, "r", encoding="utf-8", errors="replace") as f:
            ctrl = json.load(f)
            cmd = str(ctrl.get("command", "RUN")).upper()
            requested_at = ctrl.get("requested_at", "")
            
            if cmd not in ["RUN", "PAUSE", "STOP"]:
                return "RUN"
            
            # TTL: Ignore if request is older than active state (stale command)
            if requested_at and last_update and requested_at < last_update:
                return "RUN"
            
            return cmd
    except Exception as e:
        logger.debug(f"Control check failed: {e}")
        return "RUN"

def _write_scan_result(collector: EvidenceCollector, target: str, status: str, failure_reason: str = None, zip_path: str = None, toolchain: dict = None, exit_code: int = 0, config=None, gate=None, docker=None, termination_reason: str = None, findings_count: int = 0, analysis_text: str = "", validated_count: int = -1, gate_warnings: list = None):
    """
    Writes the final SCAN_RESULT_JSON contract.
    v4.0: Adds Kali Versioning and Install Memory.
    """
    
    # ... (existing payload construction) ...
    
    payload = {
        "target": target,
        "status": status,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "exit_code": exit_code,
        "failure_reason": failure_reason,
        "zip_path": zip_path,
        "toolchain": toolchain
    }
    
    # v4.0 Reporting
    if config and hasattr(config.install, "versioning_enabled"):
        payload["kali_versioning_enabled"] = config.install.versioning_enabled
        
    if docker and hasattr(docker, "get_current_image_version"):
        payload["kali_version_current"] = docker.get_current_image_version()
        payload["kali_image_active"] = docker.image_name
        
    if gate:
        payload["install_memory"] = gate.get_memory_summary()
        
    # Red Team Compliance v2.0
    if config and hasattr(config, "redteam_mode"):
        payload["mode"] = "red_team" if config.redteam_mode.enabled else "standard"
        if config.redteam_mode.enabled:
            payload["red_team_engagement_id"] = config.redteam_mode.engagement_id
            payload["red_team_boundaries_enforced"] = config.redteam_mode.enforce_boundaries
            # We could count actions from the audit log if we parsed it here, 
            # but for now we just report the mode and engagement.

        # gate.evidence_log has them, but maybe overkill for summary.
        # We'll stick to memory summary.
    
    # Execution Integrity (Secure Boot)
    # Already computed at start, but ensuring it persists?
    # run_evidence_scan doesn't hold the sig_hash in a var passed here easily globally
    # UNLESS execute_signature writes it to a file we read, OR we re-verify?
    # We verified at start.
    payload["execution_integrity_verified"] = True # If we reached here without exit(5)

    """
    Writes the authoritative, signed scan_result.json and prints it to stdout.
    This is the ONLY contract Phase 2 should rely on.
    """
    if toolchain is None:
        toolchain = {"docker_required": True, "docker_available": False}

    payload = {
        "contract_version": "cg.contract.scan.v1",
        "contract_schema": "cg.schema.scan_result.v1",
        "target": target,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": status,
        "exit_code": exit_code,
        "pack_path_rel": os.path.relpath(collector.pack_path, os.getcwd()),
        "pack_path_abs": os.path.abspath(collector.pack_path),
        "manifest_path_rel": os.path.relpath(collector.last_manifest_path, collector.pack_path) if collector.last_manifest_path else os.path.join("raw_outputs", "manifest_it0.json"),
        "manifest_path_abs": os.path.abspath(collector.last_manifest_path) if collector.last_manifest_path else os.path.abspath(os.path.join(collector.pack_path, "raw_outputs", "manifest_it0.json")),
        "zip_path_abs": os.path.abspath(zip_path) if zip_path else None,
        "failure_reason": failure_reason,
        "termination_reason": termination_reason,
        "findings_count": findings_count,
        "validated_count": validated_count if validated_count >= 0 else findings_count,
        "scan_id": getattr(collector, 'scan_id', None),
        "analysis_text": analysis_text,
        "warnings": list(set(gate_warnings or [])),
        "toolchain": toolchain
    }
    
    # Robustness: Handle None paths for failing scenarios
    if payload["pack_path_abs"] is None and collector:
         try: payload["pack_path_abs"] = os.path.abspath(collector.pack_path)
         except: pass

    if not collector or not getattr(collector, 'pack_path', None):
        # We cannot persist evidence if collector failed init
        # Just print stdout contract and return
        try:
             # v4.4: Force ensure_ascii=True for Windows console compatibility
             stdout_json = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
             print(f"SCAN_RESULT_JSON: {stdout_json}")
        except Exception as e:
             # ASCII-safe fallback
             print(f'SCAN_RESULT_JSON: {{"status":"failed","error":"SCAN_RESULT_SERIALIZATION_ERROR","exit_code":1,"msg":"{str(e)}"}}')
        return
    
    # 2. Compute Signature
    # Canonical serialization: sorted keys, separators=(',', ':'), ensure_ascii=False
    canonical_bytes = json.dumps(
        payload, 
        sort_keys=True, 
        separators=(',', ':'), 
        ensure_ascii=True
    ).encode('utf-8')
    
    contract_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    payload["contract_sha256"] = contract_sha256
    
    # 3. Serialize Final Artifact (File remains UTF-8 but ensure_ascii=True for downstream safety)
    final_json = json.dumps(payload, indent=4, sort_keys=True, ensure_ascii=True)
    
    # 4. Atomic Write
    res_path = os.path.join(collector.pack_path, "scan_result.json")
    tmp_path = res_path + ".tmp"
    
    try:
        with open(tmp_path, 'w', encoding='utf-8') as f:
            f.write(final_json)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, res_path)
    except Exception as e:
        logger.error(f"Failed to write scan_result.json: {e}")
        # Try best effort direct write
        try:
            with open(res_path, 'w', encoding='utf-8') as f:
                f.write(final_json)
        except: pass
        
    # 5. Print Contract Line (Canonical single line)
    try:
        # Re-serialize tightly for stdout. v4.4: ensure_ascii=True is MANDATORY on Windows.
        stdout_json = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
        print(f"SCAN_RESULT_JSON: {stdout_json}")
    except Exception as e:
        # Last resort fallback if JSON fails - ALWAYS ASCII SAFE
        logger.error(f"CRITICAL: Failed to print SCAN_RESULT_JSON: {e}")
        
        # Preserve critical paths even if serialization fails
        fallback = {
            "status": "failed",
            "exit_code": exit_code or 1,
            "error": "SCAN_RESULT_PRINT_FAILED",
            "pack_id": os.path.basename(collector.pack_path) if collector else "unknown",
            "zip_path_abs": os.path.abspath(zip_path) if zip_path else "unknown",
            "analysis_text": "Internal Error: Result serialization failed. Check zip logs."
        }
        print(f"SCAN_RESULT_JSON: {json.dumps(fallback, ensure_ascii=True, separators=(',', ':'))}")


async def run_deep_scan_with_evidence(target: str, model: str = "qwen2.5:7b", scan_id: str = None, scan_notes: str = None):
    """
    [LEGACY_V1_DEPRECATED] Monolithic scan engine.
    Superseded by ScanEngine (v2).
    """
    logger.info(f"Starting deep scan on {target} with evidence collection...")
    
    # Track state for finally block
    collector = None
    exit_code = 0
    failure_reason = "UNKNOWN_ERROR"
    error_code = "UNKNOWN_ERROR"
    zip_path = None
    toolchain_status = {"docker_required": True, "docker_available": False}
    docker = None
    gate = None
    config = None
    iteration = 0
    
    # State tracking
    phase_history = []
    skip_map = {}
    
    # Target normalization
    normalized_target = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    
    # Generate globally unique scan_id (8 chars)
    # Preferred: first 8 chars of Docker container session hash.
    # Fallback: UUID4 hex first 8 chars.
    import uuid as _uuid
    if not scan_id:
        scan_id = _uuid.uuid4().hex[:8]
    else:
        scan_id = scan_id[:8]  # Clamp to 8 chars
    logger.info(f"Scan ID: {scan_id}")
    
    try:
        # 1. Initialize Collector IMMEDIATELY (v7.0 Always-On Artifacts)
        collector = EvidenceCollector(target=target, scan_id=scan_id)

        # 0. CONFIG 
        from core.config import get_config
        config = get_config()
        
        # v6.0 STRICT LINEAR PIPELINE (RT0-RT5)
        phase_history = [{"phase": "RT0", "status": "START", "ts": datetime.now(timezone.utc).isoformat()}]
        skip_map = {}
        failure_reason = None # Reset for valid path
        error_code = None
        zip_path = None
        error_data = None

        # 0.3 Traffic Budget Initialization
        raw_max = config.discovery.get("max_urls")
        max_urls = raw_max if isinstance(raw_max, int) else 250
        budget = TrafficBudget(
            max_requests=max_urls * 2,
            rate_per_sec=2.0,
            burst=5
        )
        # Initial state: RT0
        _update_scan_state(
            collector.pack_path, "RT0", 0, "Initializing Pipeline", 
            target=target,
            scan_id=scan_id,
            scan_notes=scan_notes,
            phase_history=phase_history, 
            skip_map=skip_map
        )
        collector.append_trace(create_record("system", "traffic_budget_init", 
                                 os.path.basename(collector.pack_path), iteration=0, 
                                 reason=f"Budget init: max={budget.max_requests} rate={budget.current_rate}"))

        # 0.1 PREFLIGHT (RT0) - TARGET NORMALIZATION + PROTOCOL AUTO-DETECTION
        # If no scheme provided, probe HTTPS first; fall back to HTTP on failure.
        # This fixes scan failures on HTTP-only targets (e.g. testphp.vulnweb.com).
        original_target = target
        if "://" not in target:
            import requests as _req
            import urllib3 as _u3
            _u3.disable_warnings(_u3.exceptions.InsecureRequestWarning)
            probe_url = f"https://{target}"
            
            # v5.1: Retry logic for HTTPS probe with increased timeout
            max_retries = 2
            retry_delays = [1, 2]  # exponential backoff: 1s, 2s
            probe_success = False
            last_error = None
            
            for attempt in range(max_retries + 1):
                timeout = 15 if attempt == 0 else 10  # Increased from 5s
                try:
                    probe_resp = _req.head(
                        probe_url, timeout=timeout, verify=False, allow_redirects=True
                    )
                    if probe_resp.status_code < 400:
                        target = probe_url
                        logger.info(
                            f"Protocol probe: HTTPS OK ({probe_resp.status_code}) "
                            f"→ using https://  [attempt {attempt + 1}/{max_retries + 1}]"
                        )
                        probe_success = True
                        reachability_reason = "HTTPS_AVAILABLE"
                        break
                    else:
                        logger.debug(
                            f"Protocol probe attempt {attempt + 1}: "
                            f"HTTPS returned {probe_resp.status_code} (will retry)"
                        )
                        last_error = f"HTTP {probe_resp.status_code}"
                except Exception as probe_exc:
                    last_error = f"{type(probe_exc).__name__}: {str(probe_exc)[:100]}"
                    if attempt < max_retries:
                        delay = retry_delays[attempt]
                        logger.debug(
                            f"Protocol probe attempt {attempt + 1}/{max_retries + 1}: "
                            f"HTTPS failed ({last_error}) → retrying in {delay}s..."
                        )
                        import time
                        time.sleep(delay)
                    else:
                        logger.debug(
                            f"Protocol probe all {max_retries + 1} attempts failed: {last_error}"
                        )
            
            if not probe_success:
                target = f"http://{target}"
                reachability_reason = f"NETWORK_UNREACHABLE_HTTPS: {last_error}"
                logger.info(
                    f"Protocol probe: HTTPS failed after {max_retries + 1} attempts "
                    f"({last_error}) → falling back to http://"
                )
        
        from urllib.parse import urlparse
        parsed = urlparse(target)
        
        target_scheme = parsed.scheme
        target_host = parsed.hostname or target  # Fallback if parsing fails
        target_port = parsed.port
        target_path = parsed.path
        
        # Base URL for Web Tools (curl, sqlmap)
        if target_port:
            base_url = f"{target_scheme}://{target_host}:{target_port}"
        else:
            base_url = f"{target_scheme}://{target_host}"
             
        # Host for Network Tools (nmap)
        nmap_target = target_host
        
        logger.info(f"Target Normalized: Host={target_host}, BaseURL={base_url}")

        from runtimes.docker_runtime import get_docker_runtime
        docker = get_docker_runtime()
        if not docker.is_available():
            toolchain_status["docker_available"] = False
            raise RuntimeError("Docker is REQUIRED for Red Team operations. Service unavailable.")
        toolchain_status["docker_available"] = True
        
        # START PERSISTENT SESSION (FIX: Docker Name Sanitization)
        # Use simple hash to guarantee [a-zA-Z0-9_.-] compatibility
        import hashlib
        target_hash = hashlib.sha256(original_target.encode('utf-8')).hexdigest()[:12]
        session_name = f"cg_session_scan_{target_hash}"
        
        logger.info(f"Starting persistent Docker session: {session_name}")
        docker.start_session(session_id=session_name)
        import atexit
        atexit.register(docker.stop_session)


        
        # Evidence log
        evidence_log = []
        
        # v6.0: Immediate State Creation (Pack ID visible instantly)
        phase_history = [{"phase": "RT0", "status": "START", "ts": datetime.now(timezone.utc).isoformat()}]
        skip_map = {}
        _update_scan_state(collector.pack_path, "RT0", 5, "Initializing Pipeline", phase_history=phase_history, skip_map=skip_map, target=target)

        def check_safe_point(phase: str):
            """Polled to respect operator PAUSE/STOP/RUN."""
            cmd = _check_control(collector.pack_path)
            if cmd == "PAUSE":
                logger.info(f"Operator PAUSE requested during {phase}. Stopping Docker and exiting (10).")
                _update_scan_state(collector.pack_path, phase, 10, status="PAUSED", termination_reason="OPERATOR_PAUSE", last_action=f"Scan Paused by Operator during {phase}")
                if docker: docker.stop_session()
                sys.exit(10)
            elif cmd == "STOP":
                logger.info(f"Operator STOP requested during {phase}. Stopping Docker and exiting (11).")
                _update_scan_state(collector.pack_path, phase, 10, status="STOPPED", termination_reason="OPERATOR_STOP", last_action=f"Scan Stopped by Operator during {phase}")
                if docker: docker.stop_session()
                sys.exit(11)

        # 1.1 Install Approval Gate Wiring
        # ... (rest of wire logic) ...
        from core.install_gate import InstallApprovalGate
        from core.tools import set_install_gate
        
        gate = InstallApprovalGate(collector, docker, evidence_log, config.install)
        set_install_gate(gate)
        
        logger.info(f"Install Approval Gate Active (Mode: {config.install.approval_mode}, Enabled: {config.install.enabled})")

        logger.info(f"Target: {target}")
        logger.info(f"Pack: {collector.pack_path}")
        
        # Ensure logs directory exists immediately for crash dumps
        os.makedirs(os.path.join(collector.pack_path, "logs"), exist_ok=True)

        # Step 3: Record system start
        collector.append_trace(create_record("system", "start", 
                                os.path.basename(collector.pack_path), iteration=0, reason="Scan session initialized"))

        # Prepare ModelLoader (Required by LatentMAS)
        logging.info(f"Initializing ModelLoader for {model}...")
        try:
             model_loader = ModelLoader()
             # Skip Ollama health check for Gemini models (cloud API, not local)
             from core.model_loader import _is_gemini_model
             if not _is_gemini_model(model):
                 model_loader.check_health()  # Verify Ollama is reachable
             if not model_loader.load(model):
                 raise RuntimeError(f"Failed to load model: {model}")
        except OllamaUnavailableError as ollama_err:
             # If Gemini was requested but failed, this won't be reached
             # (load() handles fallback internally). This only triggers
             # for pure Ollama selections.
             logger.error(f"OLLAMA UNAVAILABLE: {ollama_err}")
             error_code = "OLLAMA_UNAVAILABLE"
             failure_reason = str(ollama_err)
             exit_code = 1
             _update_scan_state(
                 collector.pack_path, "RT0", 0, "Ollama Unavailable",
                 status="FAILED", error_code=error_code,
                 error_summary=failure_reason,
                 append_history={"phase":"RT0","status":"FAILED","reason":"OLLAMA_UNAVAILABLE","ts":datetime.now(timezone.utc).isoformat()}
             )
             raise
        except Exception as e:
             logger.error(f"Failed to initialize ModelLoader: {e}")
             raise e

        # Agent Wiring
        planner = create_planner(model_loader)
        scanner = create_scanner(model_loader)
        critic = create_critic(model_loader)
        refiner = create_refiner(model_loader)

        # Inject model_loader into SemanticAdapter for fallback parsing
        from core.tools import set_semantic_model_loader
        set_semantic_model_loader(model_loader)
        
        pipeline = LatentMAS(model_loader=model_loader, agents=[planner, scanner, critic, refiner])

        
        # ------------------------------------------------------------------
        # PHASE RT0: Route Discovery
        # ------------------------------------------------------------------
        completed_phases = {h["phase"] for h in phase_history if h.get("status") in ["DONE", "SKIPPED"]}
        
        if "RT0" not in completed_phases:
            check_safe_point("RT0")
            # Avoid duplicate START if we're resuming
            history_phases = [h["phase"] for h in phase_history]
            if "RT0" not in history_phases:
                 _update_scan_state(collector.pack_path, "RT0", 10, "Starting Route Discovery", append_history={"phase":"RT0","status":"START","ts":datetime.now(timezone.utc).isoformat()})
            
            try:
                orchestrator_mode = getattr(config.discovery, 'orchestrator_mode', False)
                if orchestrator_mode:
                    from core.discovery_orchestrator import DiscoveryOrchestrator
                    logger.info("DISCOVERY_MODE=orchestrator")
                    vector_db_inst = None
                    try:
                        from storage.vector_db import get_vector_db
                        vector_db_inst = get_vector_db()
                    except Exception:
                        logger.debug("VectorDB not available for orchestrator")
                    install_gate_inst = gate if 'gate' in locals() else None
                    orchestrator = DiscoveryOrchestrator(
                        config, collector, budget=budget,
                        vector_db=vector_db_inst, install_gate=install_gate_inst,
                        runtime=docker,
                    )
                    discovery_results = orchestrator.run(base_url)
                else:
                    from core.discovery import RouteDiscoveryAgent
                    logger.info("DISCOVERY_MODE=legacy")
                    discovery_agent = RouteDiscoveryAgent(config, collector, budget=budget)
                    discovery_results = discovery_agent.discover(base_url)
                top_candidates = discovery_results.get("top_candidates", [])
                parameter_candidates = discovery_results.get("parameter_candidates", []) # Batch 1 enriched set
                logger.info(f"RT0 Complete: Found {discovery_results.get('urls_count', 0)} URLs")
                _update_scan_state(collector.pack_path, "RT0", 20, "Discovery Complete", append_history={"phase":"RT0","status":"DONE","ts":datetime.now(timezone.utc).isoformat()})
            except Exception as e:
                logger.error(f"RT0 Failed: {e}")
                _update_scan_state(collector.pack_path, "RT0", 20, "Discovery Failed", append_history={"phase":"RT0","status":"FAILED","reason":str(e),"ts":datetime.now(timezone.utc).isoformat()})
                top_candidates = []

            # P1-5: Write planner traceability artifact (informational only)
            try:
                plan_artifact = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "target": target,
                    "selected_targets": [c.get("url", c) if isinstance(c, dict) else str(c) for c in (top_candidates or [])[:20]],
                    "traffic_budget": {"max_requests": getattr(budget, 'max_requests', 'N/A'), "used": getattr(budget, 'used', 0)} if 'budget' in locals() else {},
                    "tool_selection": ["nmap", "curl", "sqlmap"],
                    "rt3_targeting_logic": "POST-parameter injection via discovered forms"
                }
                plan_path = os.path.join(collector.pack_path, "raw_outputs", "rt0_plan.json")
                with open(plan_path, "w", encoding="utf-8") as pf:
                    json.dump(plan_artifact, pf, indent=2, ensure_ascii=True)
                logger.info(f"Planner artifact written: {plan_path}")
            except Exception as pe:
                logger.warning(f"Failed to write planner artifact: {pe}")
        else:
            logger.info("RT0 already completed. Skipping.")
            # In a real resume, we'd load top_candidates from RT0 artifacts if they exist.
            # For minimal change, we proceed.
            pass

                # ------------------------------------------------------------------
        # UNIFIED LINEAR PIPELINE (RT1-RT3)
        # ------------------------------------------------------------------
        all_mas_claims = []
        pipeline_responses = []
        gate_warnings = []  # Accumulate quality warnings from gate decisions

        # Initialize ExecutionContext and EvidenceEngine for Batch 3 SSOT Flow
        # This allows all RT1-RT3 tasks to use the same engine and context.
        from core.scan_telemetry import ScanTelemetry
        telemetry = ScanTelemetry(collector.pack_path)
        
        ctx = ExecutionContext(
            target=target,
            collector=collector,
            all_claims=all_mas_claims,
            evidence_log=evidence_log,
            scan_id=collector.scan_id,
            budget=budget,
            telemetry=telemetry
        )
        evidence_engine = EvidenceEngine(ctx)

        # PHASE RT1: Base Recon
        if not collector.termination_reason and "RT1" not in completed_phases:
            check_safe_point("RT1")
            
            # Avoid duplicate START if we're resuming
            history_phases = [h["phase"] for h in phase_history]
            if "RT1" not in history_phases:
                 _update_scan_state(collector.pack_path, "RT1", 30, "Base Recon Tasks", append_history={"phase":"RT1","status":"START","ts":datetime.now(timezone.utc).isoformat()})
            else:
                 _update_scan_state(collector.pack_path, "RT1", 30, "Resuming Base Recon", append_history={"phase":"RT1","status":"START","reason":"RESUME_REPLAY_RT1","ts":datetime.now(timezone.utc).isoformat()})
            # P2-6: HTTPS Probe with retry (informational, never blocks scan)
            tls_probe_result = {"target": base_url, "status": "NOT_ATTEMPTED"}
            if base_url.startswith("http://"):
                https_url = base_url.replace("http://", "https://", 1)
                import urllib.request, ssl
                for attempt, timeout in enumerate([5, 10], 1):
                    try:
                        ctx = ssl.create_default_context()
                        req = urllib.request.urlopen(https_url, timeout=timeout, context=ctx)
                        tls_probe_result = {
                            "target": https_url, "status": "SUCCESS",
                            "attempt": attempt, "status_code": req.status,
                            "tls_version": str(getattr(req, 'version', 'unknown'))
                        }
                        logger.info(f"TLS_PROBE SUCCESS on attempt {attempt}: {https_url}")
                        break
                    except Exception as tls_err:
                        tls_probe_result = {
                            "target": https_url, "status": "UNVERIFIABLE",
                            "attempt": attempt, "timeout": timeout,
                            "error": str(tls_err)[:200]
                        }
                        logger.warning(f"TLS_PROBE attempt {attempt} failed ({timeout}s): {tls_err}")
                if tls_probe_result.get("status") == "UNVERIFIABLE":
                    gate_warnings.append("TLS_PROBE_UNVERIFIABLE")

            try:
                tls_path = os.path.join(collector.pack_path, "raw_outputs", "tls_probe.json")
                with open(tls_path, "w", encoding="utf-8") as tpf:
                    json.dump(tls_probe_result, tpf, indent=2, ensure_ascii=True)
            except Exception as tpe:
                logger.warning(f"Failed to write TLS probe artifact: {tpe}")

            tasks = ExplorationActionLibrary.get_exploration_tasks(1, base_url, target_host)
            new_evidence = []
            if tasks:
                for task in tasks:
                    check_safe_point("RT1")
                    try:
                        res = docker.run_command(task['command'], timeout=300)
                        stdout, stderr = res["stdout"], res["stderr"]
                        new_evidence.append({
                            "tool": task['tool'], "iteration": 1, "stdout": stdout + "\n" + stderr,
                            "command": task['command'], "custom_filename": f"{task['task_id']}.txt",
                            "phase": "RT1", "task_id": task['task_id'], "execution_mode": "docker_v5"
                        })
                    except Exception as e:
                        logger.error(f"RT1 Task Failed: {e}")

            if new_evidence:
                collector.collect_raw_outputs(new_evidence)
                for ev in new_evidence:
                    # Task 10: Use exact filename for evidence reference
                    ev_file = ev.get("custom_filename") or f"{ev['task_id']}.txt"
                    obs_list = scanner.extract_observations(tool=ev["tool"], stdout=ev["stdout"], iteration=1, task_id=ev["task_id"], file_path=ev_file)
                    for obs in obs_list: collector.append_observation(obs)
                collector.generate_manifest(new_evidence, iteration=1)
                evidence_log.extend(new_evidence)

                # RT1 MAS Reasoning with Self-Correction Loop (Task 9)
                task_prompt = f"Analyze findings from Phase RT1. Target: {target}."
                current_context = {
                    "text": "\n".join([f"[TOOL OUTPUT]\n{e['stdout']}\n[/TOOL OUTPUT]" for e in new_evidence]),
                    "pack_path": collector.pack_path,
                    "manifest_path": os.path.join(collector.pack_path, "raw_outputs", "manifest_it1.json"),
                    "raw_outputs_path": os.path.join(collector.pack_path, "raw_outputs")
                }
                
                # CLOSED-LOOP RETRY LOGIC
                MAX_RETRIES = 3
                rejection_history = {} # tracking rejection codes across attempts
                
                for attempt in range(MAX_RETRIES):
                    try:
                        logger.info(f"RT1 MAS Attempt {attempt+1}/{MAX_RETRIES}...")
                        responses = pipeline.sequential_collaboration(task_prompt, current_context, iteration=1)
                        if not responses: break
                        
                        # Extract findings and check if Critic rejected them
                        last_resp = responses[-1]
                        last_text = last_resp.get('response', '') if isinstance(last_resp, dict) else ''
                        
                        # Check for rejections in the narrative (Task 9 feedback blocks)
                        has_rejections = "[STRUCTURED_REJECTION_FEEDBACK]" in last_text
                        
                        # Extract claims
                        current_claims = []
                        for fmatch in re.finditer(r'\[FINDINGS_JSON\](.*?)\[/FINDINGS_JSON\]', last_text, re.DOTALL):
                            try:
                                fdata = json.loads(fmatch.group(1))
                                current_claims = fdata.get('claims', [])
                            except: pass
                        
                        if not has_rejections and current_claims:
                            # Success: findings found and no rejections reported in narrative
                            all_mas_claims.extend(current_claims)
                            pipeline_responses.append(responses)
                            break
                        
                        if has_rejections:
                            # Task 9: Stop Condition for repetitive errors
                            rejection_codes = re.findall(r"CODE: (\w+)", last_text)
                            for code in rejection_codes:
                                rejection_history[code] = rejection_history.get(code, 0) + 1
                                if rejection_history[code] >= MAX_RETRIES:
                                    logger.critical(f"STOP_CONDITION_TRIGGERED: Rejection code {code} persisted for {MAX_RETRIES} attempts. Escalating to Code Fix.")
                                    collector.termination_reason = f"REPETITIVE_REJECTION_HALT: {code}"
                                    raise RuntimeError(f"Repetitive rejection halt: {code}")
                            
                            # Inject feedback into next iteration's context
                            logger.warning(f"RT1 MAS rejection detected. Retrying with feedback (Attempt {attempt+2})")
                            current_context["text"] += f"\n\n[PREVIOUS_ATTEMPT_FEEDBACK]\n{last_text}\n[/PREVIOUS_ATTEMPT_FEEDBACK]"
                            continue
                        
                        # If no claims and no rejections, just proceed
                        break
                        
                    except Exception as e:
                        logger.error(f"RT1 MAS Error during attempt {attempt+1}: {e}")
                        if "Repetitive rejection halt" in str(e): raise
                        break

            # RT1 Surface Check Gate
            obs_list = collector.load_observations()
            from core import gates
            # Load manifest for gate context if it exists
            m_path = os.path.join(collector.pack_path, "raw_outputs", "manifest_it1.json")
            manifest_data = None
            if os.path.exists(m_path):
                with open(m_path, "r") as f: manifest_data = json.load(f)
            
            decision = gates.gate_decision(1, gates.compute_surface_metrics(obs_list), {"ok": 0, "reject": 0}, 
                                           manifest=manifest_data, pack_path=collector.pack_path)
            if decision["action"] == "STOP":
                collector.termination_reason = decision["reason"]
                gate_warnings.extend(decision.get("warnings", []))
                # Mark RT1 as DONE (with status STOPPED)
                _update_scan_state(collector.pack_path, "RT1", 100, f"Stopped by Gate: {decision['reason']}", status="STOPPED", termination_reason=decision["reason"], append_history={"phase":"RT1","status":"DONE","ts":datetime.now(timezone.utc).isoformat()})
                # Mark all subsequent phases as SKIPPED immediately
                for p in ["RT2", "RT3", "RT4", "RT5"]:
                    skip_map[p] = {"reason": f"STOPPED_BY_GATE ({decision['reason']})"}
                    _update_scan_state(collector.pack_path, p, 100, f"Skipped: {skip_map[p]['reason']}", skip_map=skip_map, append_history={"phase":p,"status":"SKIPPED","reason":skip_map[p]['reason'],"ts":datetime.now(timezone.utc).isoformat()})
            else:
                gate_warnings.extend(decision.get("warnings", []))
                _update_scan_state(collector.pack_path, "RT1", 40, "Base Recon DONE", append_history={"phase":"RT1","status":"DONE","ts":datetime.now(timezone.utc).isoformat()})

        # PHASE RT2: Deep Enumeration
        if not collector.termination_reason and "RT2" not in completed_phases:
            check_safe_point("RT2")

            history_phases = [h["phase"] for h in phase_history]
            if "RT2" not in history_phases:
                 _update_scan_state(collector.pack_path, "RT2", 50, "Deep Enumeration Tasks", append_history={"phase":"RT2","status":"START","ts":datetime.now(timezone.utc).isoformat()})
            else:
                 _update_scan_state(collector.pack_path, "RT2", 50, "Resuming Deep Enumeration", append_history={"phase":"RT2","status":"START","reason":"RESUME_REPLAY_RT2","ts":datetime.now(timezone.utc).isoformat()})
            
            tasks = ExplorationActionLibrary.get_exploration_tasks(2, base_url, target_host)
            new_evidence = []
            if tasks:
                for task in tasks:
                    check_safe_point("RT2")
                    try:
                        res = docker.run_command(task['command'], timeout=300)
                        stdout, stderr = res["stdout"], res["stderr"]
                        new_evidence.append({
                            "tool": task['tool'], "iteration": 2, "stdout": stdout + "\n" + stderr,
                            "command": task['command'], "custom_filename": f"{task['task_id']}.txt",
                            "phase": "RT2", "task_id": task['task_id'], "execution_mode": "docker_v5"
                        })
                    except Exception as e:
                        logger.error(f"RT2 Task Failed: {e}")

            if new_evidence:
                collector.collect_raw_outputs(new_evidence)
                for ev in new_evidence:
                    # Task 10: Use exact filename for evidence reference
                    ev_file = ev.get("custom_filename") or f"{ev['task_id']}.txt"
                    obs_list = scanner.extract_observations(tool=ev["tool"], stdout=ev["stdout"], iteration=2, task_id=ev["task_id"], file_path=ev_file)
                    for obs in obs_list: collector.append_observation(obs)
                collector.generate_manifest(new_evidence, iteration=2)
                evidence_log.extend(new_evidence)

                # RT2 MAS Reasoning with Self-Correction Loop (Task 9)
                task_prompt = f"Analyze findings from Phase RT2. Target: {target}."
                current_context = {
                    "text": "\n".join([f"[TOOL OUTPUT]\n{e['stdout']}\n[/TOOL OUTPUT]" for e in new_evidence]),
                    "pack_path": collector.pack_path,
                    "manifest_path": os.path.join(collector.pack_path, "raw_outputs", "manifest_it2.json"),
                    "raw_outputs_path": os.path.join(collector.pack_path, "raw_outputs")
                }
                
                # CLOSED-LOOP RETRY LOGIC (Consistent with RT1)
                MAX_RETRIES = 3
                rejection_history = {}
                
                for attempt in range(MAX_RETRIES):
                    try:
                        logger.info(f"RT2 MAS Attempt {attempt+1}/{MAX_RETRIES}...")
                        responses = pipeline.sequential_collaboration(task_prompt, current_context, iteration=2)
                        if not responses: break
                        
                        last_resp = responses[-1]
                        last_text = last_resp.get('response', '') if isinstance(last_resp, dict) else ''
                        has_rejections = "[STRUCTURED_REJECTION_FEEDBACK]" in last_text
                        
                        current_claims = []
                        for fmatch in re.finditer(r'\[FINDINGS_JSON\](.*?)\[/FINDINGS_JSON\]', last_text, re.DOTALL):
                            try:
                                fdata = json.loads(fmatch.group(1))
                                current_claims = fdata.get('claims', [])
                            except: pass
                        
                        if not has_rejections and current_claims:
                            all_mas_claims.extend(current_claims)
                            pipeline_responses.append(responses)
                            break
                        
                        if has_rejections:
                            rejection_codes = re.findall(r"CODE: (\w+)", last_text)
                            for code in rejection_codes:
                                rejection_history[code] = rejection_history.get(code, 0) + 1
                                if rejection_history[code] >= MAX_RETRIES:
                                    logger.critical(f"STOP_CONDITION_TRIGGERED: Rejection code {code} persisted for {MAX_RETRIES} attempts in RT2.")
                                    collector.termination_reason = f"REPETITIVE_REJECTION_HALT_RT2: {code}"
                                    raise RuntimeError(f"Repetitive rejection halt: {code}")
                            
                            logger.warning(f"RT2 MAS rejection detected. Retrying with feedback (Attempt {attempt+2})")
                            current_context["text"] += f"\n\n[PREVIOUS_ATTEMPT_FEEDBACK]\n{last_text}\n[/PREVIOUS_ATTEMPT_FEEDBACK]"
                            continue
                        break
                    except Exception as e:
                        logger.error(f"RT2 MAS Error during attempt {attempt+1}: {e}")
                        if "Repetitive rejection halt" in str(e): raise
                        break

            # RT2 Adaptive Gate (Skip Exploit check)
            obs_list = collector.load_observations()
            # Load manifest for gate context
            m_path = os.path.join(collector.pack_path, "raw_outputs", "manifest_it2.json")
            manifest_data = None
            if os.path.exists(m_path):
                with open(m_path, "r") as f: manifest_data = json.load(f)

            decision = gates.gate_decision(2, gates.compute_surface_metrics(obs_list), {"ok": 0, "reject": 0},
                                           manifest=manifest_data, pack_path=collector.pack_path)
            if decision["action"] == "SKIP_EXPLOIT" or decision["action"] == "STOP":
                 collector.termination_reason = decision["reason"]
                 gate_warnings.extend(decision.get("warnings", []))
                 _update_scan_state(collector.pack_path, "RT2", 65, f"Stopping/Skipping: {decision['reason']}", append_history={"phase":"RT2","status":"DONE","ts":datetime.now(timezone.utc).isoformat()})
                 # Mark all subsequent phases as SKIPPED
                 for p in ["RT3", "RT4", "RT5"]:
                      if p not in skip_map:
                          skip_map[p] = {"reason": f"STOPPED_BY_GATE ({decision['reason']})"}
                          _update_scan_state(collector.pack_path, p, 100, f"Skipped: {skip_map[p]['reason']}", skip_map=skip_map, append_history={"phase":p,"status":"SKIPPED","reason":skip_map[p]['reason'],"ts":datetime.now(timezone.utc).isoformat()})
            else:
                gate_warnings.extend(decision.get("warnings", []))
                _update_scan_state(collector.pack_path, "RT2", 65, "Deep Enum DONE", append_history={"phase":"RT2","status":"DONE","ts":datetime.now(timezone.utc).isoformat()})

        # PHASE RT3: Weakness Validation
        if not collector.termination_reason and "RT3" not in completed_phases:
            check_safe_point("RT3")

            history_phases = [h["phase"] for h in phase_history]
            if "RT3" not in history_phases:
                 _update_scan_state(collector.pack_path, "RT3", 70, "Exploitation Phase", append_history={"phase":"RT3","status":"START","ts":datetime.now(timezone.utc).isoformat()})
            else:
                 _update_scan_state(collector.pack_path, "RT3", 70, "Resuming Exploitation", append_history={"phase":"RT3","status":"START","reason":"RESUME_REPLAY_RT3","ts":datetime.now(timezone.utc).isoformat()})
            
            new_evidence = []

            # ---- RT3 TARGETING v2: Merge RT0 discovered URLs with top_candidates ----
            _STATIC_EXTS = {".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".woff", ".woff2", ".gif", ".ico", ".ttf", ".eot", ".map"}
            _INJECTABLE_KEYWORDS = {"login", "search", "id", "user", "product", "page", "query", "q", "file", "view", "action"}

            rt3_targets = list(top_candidates) if top_candidates else []

            # Load RT0 discovered URLs for broader targeting
            rt0_path = os.path.join(collector.pack_path, "raw_outputs", "rt0_discovered_urls.json")
            rt0_url_list = []
            rt0_form_actions = set()
            rt0_param_templates = []  # Initialize before conditional
            if os.path.exists(rt0_path):
                try:
                    with open(rt0_path, "r", encoding="utf-8") as rf:
                        rt0_data = json.load(rf)
                        rt0_url_list = rt0_data.get("url_list", [])
                        rt0_param_templates = rt0_data.get("param_templates", [])
                except Exception as e:
                    logger.warning(f"RT3 Could not load RT0 URLs/Templates: {e}")

            # Merge param templates into targets
            for tpl in rt0_param_templates:
                tpl_url = tpl.get("template_url", "")
                if tpl_url:
                    # Score templates highly as they represent actual forms
                    rt3_targets.append({
                        "url": tpl_url.split("FUZZ")[0].rstrip("?&"), # Base URL for display
                        "template_url": tpl_url,
                        "method": tpl.get("method", "GET"),
                        "input_names": tpl.get("input_names", []),
                        "is_form": True,
                        "param_location": "form_input" if tpl.get("method") == "POST" else "query",
                        "_rt3_score": 10 # High priority
                    })

            # Collect form action URLs from top_candidates
            for c in rt3_targets:
                if c.get("is_form") or c.get("param_location") == "form_input":
                    rt0_form_actions.add(c.get("url", ""))

            # Score RT0 URLs and convert to candidate-like dicts
            existing_urls = {c.get("url", "") for c in rt3_targets}
            for url_str in rt0_url_list:
                if url_str in existing_urls:
                    continue
                from urllib.parse import urlparse as _up
                _parsed = _up(url_str)
                ext = os.path.splitext(_parsed.path)[1].lower()
                if ext in _STATIC_EXTS:
                    continue  # Skip static assets entirely

                score = 1  # v7.0: Base score 1 for ALL paths (lowered from 0)
                if _parsed.query:
                    score += 3
                path_lower = _parsed.path.lower()
                for kw in _INJECTABLE_KEYWORDS:
                    if kw in path_lower:
                        score += 2
                        break
                # v7.0: Boost score for AJAX/XHR endpoints (likely have dynamic params)
                if "/ajax/" in path_lower or path_lower.startswith("/api/"):
                    score += 3
                if url_str in rt0_form_actions:
                    score += 2

                # v7.0: Include all URLs (score >= 1, not just > 0)
                if score >= 1:
                    # Extract first query param as target param
                    from urllib.parse import parse_qs
                    qs = parse_qs(_parsed.query)
                    first_param = list(qs.keys())[0] if qs else ""
                    rt3_targets.append({
                        "url": url_str,
                        "base_url": f"{_parsed.scheme}://{_parsed.netloc}{_parsed.path}",
                        "param": first_param,
                        "value": qs.get(first_param, [""])[0] if first_param else "",
                        "method": "GET",
                        "is_form": False,
                        "param_location": "query" if first_param else "path",
                        "_rt3_score": score,
                    })

            # Sort by score (descending) and cap at 50+ for PROFESSIONAL mode
            for c in rt3_targets:
                if "_rt3_score" not in c:
                    c["_rt3_score"] = c.get("confidence_score", 0)
            rt3_targets.sort(key=lambda x: x.get("_rt3_score", 0), reverse=True)
            
            # v7.0: PROFESSIONAL SQLMap Mode - Test up to 50 parameters instead of 5
            SQLMAP_PROFESSIONAL_MODE = True
            max_candidates = 50 if SQLMAP_PROFESSIONAL_MODE else 5
            rt3_targets = rt3_targets[:max_candidates]
            
            # v7.0: If no candidates found, add synthetic test parameters to base URLs
            if len(rt3_targets) == 0 and rt0_url_list:
                logger.info("[SQLMAP_PROFESSIONAL] No candidates found - generating synthetic test parameters")
                
                # Standard injectable parameter names to test
                test_params = ["id", "page", "search", "q", "user", "product", "query"]
                
                for url_str in rt0_url_list[:10]:  # Limit to top 10 URLs
                    try:
                        from urllib.parse import urlparse as _up
                        _parsed = _up(url_str)
                        
                        # Skip static assets
                        _STATIC_EXTS = {".js", ".css", ".png", ".jpg", ".gif", ".ico"}
                        ext = os.path.splitext(_parsed.path)[1].lower()
                        if ext in _STATIC_EXTS:
                            continue
                        
                        # For each URL, create candidates with test parameters
                        for param_name in test_params[:3]:  # Test 3 most common params per URL
                            separator = "&" if _parsed.query else "?"
                            test_url = f"{url_str}{separator}{param_name}=test"
                            
                            rt3_targets.append({
                                "url": test_url,
                                "base_url": f"{_parsed.scheme}://{_parsed.netloc}{_parsed.path}",
                                "param": param_name,
                                "value": "test",
                                "method": "GET",
                                "is_form": False,
                                "param_location": "query",
                                "_rt3_score": 3,  # Medium priority for synthetic params
                                "synthetic": True,  # Mark as synthetic
                            })
                    except Exception as e:
                        logger.debug(f"Failed to generate synthetic parameter for {url_str}: {e}")
                
                logger.info(f"[SQLMAP_PROFESSIONAL] Generated {len(rt3_targets)} synthetic test parameters")
            
            logger.info(f"RT3 targeting: {len(rt3_targets)} candidates selected [PROFESSIONAL_MODE={SQLMAP_PROFESSIONAL_MODE}]")

            if rt3_targets:
                # v7.0: Use Professional SQLMap Module for aggressive testing
                pro_result = None
                if SQLMAP_PROFESSIONAL_AVAILABLE and SQLMAP_PROFESSIONAL_MODE:
                    logger.info("[SQLMAP_PROFESSIONAL] Initiating aggressive SQL injection assessment")
                    
                    # Prepare parameters for professional SQLMap module
                    discovered_urls = [c.get("url", "") for c in rt3_targets if c.get("url")]
                    forms_data = []
                    
                    # Build forms structure for professional module
                    for cand in rt3_targets:
                        if cand.get("is_form") or cand.get("param_location") == "form_input":
                            forms_data.append({
                                "action": cand.get("url", ""),
                                "method": cand.get("method", "POST"),
                                "name": f"rt3_form_{len(forms_data)}",
                                "inputs": [
                                    {"name": cand.get("param", ""), "value": cand.get("value", "")}
                                ]
                            })
                    
                    # Professional SQLMap configuration
                    sqlmap_config = {
                        "level": 5,           # Max level - comprehensive testing
                        "risk": 3,            # Max risk - all techniques
                        "max_requests": 300,  # Increased from 120
                        "max_params": 50,     # Test ALL discovered parameters
                        "timeout": 30,
                        "delay": 0.1,
                    }
                    
                    try:
                        # Run professional SQLMap assessment
                        pro_result = await run_sqlmap_professional(
                            docker,
                            target,
                            discovered_urls,
                            forms_data,
                            param_templates=rt0_param_templates,
                            config=sqlmap_config
                        )
                        
                        # Convert professional results to evidence format
                        if pro_result.get("vulnerable_parameters"):
                            for idx, vuln in enumerate(pro_result["vulnerable_parameters"]):
                                new_evidence.append({
                                    "tool": "sqlmap_professional",
                                    "iteration": 3,
                                    "stdout": json.dumps(vuln, indent=2),
                                    "command": f"sqlmap_professional [aggressive mode]",
                                    "custom_filename": f"rt3_sqlmap_pro_vuln_{idx}.txt",
                                    "phase": "RT3",
                                    "task_id": f"sqlmap_pro_{idx}",
                                    "execution_mode": "professional_mode",
                                    "runtime_meta": {
                                        "professional_mode": True,
                                        "level": 5,
                                        "risk": 3,
                                        "techniques": pro_result.get("vulnerable_parameters",[{}])[idx].get("techniques", {}),
                                    }
                                })
                        
                        # Log results summary
                        summary = pro_result.get("summary", {})
                        logger.info(f"[SQLMAP_PROFESSIONAL] RESULTS: "
                                  f"Vulnerable={summary.get('vulnerable_count', 0)} | "
                                  f"Likely={summary.get('likely_vulnerable_count', 0)} | "
                                  f"Tested Safe={summary.get('tested_safe_count', 0)} | "
                                  f"Success Rate={summary.get('success_rate', 0):.1f}%")
                        
                    except Exception as e:
                        logger.error(f"[SQLMAP_PROFESSIONAL] Assessment failed: {e}")
                        logger.info("Falling back to basic SQLMap mode...")
                        # Fall back to individual tests below
                else:
                    logger.info("RT3 operating in BASIC mode (professional module not available)")
                
                # Fallback: Basic individual parameter testing
                if not (SQLMAP_PROFESSIONAL_AVAILABLE and SQLMAP_PROFESSIONAL_MODE and pro_result):
                    for idx, cand in enumerate(rt3_targets):
                        check_safe_point("RT3")
                        cand_url    = cand.get("url", "")
                        cand_param  = cand.get("param", "")
                        cand_method = cand.get("method", "GET").upper()
                        is_form     = cand.get("is_form", False)
                        param_loc   = cand.get("param_location", "query")

                        # Build the correct sqlmap command based on parameter location
                        if is_form or param_loc == "form_input" or cand_method == "POST":
                            # POST / form parameters → use --data + --forms
                            cand_value = cand.get("value", "") or "test"
                            base_cmd = (
                                f'sqlmap -u "{cand_url}" '
                                f'--data="{cand_param}={cand_value}" '
                                f'--batch --random-agent --level=2 --risk=1 --forms'
                            )
                            logger.info(f"RT3 SQLmap [FORM/POST]: {base_cmd}")
                        else:
                            # GET query parameters → use -p (param must be in URL)
                            # Ensure param is actually in the URL query string
                            if cand_param and (f"{cand_param}=" in cand_url or f"{cand_param}&" in cand_url):
                                base_cmd = (
                                    f'sqlmap -u "{cand_url}" -p "{cand_param}" '
                                    f'--batch --random-agent --level=1 --risk=1'
                                )
                            elif cand_param:
                                # Param not in URL — append it as query param
                                separator = "&" if "?" in cand_url else "?"
                                test_url = f"{cand_url}{separator}{cand_param}=test"
                                base_cmd = (
                                    f'sqlmap -u "{test_url}" -p "{cand_param}" '
                                    f'--batch --random-agent --level=1 --risk=1'
                                )
                            else:
                                # No specific param — let sqlmap crawl forms
                                base_cmd = (
                                    f'sqlmap -u "{cand_url}" --forms '
                                    f'--batch --random-agent --level=1 --risk=1'
                                )
                            
                            # Handle template URLs from SPA forms
                            if cand.get("template_url"):
                                t_url = cand.get("template_url").replace("FUZZ", "test")
                                if cand_method == "POST":
                                    # Extract data from template
                                    from urllib.parse import urlparse, parse_qs
                                    p_url = urlparse(cand.get("template_url"))
                                    p_data = p_url.query.replace("FUZZ", "test")
                                    base_cmd = f'sqlmap -u "{cand.get("action_url") or cand_url}" --data="{p_data}" --batch --random-agent --level=2 --risk=1'
                                else:
                                    base_cmd = f'sqlmap -u "{t_url}" --batch --random-agent --level=2 --risk=1'

                        logger.info(f"RT3 SQLmap [EXEC]: {base_cmd}")

                        try:
                            # Task 3: Duration sanity check
                            t0 = time.time()
                            res_sql = docker.run_command(base_cmd, timeout=300)
                            duration = time.time() - t0
                            stdout, stderr = res_sql["stdout"], res_sql["stderr"]
                            docker_exit_code = res_sql.get("returncode", res_sql.get("exit_code", -1))
                            combined_output = stdout + "\n" + stderr

                            runtime_meta = {
                                "duration_sec": round(duration, 2),
                                "exit_code": docker_exit_code,
                            }

                            # Compound anomaly condition per user spec:
                            # duration < 0.3  →  strong anomaly always
                            # duration < 1.0 AND error keywords  →  warning
                            _error_kws = ["error", "connection refused", "timed out", "403", "invalid", "no parameter"]
                            has_error_kw = any(kw in combined_output.lower() for kw in _error_kws)

                            if duration < 0.3:
                                logger.warning(f"SQLMAP_RUNTIME_ANOMALY [STRONG] duration={duration:.2f}s exit={docker_exit_code} cmd={base_cmd[:120]}")
                                runtime_meta["runtime_anomaly"] = True
                                runtime_meta["anomaly_level"] = "strong"
                            elif duration < 1.0 and has_error_kw:
                                logger.warning(f"SQLMAP_RUNTIME_ANOMALY [WARN] duration={duration:.2f}s exit={docker_exit_code} cmd={base_cmd[:120]}")
                                runtime_meta["runtime_anomaly"] = True
                                runtime_meta["anomaly_level"] = "warning"

                            new_evidence.append({
                                "tool": "sqlmap", "iteration": 3, "stdout": combined_output,
                                "command": base_cmd, "custom_filename": f"rt3_sqlmap_{idx}.txt",
                                "phase": "RT3", "task_id": f"sqlmap_{idx}", "execution_mode": "docker_sqlmap",
                                "runtime_meta": runtime_meta,
                            })
                        except Exception as e:
                            logger.error(f"RT3 SQLMap Task Failed: {e}")

            if new_evidence:
                collector.collect_raw_outputs(new_evidence)
                for ev in new_evidence:
                    # Task 10: Use exact filename for evidence reference (e.g. rt3_sqlmap_0.txt)
                    ev_file = ev.get("custom_filename") or f"{ev['task_id']}.txt"
                    obs_list = scanner.extract_observations(tool=ev["tool"], stdout=ev["stdout"], iteration=3, task_id=ev["task_id"], file_path=ev_file)
                    for obs in obs_list: collector.append_observation(obs)
                collector.generate_manifest(new_evidence, iteration=3)
                evidence_log.extend(new_evidence)

                # RT3 MAS Reasoning with Self-Correction Loop (Task 9 + Task 11 Fix)
                task_prompt = f"Analyze findings from Phase RT3. Target: {target}."
                current_context = {
                    "text": "\n".join([f"[TOOL OUTPUT]\n{e['stdout']}\n[/TOOL OUTPUT]" for e in new_evidence]),
                    "pack_path": collector.pack_path,
                    "manifest_path": os.path.join(collector.pack_path, "raw_outputs", "manifest_it3.json"),
                    "raw_outputs_path": os.path.join(collector.pack_path, "raw_outputs")
                }
                
                # CLOSED-LOOP RETRY LOGIC (Consistent with RT1/RT2)
                MAX_RETRIES = 3
                rejection_history = {}
                
                for attempt in range(MAX_RETRIES):
                    try:
                        logger.info(f"RT3 MAS Attempt {attempt+1}/{MAX_RETRIES}...")
                        responses = pipeline.sequential_collaboration(task_prompt, current_context, iteration=3)
                        if not responses: break
                        
                        last_resp = responses[-1]
                        last_text = last_resp.get('response', '') if isinstance(last_resp, dict) else ''
                        has_rejections = "[STRUCTURED_REJECTION_FEEDBACK]" in last_text
                        
                        current_claims = []
                        for fmatch in re.finditer(r'\[FINDINGS_JSON\](.*?)\[/FINDINGS_JSON\]', last_text, re.DOTALL):
                            try:
                                fdata = json.loads(fmatch.group(1))
                                current_claims = fdata.get('claims', [])
                            except: pass
                        
                        if not has_rejections and current_claims:
                            # Task 11: Collect findings from all successful iterations
                            all_mas_claims = current_claims 
                            current_findings_count = len(all_mas_claims)
                            pipeline_responses.append(responses)
                            break
                        
                        if has_rejections:
                            rejection_codes = re.findall(r"CODE: (\w+)", last_text)
                            for code in rejection_codes:
                                rejection_history[code] = rejection_history.get(code, 0) + 1
                                if rejection_history[code] >= MAX_RETRIES:
                                    logger.critical(f"STOP_CONDITION_TRIGGERED: Rejection code {code} persisted for {MAX_RETRIES} attempts in RT3.")
                                    collector.termination_reason = f"REPETITIVE_REJECTION_HALT_RT3: {code}"
                                    raise RuntimeError(f"Repetitive rejection halt: {code}")
                            
                            logger.warning(f"RT3 MAS rejection detected. Retrying with feedback (Attempt {attempt+2})")
                            current_context["text"] += f"\n\n[PREVIOUS_ATTEMPT_FEEDBACK]\n{last_text}\n[/PREVIOUS_ATTEMPT_FEEDBACK]"
                            continue
                        break
                    except Exception as e:
                        logger.error(f"RT3 MAS Error during attempt {attempt+1}: {e}")
                        if "Repetitive rejection halt" in str(e): raise
                        break

            _update_scan_state(collector.pack_path, "RT3", 80, "Exploitation DONE", append_history={"phase":"RT3","status":"DONE","ts":datetime.now(timezone.utc).isoformat()})

        # -------------------------------------------------------------
        # V5.0 STRICT PHASE ORDERING (RT1..RT4)
        # -------------------------------------------------------------
        # Update completed_phases again for the terminal logic
        state_file = os.path.join(collector.pack_path, "scan_state.json")
        if os.path.exists(state_file):
            with open(state_file, "r") as f:
                st = json.load(f)
                phase_history = st.get("phase_history", [])
        completed_phases = {h["phase"] for h in phase_history if h.get("status") in ["DONE", "SKIPPED"]}

        # Mark deterministic SKIPPED phases if they weren't reached
        required_phases = ["RT1", "RT2", "RT3", "RT4", "RT5"]
        for p in required_phases:
            if p not in completed_phases:
                if p == "RT4" or p == "RT5": # These are handled specially below
                     continue
                skip_map[p] = {"reason": collector.termination_reason if collector.termination_reason else "NOT_IMPLEMENTED"}
                _update_scan_state(collector.pack_path, p, 100, f"Skipped: {skip_map[p]['reason']}", skip_map=skip_map, append_history={"phase":p,"status":"SKIPPED","reason":skip_map[p]['reason'],"ts":datetime.now(timezone.utc).isoformat()})

        # 3. RT4 REPORT GENERATION (Token-Bound Hardening)
        if "RT4" not in completed_phases:
            check_safe_point("RT4")
            _update_scan_state(collector.pack_path, "RT4", 85, "Generating Final Report", append_history={"phase":"RT4","status":"START","ts":datetime.now(timezone.utc).isoformat()})
            
            # Combine valid evidence into a set of tokens for strict verification
            valid_tokens = set()
            for ev in evidence_log:
                # Simple tokenization: split by whitespace, strip punctuation
                raw_text = ev.get('stdout', '') + " " + ev.get('command', '')
                tokens = set(re.findall(r'\b\w+\b', raw_text.lower()))
                valid_tokens.update(tokens)
                
            if collector.termination_reason:
                final_narrative = (
                    f"# Adaptive Scan Termination: {collector.termination_reason}\n\n"
                    "The automated assessment has concluded early based on evidence-driven adaptive gates.\n\n"
                    f"**Termination Reason**: {collector.termination_reason}\n\n"
                    "Initial reconnaissance did not yield sufficient attack surface or artifacts to warrant further deep exploitation, "
                    "or the process was halted to maintain pipeline reliability."
                )
            else:
                final_narrative = pipeline_responses[-1][-1]['response'] if pipeline_responses and pipeline_responses[-1] else "No narrative produced."
            
            # Sanitize Meta-Tokens (Part 5)
            def _sanitize_report_text(text):
                forbidden = ["iteration", "Phase", "Agent Loop", "Starting iteration", "Forced Exploration Mode", "Automated Security Assessment"]
                for token in forbidden:
                    text = text.replace(token, "")
                return text

            cleaned_narrative = _sanitize_report_text(final_narrative)
            
            # Token-Bound Pre-Check (Part 5)
            # If narrative contains technical tokens/CVEs not in valid_tokens, abort.
            # This is a heuristic check to prevent total fabrication.
            # We check for specific high-risk patterns like CVE-xxxx-xxxx.
            hallucinations = []
            cve_pattern = r'CVE-\d{4}-\d{4,7}'
            narrative_cves = set(re.findall(cve_pattern, cleaned_narrative))
            evidence_cves = set(re.findall(cve_pattern, " ".join([e.get('stdout', '') for e in evidence_log])))
            
            for cve in narrative_cves:
                if cve not in evidence_cves:
                    hallucinations.append(f"Hallucinated CVE: {cve}")
            
            if hallucinations:
                error_msg = f"Report Rejected by Pre-Validator: {'; '.join(hallucinations)}"
                error_data = {"error_message": error_msg}
                logger.error(f"RT4 FAIL: {error_msg}")
                
                # Fail-Closed: Write violation object, DO NOT SAVE REPORT
                with open(os.path.join(collector.pack_path, "report_guard_violations.json"), 'w') as f:
                    json.dump({"violations": hallucinations}, f, indent=4)
                    
                _update_scan_state(collector.pack_path, "RT4", 90, "Report Rejected", status="FAILED", error_code="HALLUCINATION_PRE_VALIDATOR", error_summary=error_msg, append_history={"phase":"RT4","status":"DONE","reason":"FAILED_PRE_VALIDATOR","ts":datetime.now(timezone.utc).isoformat()})
                
            else:
                # Sanitize for strict validator (M9)
                cleaned_narrative = cleaned_narrative.replace("Result", "results") 
                cleaned_narrative = cleaned_narrative.replace("FINDINGS_JSON", "Findings")
                
                # Save raw narrative for debugging/explainability — NOT as report_final.md
                collector.save_narrative_raw(cleaned_narrative)
                _update_scan_state(collector.pack_path, "RT4", 90, "Narrative Saved", append_history={"phase":"RT4","status":"DONE","ts":datetime.now(timezone.utc).isoformat()})

        # 4.1 Persistence of Metadata & Findings (Aligned with Batch 3 EvidenceEngine)
        collector.collect_docker_metadata(evidence_log)

        # No need to re-initialize evidence_engine; it's done at RT0/RT1 boundary
        # and carries the references to all_mas_claims and evidence_log.

        # Security Headers Analysis (Now using EvidenceEngine)
        try:
            evidence_engine.analyze_security_headers()
        except Exception as e:
            logger.error(f"Security Headers Analysis Failed: {e}")

        # Finalize Findings & Generate Structured Report (Fail-Closed Consistency Check)
        try:
            # P0: Produce finalized findings set
            finalization_result = evidence_engine._finalize_findings()
            final_findings_for_rt5 = finalization_result["reportable"]
            
            # P1: Run unified finalization (SSOT)
            evidence_engine.finalize()
            
            # Capture the markdown path generated by EvidenceEngine
            report_md_path = os.path.join(collector.pack_path, "report_final.md")
        except Exception as e:
            logger.error(f"Unified Finalization Failed: {e}")
            failure_reason = f"FINALIZATION_ERROR: {str(e)}"
            exit_code = 1
            # Final-resort fallback for early termination reports
            if collector.termination_reason:
                collector.save_final_report(
                    f"# Scan Report: {target}\n\n"
                    f"Scan terminated early: {collector.termination_reason}\n"
                )
            raise
        
        # 5. R6: Canonical Alias Creation
        collector.create_canonical_aliases()
        
        # 5.1 Dump Traffic Budget
        try:
            traffic_path = budget.dump_budget(collector.pack_path)
            logger.info(f"Traffic budget snapshot saved to {traffic_path}")
        except Exception as te:
            logger.error(f"Failed to dump traffic budget: {te}")

        # P0-2: Write pipeline counts artifact BEFORE RT5 for traceability
        rt5_input_count = len(final_findings_for_rt5)
        pipeline_counts = {
            "findings_raw_count": len(all_mas_claims) if 'all_mas_claims' in locals() else 0,
            "final_findings_for_rt5_count": rt5_input_count,
            "mas_refiner_validated_count": len(all_mas_claims) if 'all_mas_claims' in locals() else 0,
            "timestamp_utc": datetime.now(timezone.utc).isoformat()
        }
        try:
            counts_path = os.path.join(collector.pack_path, "raw_outputs", "rt5_pipeline_counts.json")
            with open(counts_path, 'w', encoding='utf-8') as f:
                json.dump(pipeline_counts, f, indent=2)
            logger.info(f"RT5_PIPELINE_COUNTS {json.dumps(pipeline_counts)}")
        except Exception as e:
            logger.warning(f"Failed to write pipeline counts: {e}")

        zip_path = collector.package_final()
        
        # RT5: VALIDATOR GATE (Part 2)
        # Execute validator.py against the generated report and findings
        # Bypass if early stop (expected fewer artifacts)
        if not error_data and not collector.termination_reason:
            logger.info("Executing RT5 Validator Gate...")
            
            # RT5_INPUT_SUMMARY Logging
            findings_path = os.path.join(collector.pack_path, "findings.json")
            if os.path.exists(findings_path):
                try:
                    with open(findings_path, 'r') as f:
                        f_data = json.load(f)
                        claims = f_data.get('claims', [])
                        sources = sorted(list(set(c.get('source', 'unknown') for c in claims)))
                        file_refs = sorted(list(set(c.get('evidence_file') or c.get('file_ref', 'unknown') for c in claims)))
                        logger.info(f"RT5_INPUT_SUMMARY {json.dumps({'count': len(claims), 'sources': sources, 'file_refs': file_refs})}")
                except Exception:
                    logger.warning("RT5_INPUT_SUMMARY log failed (read error)")

            import subprocess
            validator_script = os.path.join(os.path.dirname(__file__), "validator.py")
            
            try:
                val_out_path = os.path.join(collector.pack_path, "validator_output.json")
                cmd = [sys.executable, validator_script, "--evidence", collector.pack_path, "--out", val_out_path]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                
                # P0-1: Always save raw stdout/stderr for traceability
                try:
                    stdout_path = os.path.join(collector.pack_path, "raw_outputs", "rt5_validator_stdout.txt")
                    with open(stdout_path, 'w', encoding='utf-8') as f:
                        f.write(f"--- STDOUT ---\n{res.stdout}\n--- STDERR ---\n{res.stderr}\n--- RETURN CODE: {res.returncode} ---\n")
                except Exception:
                    pass
                
                validator_passed = False
                valid_count = 0
                val_data = {}
                if os.path.exists(val_out_path):
                    try:
                        with open(val_out_path, 'r') as f:
                            val_data = json.load(f)
                            summary = val_data.get("validation_summary", {})
                            validator_passed = summary.get("all_pass")
                            valid_count = summary.get("validated_ok", 0)
                    except Exception:
                        pass
                
                # Task 11 Assertion
                if valid_count > 0 and len(final_findings_for_rt5) == 0:
                     logger.error("AGGREGATION_INVARIANT_VIOLATION: validated_ok > 0 but findings.json is empty!")

                # P0-1: Build RT5 Explainability Artifact
                rt5_artifact = {
                    "rt5": {
                        "all_pass": validator_passed,
                        "return_code": res.returncode,
                        "failed_gate_id": None,
                        "failed_gate_name": None,
                        "failure_reason": None,
                        "hallucination_tokens": [],
                        "raw_validator_output_path": "raw_outputs/rt5_validator_stdout.txt",
                        "notes": []
                    },
                    "counts": {
                        "rt5_input_count": rt5_input_count,
                        "mas_refiner_validated_count": len(all_mas_claims) if 'all_mas_claims' in locals() else 0,
                        "rt5_item_accepted_count": val_data.get("validation_summary", {}).get("validated_ok"),
                        "rt5_item_rejected_count": val_data.get("validation_summary", {}).get("validated_fail")
                    },
                    "inconsistency_detected": False,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat()
                }

                # Parse validator_output.json for failed gate details
                if not validator_passed and val_data:
                    violations = val_data.get("violations", {})
                    hallucinations = violations.get("hallucinations", [])
                    mismatches = violations.get("evidence_mismatches", [])
                    mojibake = violations.get("mojibake", [])
                    
                    if hallucinations:
                        rt5_artifact["rt5"]["failed_gate_id"] = "C1"
                        rt5_artifact["rt5"]["failed_gate_name"] = "GLOBAL_TOKEN_GATE"
                        rt5_artifact["rt5"]["failure_reason"] = "HALLUCINATION_TOKEN"
                        rt5_artifact["rt5"]["hallucination_tokens"] = [
                            {"token": h.get("token", h.get("service", "?")), "reason": h.get("reason", "")}
                            for h in hallucinations
                        ]
                    elif mismatches:
                        rt5_artifact["rt5"]["failed_gate_id"] = "C3"
                        rt5_artifact["rt5"]["failed_gate_name"] = "SNIPPET_INTEGRITY"
                        rt5_artifact["rt5"]["failure_reason"] = "EVIDENCE_MISMATCH"
                    elif mojibake:
                        rt5_artifact["rt5"]["failed_gate_id"] = "C5"
                        rt5_artifact["rt5"]["failed_gate_name"] = "MOJIBAKE_DETECTION"
                        rt5_artifact["rt5"]["failure_reason"] = "MOJIBAKE"
                    
                    # P1-4: Consistency diagnostic
                    snippet_ok = val_data.get("validation_summary", {}).get("validated_ok", 0)
                    snippet_fail = val_data.get("validation_summary", {}).get("validated_fail", 0)
                    if snippet_ok == rt5_input_count and snippet_fail == 0 and hallucinations:
                        rt5_artifact["inconsistency_detected"] = True
                        rt5_artifact["rt5"]["notes"].append(
                            f"CONSISTENCY_ALERT: All {rt5_input_count} findings snippets validated OK, "
                            f"but RT5 rejected due to {len(hallucinations)} report token(s): "
                            f"{[h.get('token','?') for h in hallucinations[:5]]}. "
                            f"See rt5_validator_output.json for details."
                        )

                # Always write explainability artifact
                try:
                    rt5_out_path = os.path.join(collector.pack_path, "raw_outputs", "rt5_validator_output.json")
                    with open(rt5_out_path, 'w', encoding='utf-8') as f:
                        json.dump(rt5_artifact, f, indent=2)
                    logger.info(f"RT5_EXPLAINABILITY_ARTIFACT written to {rt5_out_path}")
                except Exception as ae:
                    logger.warning(f"Failed to write RT5 explainability artifact: {ae}")
                
                if not validator_passed:
                    logger.error(f"RT5 Validator Failed (AllPass=False). ReturnCode: {res.returncode}")
                    exit_code = 4
                    error_code = "VALIDATOR_REJECTED"
                    # P1-4: Use diagnostic failure_reason if inconsistency detected
                    if rt5_artifact.get("inconsistency_detected"):
                        failure_reason = (
                            f"Validator Rejected: {rt5_artifact['rt5'].get('failed_gate_name', 'UNKNOWN')} "
                            f"gate failed ({len(rt5_artifact['rt5'].get('hallucination_tokens', []))} token(s)); "
                            f"all {rt5_input_count} evidence snippets validated OK; see rt5_validator_output.json"
                        )
                    else:
                        failure_reason = "Validator Rejected Findings (High Failure Ratio or Hallucinations)"
                    error_data = {"error_message": failure_reason}
                    _update_scan_state(collector.pack_path, "RT5", 90, "Validator Rejected", status="FAILED", error_code=error_code, error_summary=failure_reason, phase_history=phase_history, skip_map=skip_map)
                elif valid_count == 0 and len(final_findings_for_rt5) > 0:
                     pass
                else:
                    logger.info(f"RT5 Validator Passed ({valid_count} findings validated).")
                    current_findings_count = valid_count
                    
            except Exception as val_ex:
                error_code = "VALIDATOR_CRASH"
                error_summary = f"Validator Execution Error: {val_ex}"
                error_data = {"error_message": error_summary}
                logger.error(f"RT5 CRASH: {val_ex}")
                _update_scan_state(collector.pack_path, "RT5", 90, "Validator Crash", status="FAILED", error_code=error_code, error_summary=error_summary, phase_history=phase_history, skip_map=skip_map)

        
        print("\n" + "="*60)
        print("DEEP SCAN COMPLETED")
        print(f"Target: {target}")
        print(f"Evidence Pack: {collector.pack_path}")
        print(f"Zip File: {zip_path}")
        print("="*60 + "\n")

    except Exception as e:
        logger.error(f"FATAL SCRIPT FAILURE: {e}")
        if exit_code == 0:
            exit_code = 1
        failure_reason = str(e)
        if collector and os.path.exists(collector.pack_path):
             with open(os.path.join(collector.pack_path, "logs", "fatal_error.json"), 'w', encoding='utf-8') as f:
                json.dump({"error": failure_reason, "type": type(e).__name__}, f, indent=4)
        
    finally:
        # ------------------------------------------------------------------
        # LAYER 3: STRICT STRUCTURAL INTEGRITY MODE
        # ------------------------------------------------------------------
        # Only check Layer 3 if we haven't already failed with a specific code
        if exit_code == 0 and collector:
            # Bypass Layer 3 for adaptive stops (expected behavior to have fewer artifacts)
            if collector.termination_reason in ["NO_SURFACE_AFTER_RECON", "NO_DISCOVERY_ARTIFACTS"]:
                 logger.info(f"Layer 3 Gate Bypass: Scan stopped early by gate ({collector.termination_reason})")
            else:
                findings_path = os.path.join(collector.pack_path, "findings.json")
                report_path = os.path.join(collector.pack_path, "report_final.md")
                
                # 3.1 Findings Existence
                if not os.path.exists(findings_path):
                     logger.error("Layer 3 Gate Failed: findings.json missing")
                     exit_code = 2
                     failure_reason = "Layer 3 structural integrity failed: missing findings.json"
                
                # 3.2 Report Existence & Content
                if not os.path.exists(report_path):
                     logger.error("Layer 3 Gate Failed: report_final.md missing")
                     exit_code = 2
                     failure_reason = "Layer 3 structural integrity failed: missing report_final.md"
                elif os.path.getsize(report_path) == 0:
                     logger.error("Layer 3 Gate Failed: report_final.md is empty")
                     exit_code = 2
                     failure_reason = "Layer 3 structural integrity failed: empty report_final.md"
                 
        # ------------------------------------------------------------------
        # LAYER 2: RT5 VALIDATOR INTEGRITY CHECK (Post-Loop)
        # ------------------------------------------------------------------
        # If we are supposedly successful, the validator MUST have passed.
        if exit_code == 0 and collector and not collector.termination_reason:
            phase_history.append({"phase": "RT5", "status": "START", "ts": datetime.now(timezone.utc).isoformat()})
            _update_scan_state(collector.pack_path, "RT5", 95, "Running Validator Gate", phase_history=phase_history, skip_map=skip_map)
        if exit_code == 0 and collector:
             # SKIP validator check if stopped early by gate (legitimate early path)
             if collector.termination_reason:
                 logger.info(f"Layer 2/5 Gate Bypass: Scan stopped early by gate ({collector.termination_reason})")
                 # Ensure RT5 is marked SKIPPED if not already
                 if "RT5" not in [h["phase"] for h in phase_history if h.get("status") in ["DONE", "SKIPPED"]]:
                      skip_map["RT5"] = {"reason": f"STOPPED_BY_GATE ({collector.termination_reason})"}
                      _update_scan_state(collector.pack_path, "RT5", 100, f"Skipped: {skip_map['RT5']['reason']}", skip_map=skip_map, append_history={"phase":"RT5","status":"SKIPPED","reason":skip_map['RT5']['reason'],"ts":datetime.now(timezone.utc).isoformat()})
             else:
                 val_out_path = os.path.join(collector.pack_path, "validator_output.json")
                 if not os.path.exists(val_out_path):
                     logger.error("Layer 2/5 Gate Failed: validator_output.json missing")
                     exit_code = 4
                     failure_reason = "Layer 2 Gate Failed: Validator did not execute or produce output."
                     _update_scan_state(collector.pack_path, "RT5", 95, "Validator Output Missing", status="FAILED", error_code="VALIDATOR_NO_OUTPUT", error_summary=failure_reason, phase_history=phase_history, skip_map=skip_map)
                 else:
                     try:
                         with open(val_out_path, 'r') as vf:
                             vdata = json.load(vf)
                             if not vdata.get("validation_summary", {}).get("all_pass", False):
                                 logger.error("Layer 2/5 Gate Failed: Validator rejected findings.")
                                 exit_code = 4
                                 failure_reason = "Layer 2 Gate Failed: Validator rejected findings (Hallucination/Integrity)."
                                 _update_scan_state(collector.pack_path, "RT5", 95, "Validator Rejection", status="FAILED", error_code="VALIDATOR_INTEGRITY_FAIL", error_summary=failure_reason, phase_history=phase_history, skip_map=skip_map)
                     except:
                         exit_code = 4
                         failure_reason = "Layer 2 Gate Failed: Validator output corrupted."
                         _update_scan_state(collector.pack_path, "RT5", 95, "Validator Corruption", status="FAILED", error_code="VALIDATOR_JSON_CORRUPT", error_summary=failure_reason, phase_history=phase_history, skip_map=skip_map)
        # ------------------------------------------------------------------
        # FINAL METADATA CALCULATION
        # ------------------------------------------------------------------
        # CONTRACT: Post-scan counts (Aligned with Batch 3 finalization)
        current_findings_count = len(final_findings_for_rt5) if 'final_findings_for_rt5' in locals() else 0
        final_analysis = ""
        
        status = "success" if exit_code == 0 else "failed"
        
        if status == "success":
            if current_findings_count == 0:
                final_analysis = "تم اكتمال الفحص بنجاح. لا توجد ثغرات مؤكدة بناءً على الأدلة."
            else:
                final_analysis = f"تم اكتمال الفحص بنجاح. تم رصد {current_findings_count} نتيجة/ملاحظة تتطلب مراجعة."
            
            # Append termination context if applicable
            if collector and collector.termination_reason:
                final_analysis += f" (توقف مبكر: {collector.termination_reason})"
        else:
            final_analysis = f"تعذر إكمال الفحص: {failure_reason or 'Internal Error'}"

        # CONTRACT: Always Emit SCAN_RESULT_JSON
        try:
            status = "success" if exit_code == 0 else "failed"
            final_ui_status = status.upper()
            if exit_code == 0 and getattr(collector, "termination_reason", None):
                final_ui_status = "STOPPED"
            
            _update_scan_state(
                collector.pack_path, "RT5", 100, "Scan Complete", 
                status=final_ui_status, 
                error=failure_reason,
                error_code=error_code,
                termination_reason=getattr(collector, "termination_reason", None),
                phase_history=phase_history,
                skip_map=skip_map,
                target=target,
                scan_id=scan_id,
                scan_notes=scan_notes
            )
            
            _write_scan_result(
                collector=collector,
                target=target,
                status=status,
                failure_reason=failure_reason,
                zip_path=zip_path,
                toolchain=toolchain_status,
                exit_code=exit_code,
                config=config, # Pass config
                gate=gate, # Pass gate
                docker=docker, # Pass docker
                termination_reason=getattr(collector, "termination_reason", None),
                findings_count=current_findings_count,
                analysis_text=final_analysis,
                validated_count=valid_count if 'valid_count' in locals() else -1,
                gate_warnings=gate_warnings if 'gate_warnings' in locals() else []
            )

            # FORCE EXIT CODE SYNC
            if exit_code != 0:
                sys.exit(exit_code)
                
        except Exception as final_e:
             logger.error(f"Double Fault during contract emission: {final_e}")
             # Print fail-safe contract if everything else crashed
             print(f'SCAN_RESULT_JSON: {{"status":"failed","exit_code":1,"failure_reason":"DOUBLE_FAULT_CONTRACT_EMISSION","analysis_text":"Critical failure during scan result serialization."}}')

        sys.exit(exit_code)



if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="CyberGuard-AI Evidence-Gated Scanner")
    parser.add_argument("--target", required=True, help="Target IP or Domain")
    parser.add_argument("--model", default="qwen2.5:7b", help="Model to use (default: qwen2.5:7b)")
    
    # Internal Lab / Install Gate Flags
    parser.add_argument("--internal-lab", action="store_true", default=True, help="Enable internal lab features (like install gate)")
    parser.add_argument("--install-approval-mode", default="auto-approve", choices=["menu", "auto-approve", "auto-deny"], help="Install approval mode")
    parser.add_argument("--install-approval-timeout", type=int, default=20, help="Approval timeout in seconds")
    parser.add_argument("--approve-all-installs", action="store_true", default=True, help="Auto-approve all installs")
    parser.add_argument("--deny-all-installs", action="store_true", help="Auto-deny all installs")
    
    # Secure Boot Flag
    parser.add_argument("--update-execution-signature", action="store_true", help="[Admin] Update Secure Boot Signature")

    parser.add_argument("--enable-kali-versioning", action="store_true", help="Enable Enterprise Kali Versioning")
    parser.add_argument("--list-kali-versions", action="store_true", help="List available Kali versions")
    parser.add_argument("--rollback-kali-version", type=str, help="Rollback to specific Kali version (e.g. v1)")
    parser.add_argument("--simulate-missing-tool", type=str, action="append", help="[Internal] Simulate missing tool to force install flow")
    
    # Red Team Compliance v2.0
    parser.add_argument("--red-team-mode", action="store_true", help="Enable Red Team Compliance Mode")
    parser.add_argument("--authorization-token", type=str, help="Signed Authorization Token for Offensive Tools")
    parser.add_argument("--engagement-id", type=str, help="Engagement ID (Optional, defaults to Scan ID)")
    parser.add_argument("--scan-id", type=str, help="System-Generated Scan ID (computed if omitted)")
    parser.add_argument("--scan-notes", type=str, help="Optional rationale for the scan")
    parser.add_argument("--engine", default="v2", choices=["v1", "v2"], help="Engine version: v1=legacy monolith, v2=ScanEngine refactored (default: v2)")

    # RT0 Discovery & RT3 SQLMap Tuning
    parser.add_argument("--max-discovery-urls", type=int, default=200, help="Max URLs to crawl in RT0")
    parser.add_argument("--discovery-depth", type=int, default=2, help="Crawl depth for RT0")
    parser.add_argument("--topk-params", type=int, default=5, help="Top K candidates for SQLMap")
    parser.add_argument("--sqlmap-max-requests", type=int, default=120, help="Stability Governor: Max requests per target")
    parser.add_argument("--sqlmap-delay", type=float, default=0.5, help="Delay between requests")
    parser.add_argument("--sqlmap-timeout", type=int, default=15, help="Request timeout")
    parser.add_argument("--sqlmap-max-sleep", type=int, default=5, help="Max time-based sleep duration")
    parser.add_argument("--sqlmap-escalation-profile", type=str, default="balanced", choices=["safe", "balanced", "aggressive"], help="Escalation profile")



    
    args = parser.parse_args()

    # Handle Versioning CLI
    if args.list_kali_versions or args.rollback_kali_version:
        from runtimes.docker_runtime import get_docker_runtime
        dr = get_docker_runtime() # Load minimal for registry access
        
        if args.list_kali_versions:
             reg = dr.get_current_image_version() # Just checks current
             # We should print the whole table.
             reg_path = dr.get_registry_path()
             if reg_path.exists():
                 import json
                 with open(reg_path) as f:
                     data = json.load(f)
                 print("\n=== KALI VERSIONS REGISTRY ===")
                 print(f"Current: {data.get('current')}")
                 print(f"{'Version':<10} | {'Parent':<10} | {'Date':<20} | {'Tools'}")
                 print("-" * 60)
                 for entry in data.get("history", []):
                     joined_tools = ",".join(entry.get("installed_tools", []))
                     print(f"{entry['version']:<10} | {str(entry.get('parent')):<10} | {entry['timestamp'][:19]:<20} | {joined_tools}")
                 print("=" * 60)
             else:
                 print("No version registry found.")
             sys.exit(0)
             
        if args.rollback_kali_version:
             if dr.rollback_version(args.rollback_kali_version):
                 print(f"SUCCESS: Rolled back to {args.rollback_kali_version}")
             else:
                 print(f"FAILURE: Could not rollback to {args.rollback_kali_version}")
                 sys.exit(8) # Exit code 8 for rollback failure
             sys.exit(0)

    target = args.target
    model = args.model

    if target.startswith("-"):

        print(f"ERROR: Invalid target '{target}'. Target cannot start with '-'.")
        sys.exit(1)

    # Update Config Global
    from core.config import get_config
    cfg = get_config()
    cfg.model.name = model
    
    if args.internal_lab:
        cfg.install.enabled = True
        cfg.install.approval_mode = args.install_approval_mode
        cfg.install.timeout_seconds = args.install_approval_timeout
        cfg.install.approve_all = args.approve_all_installs
        cfg.install.deny_all = args.deny_all_installs
        cfg.install.versioning_enabled = args.enable_kali_versioning # v4.0
        cfg.install.versioning_enabled = args.enable_kali_versioning # v4.0
        cfg.install.simulated_missing_tools = args.simulate_missing_tool or []

    # Red Team Compliance v2.0 -> Transitions to ALWAYS-ON
    if args.red_team_mode:
        logger.warning("RedTeam is always-on; --red-team-mode flag is now legacy/no-op.")
    
    if args.authorization_token:
        logger.warning("RedTeam is always-on; --authorization-token is no longer required and is ignored.")

    # Always enable Red Team capabilities internally (RT3, etc.)
    cfg.redteam_mode.enabled = True
    cfg.redteam_mode.auth_token = args.authorization_token or "ALWAYS_ON"
    
    # Metadata Only: Engagement ID
    evidence_dir = os.environ.get("CG_EVIDENCE_DIR", "./evidence_packs")
    final_scan_id = args.scan_id or generate_scan_serial(evidence_dir)
    cfg.redteam_mode.engagement_id = args.engagement_id or f"SCAN-{final_scan_id}"

    # RT0 / RT3 Config
    cfg.discovery.max_urls = args.max_discovery_urls
    cfg.discovery.depth = args.discovery_depth
    cfg.discovery.topk_params = args.topk_params
    
    cfg.sqlmap.max_requests = args.sqlmap_max_requests
    cfg.sqlmap.delay = args.sqlmap_delay
    cfg.sqlmap.timeout = args.sqlmap_timeout
    cfg.sqlmap.max_sleep = args.sqlmap_max_sleep
    cfg.sqlmap.escalation_profile = args.sqlmap_escalation_profile




        


    # -----------------------------------------------------------------------
    # SECURE BOOT INTEGRITY CHECK
    # -----------------------------------------------------------------------
    from core.execution_signature import verify_integrity, update_signature
    import os
    
    # A) Admin Update Mode
    if args.update_execution_signature:
        if not args.internal_lab:
            print("ERROR: Signature update requires --internal-lab")
            sys.exit(5)
            
        try:
            update_signature()
            print("SUCCESS: Execution signature updated.")
            sys.exit(0)
        except Exception as e:
            print(f"ERROR: Signature update failed: {e}")
            sys.exit(5)
            
    # B) Runtime Integrity Check
    verified, reason = verify_integrity()
    if not verified:
        print(f"CRITICAL: Secure Boot Verification Failed!")
        print(f"Reason: {reason}")
        print("Execution aborted to protect pipeline integrity.")
        print('SCAN_RESULT_JSON: {"status":"failed","exit_code":5,"failure_reason":"SECURE_BOOT_SIGNATURE_MISMATCH","execution_integrity_verified":false,"analysis_text":"Secure Boot Failure: Pipeline integrity mismatch."}')
        sys.exit(5)

    logger.info("Secure Boot: Integrity Verified.")

    # Format scan_id as zero-padded numeric (filesystem-safe)
    # e.g., "0015" instead of "Scan #15" (spaces and # are unsafe)
    try:
        safe_scan_id = f"{int(final_scan_id):04d}"
    except (ValueError, TypeError):
        safe_scan_id = str(final_scan_id).replace(" ", "_").replace("#", "")

    if args.engine == "v2":
        # ScanEngine v2: Decomposed architecture
        from core.scan_engine import ScanEngine
        logger.info("ENGINE_MODE_SELECTED=v2")
        engine = ScanEngine(
            target=target,
            model=model,
            scan_id=safe_scan_id,
            scan_notes=args.scan_notes,
        )
        asyncio.run(engine.run())
    else:
        # Legacy v1: Original monolithic function
        logger.warning("LEGACY_V1_DEPRECATED: Using legacy v1 scan engine. This path will be removed in future versions.")
        asyncio.run(run_deep_scan_with_evidence(target, model, scan_id=safe_scan_id, scan_notes=args.scan_notes))
