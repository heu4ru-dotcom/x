"""
EvidenceEngine — Single Source of Truth for evidence artifacts in CyberGuard-AI.

Manages the full evidence lifecycle:
  - Raw output collection and manifest generation
  - Observation extraction from tool outputs
  - MAS reasoning pipeline with closed-loop retry
  - Findings aggregation (SSOT for findings.json)
  - Security headers analysis integration
  - RT5 validator subprocess execution
  - Canonical alias creation and packaging
  - Attack Surface Graph auto-population from observations

No other module should write findings.json or call collector.generate_findings_json()
directly — all writes go through EvidenceEngine.
"""

import asyncio
import json
import logging
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from core.execution_context import ExecutionContext
    from core.scan_telemetry import ScanTelemetry

logger = logging.getLogger(__name__)


class EvidenceEngine:
    """
    The authoritative evidence manager.

    Usage:
        engine = EvidenceEngine(ctx)
        engine.ingest_evidence(evidence_list, iteration=1)
        claims = await engine.run_mas_reasoning(phase="RT1", evidence=..., iteration=1)
        engine.finalize()
        rt5_result = engine.run_validator()
    """

    def __init__(self, ctx: "ExecutionContext"):
        self._ctx = ctx
        self._collector = ctx.collector
        self._telemetry: "ScanTelemetry" = ctx.telemetry
        self._graph = getattr(ctx, "attack_graph", None)

    # -- evidence ingestion -------------------------------------------

    def ingest_evidence(
        self,
        evidence_list: List[Dict[str, Any]],
        iteration: int,
    ):
        """
        Ingest raw tool outputs into the evidence pack.

        1. Writes raw files to raw_outputs/
        2. Extracts observations via ScannerAgent
        3. Generates manifest for this iteration
        4. Appends to ctx.evidence_log

        Args:
            evidence_list: List of evidence record dicts from ToolRunner.
            iteration: Iteration number for manifest naming.
        """
        if not evidence_list:
            return

        # v7.1: Entry-point normalization & Iteration Injection
        normalized_list = []
        for ev in evidence_list:
            ev_dict = dict(ev)
            ev_dict["iteration"] = iteration
            normalized_list.append(self._normalize_evidence(ev_dict))
        
        evidence_list = normalized_list

        # 1. Collect raw outputs
        self._collector.collect_raw_outputs(evidence_list)

        # 2. Extract observations
        scanner = self._ctx.scanner
        for ev in evidence_list:
            # Defensive guard: check for mandatory task_id
            task_id = ev.get("task_id")
            if not task_id:
                # Surfacing contract mismatch as a warning without crashing
                task_id = f"fallback_{ev.get('tool', 'unknown')}_{id(ev)}"
                logger.warning(
                    f"[RT3_EVIDENCE_MISSING_TASK_ID_FALLBACK] tool={ev.get('tool')} "
                    f"Generated temporary task_id={task_id}. "
                    "This is a contract violation in the RT3 pipeline."
                )

            ev_file = ev.get("custom_filename") or f"{task_id}.txt"
            try:
                obs_list = scanner.extract_observations(
                    tool=ev["tool"],
                    stdout=ev["stdout"],
                    iteration=iteration,
                    task_id=task_id,
                    file_path=ev_file,
                )
                for obs in obs_list:
                    self._collector.append_observation(obs)
                    # Auto-populate attack surface graph
                    self._graph_ingest_observation(obs)
            except Exception as e:
                logger.error(
                    f"Observation extraction failed for {task_id}: {e}"
                )

        # 2b. Auto-ingest nmap outputs into graph
        for ev in evidence_list:
            if ev.get("tool", "").startswith("nmap"):
                self._graph_ingest_nmap(ev)

        # 3. Generate manifest
        self._collector.generate_manifest(evidence_list, iteration=iteration)

        # 4. Append to shared evidence log
        self._ctx.evidence_log.extend(evidence_list)

        self._telemetry.emit(
            "evidence.collected",
            count=len(evidence_list),
            iteration=iteration,
        )

    def _normalize_evidence(self, ev: Dict[str, Any]) -> Dict[str, Any]:
        """Ensures evidence record follows the v7.1 execution contract."""
        from core.evidence_contract import normalize_evidence
        return normalize_evidence(ev)

    # -- MAS reasoning with closed-loop retry -------------------------

    async def run_mas_reasoning(
        self,
        phase: str,
        evidence: List[Dict[str, Any]],
        iteration: int,
        max_retries: int = 3,
    ) -> List[Dict[str, Any]]:
        """
        Run MAS agent pipeline with self-correction retry loop.

        Extracts claims from FINDINGS_JSON blocks and detects
        STRUCTURED_REJECTION_FEEDBACK for retry injection.

        Args:
            phase: Current RT phase (e.g. "RT1").
            evidence: Evidence records to include in context.
            iteration: Iteration number.
            max_retries: Max retry attempts for rejection recovery.

        Returns:
            List of validated claim dicts.
        """
        if not evidence:
            return []

        target = self._ctx.target
        pipeline = self._ctx.pipeline
        pack_path = self._ctx.pack_path

        task_prompt = f"Analyze findings from Phase {phase}. Target: {target}."
        context_text = "\n".join(
            f"[TOOL OUTPUT]\n{e['stdout']}\n[/TOOL OUTPUT]"
            for e in evidence
        )

        # Inject attack surface graph context for agent reasoning
        graph_context = self._build_graph_context()
        if graph_context:
            context_text = graph_context + "\n\n" + context_text

        current_context = {
            "text": context_text,
            "pack_path": pack_path,
            "manifest_path": os.path.join(
                pack_path, "raw_outputs", f"manifest_it{iteration}.json"
            ),
            "raw_outputs_path": os.path.join(pack_path, "raw_outputs"),
        }

        rejection_history: Dict[str, int] = {}
        claims: List[Dict[str, Any]] = []

        for attempt in range(max_retries):
            self._telemetry.emit(
                "mas.attempt",
                phase=phase,
                attempt=attempt + 1,
                max_retries=max_retries,
            )

            try:
                logger.info(
                    f"{phase} MAS Attempt {attempt + 1}/{max_retries}..."
                )
                # MAS collaboration is sync — run in thread pool
                loop = asyncio.get_event_loop()
                responses = await loop.run_in_executor(
                    None,
                    lambda: pipeline.sequential_collaboration(
                        task_prompt, current_context, iteration=iteration
                    ),
                )

                if not responses:
                    break

                # Parse last response
                last_resp = responses[-1]
                last_text = (
                    last_resp.get("response", "")
                    if isinstance(last_resp, dict)
                    else ""
                )

                has_rejections = (
                    "[STRUCTURED_REJECTION_FEEDBACK]" in last_text
                )

                # Extract claims from FINDINGS_JSON blocks
                current_claims = []
                for fmatch in re.finditer(
                    r"\[FINDINGS_JSON\](.*?)\[/FINDINGS_JSON\]",
                    last_text,
                    re.DOTALL,
                ):
                    try:
                        fdata = json.loads(fmatch.group(1))
                        current_claims = fdata.get("claims", [])
                    except Exception:
                        pass

                if not has_rejections and current_claims:
                    claims = current_claims
                    self._telemetry.emit(
                        "mas.done",
                        phase=phase,
                        claims_count=len(claims),
                        attempt=attempt + 1,
                    )
                    break

                if has_rejections:
                    # Check for repetitive rejection halt
                    rejection_codes = re.findall(r"CODE: (\w+)", last_text)
                    for code in rejection_codes:
                        rejection_history[code] = (
                            rejection_history.get(code, 0) + 1
                        )
                        if rejection_history[code] >= max_retries:
                            halt_reason = (
                                f"REPETITIVE_REJECTION_HALT_{phase}: {code}"
                            )
                            logger.critical(
                                f"STOP_CONDITION_TRIGGERED: {halt_reason}"
                            )
                            self._ctx.termination_reason = halt_reason
                            self._telemetry.emit(
                                "mas.rejection",
                                phase=phase,
                                code=code,
                                halt=True,
                            )
                            raise RuntimeError(
                                f"Repetitive rejection halt: {code}"
                            )

                    self._telemetry.emit(
                        "mas.rejection",
                        phase=phase,
                        codes=rejection_codes,
                        attempt=attempt + 1,
                    )
                    # Inject feedback for next attempt
                    current_context["text"] += (
                        f"\n\n[PREVIOUS_ATTEMPT_FEEDBACK]\n"
                        f"{last_text}\n[/PREVIOUS_ATTEMPT_FEEDBACK]"
                    )
                    continue

                # No claims and no rejections — just proceed
                break

            except Exception as e:
                logger.error(
                    f"{phase} MAS Error during attempt {attempt + 1}: {e}"
                )
                if "Repetitive rejection halt" in str(e):
                    raise
                break

        return claims

    # -- security headers analysis ------------------------------------

    def analyze_security_headers(self):
        """Run security headers analysis and add findings to claims."""
        try:
            from core.tool_adapters.security_headers_analyzer import (
                analyze_security_headers,
            )

            logger.info("Running Security Headers Analysis...")
            sh_findings = analyze_security_headers(self._ctx.pack_path)
            self._ctx.all_claims.extend(sh_findings)
            self._telemetry.emit(
                "evidence.collected",
                source="security_headers",
                count=len(sh_findings),
            )
        except Exception as e:
            logger.error(f"Security Headers Analyzer Failed: {e}")

    # -- finalization --------------------------------------------------

    def _finalize_findings(self) -> Dict[str, Any]:
        """
        Produce normalized, reportable vs full findings set, 
        along with detailed reportability diagnostics.
        """
        from core.knowledge_mapper import KnowledgeMapper
        from core.finding_contract import (
            validate_finding_contract, normalize_finding, apply_evidence_gate
        )
        from collections import Counter
        
        mapper = KnowledgeMapper()
        all_finalized = []
        reportable = []
        decision_diagnostics = []
        status_counts = Counter()
        reason_counts = Counter()
        
        # Policy Snapshot (Batch 3 Refinement)
        policy_snapshot = {
            "allowed_statuses_for_report": ["CONFIRMED", "VALIDATED"],
            "excluded_statuses": ["LEAD", "REJECTED", "POTENTIAL"],
            "contract_filters_enabled": True,
            "minimum_confidence_for_report": "MEDIUM",
            "lead_exclusion_enabled": True
        }

        for raw_f in self._ctx.all_claims:
            title = raw_f.get("title", "Untitled Finding")
            
            # 1. Validate Contract
            ok, reason = validate_finding_contract(raw_f)
            if not ok:
                status_counts["REJECTED"] += 1
                reason_counts[reason] += 1
                decision_diagnostics.append({
                    "title": title,
                    "status": "REJECTED",
                    "is_reportable": False,
                    "decision_reason": f"Contract Failure: {reason}"
                })
                continue
            
            # 2. Normalize and Hash ID
            norm = normalize_finding(raw_f)
            
            # 3. Evidence Gate
            gated = apply_evidence_gate(norm)
            
            # 4. Enrich (KnowledgeMapper)
            enriched = mapper.enrich_finding(gated)
            
            # 5. Local Threat Intel Enrichment (Phase 2 - Step 4)
            # strictly best-effort and non-fatal
            try:
                from core.threat_intel_matcher import ThreatIntelMatcher
                # Lazy instantiation for stability
                if not hasattr(self, "_intel_matcher"):
                    self._intel_matcher = ThreatIntelMatcher()
                
                # Enrich without altering status, validation_state, or severity
                enriched = self._intel_matcher.match_finding(enriched)
            except Exception as e:
                logger.warning(f"THREAT_INTEL_ENRICHMENT_FAILED: {e}")
                # Ensure fields are present even on failure (FindingContract fallback handles this)

            all_finalized.append(enriched)
            
            # 6. Separate reportable
            status = str(enriched.get("confidence_label", "LEAD")).upper()
            status_counts[status] += 1
            
            is_reportable = (status in policy_snapshot["allowed_statuses_for_report"])
            decision_reason = "Policy Match" if is_reportable else f"Excluded status: {status}"
            
            if is_reportable:
                reportable.append(enriched)
            
            decision_diagnostics.append({
                "title": title,
                "status": status,
                "is_reportable": is_reportable,
                "decision_reason": decision_reason
            })
        
        # Log Summary
        logger.info(
            f"FINDINGS_REPORTABILITY confirmed={status_counts['CONFIRMED']} "
            f"lead={status_counts['LEAD']} rejected={status_counts['REJECTED']}"
        )
                
        return {
            "all": all_finalized,
            "reportable": reportable,
            "diagnostics": {
                "policy_snapshot": policy_snapshot,
                "decision_diagnostics": decision_diagnostics,
                "summary_counts": {
                    "total_finalized": len(all_finalized),
                    "reportable_count": len(reportable),
                    "non_reportable_count": len(all_finalized) - len(reportable),
                    "counts_by_status": dict(status_counts),
                    "counts_by_reason": dict(reason_counts)
                }
            }
        }

    def finalize(self):
        """
        [CANONICAL OWNER: findings.json, findings_full.json, report_final.md]
        Finalize evidence pack:
        1. Produce SSoT findings sets (Full vs Reportable)
        2. Write findings.json (Reportable) and findings_full.json (Everything)
        3. Generate report_final.md from Reportable findings
        4. Create canonical aliases
        5. Dump traffic budget
        6. Write pipeline counts and consistency artifacts
        7. Package final zip
        """
        collector = self._collector
        ctx = self._ctx

        # 1. Finalize Findings (Normalize once)
        finalized_data = self._finalize_findings()
        reportable_findings = finalized_data["reportable"]
        all_finalized_findings = finalized_data["all"]

        # 2. SSOT: Write findings.json (Reportable Only)
        collector.generate_findings_json(reportable_findings)
        
        # 3. Write findings_full.json and reportability_diagnostics.json
        collector._write_json("findings_full.json", {"claims": all_finalized_findings})
        collector._write_json("reportability_diagnostics.json", finalized_data["diagnostics"])
        
        self._telemetry.emit(
            "findings.written",
            count=len(reportable_findings),
            total_finalized=len(all_finalized_findings)
        )

        # 3b. Authoritative DB Persistence (Phase 5 Remediation)
        try:
            from storage.database import get_db
            db = get_db()
            session = db.get_session_by_pack_id(ctx.scan_id)
            if session:
                session_id = session["id"]
                logger.info(f"Persisting {len(reportable_findings)} findings to DB for session {session_id}...")
                
                # Duplicate prevention: clear existing findings for this session before re-insertion
                db.clear_findings(session_id)
                
                for f in reportable_findings:
                    try:
                        f_id = f.get("finding_id", "unknown")
                        db.add_finding(
                            session_id=session_id,
                            agent_name=f.get("source_tool", "mas"),
                            finding_type=f.get("type", "vulnerability"),
                            content=json.dumps(f)
                        )
                    except Exception as fe:
                        logger.warning(
                            f"[DB_PERSISTENCE_FINDING_FAILED] finding_id={f.get('finding_id')} error={fe}"
                        )
            else:
                logger.warning(f"[DB_PERSISTENCE_SKIPPED] Session not found for pack_id={ctx.scan_id}")
        except Exception as dbe:
            logger.error(f"[DB_PERSISTENCE_FAILED] Critical failure during DB finalization: {dbe}")

        # 4. Generate structured report_final.md FROM reportable findings (is_finalized=True)
        try:
            from core.report_generator import generate_report, save_report_md
            from ui.reporting_bridge import collect_raw_output

            scan_output = collect_raw_output(collector.pack_path)
            report_data = generate_report(
                scan_output=scan_output,
                target=ctx.target,
                structured_findings=reportable_findings,
                is_finalized=True # SKIP redundant normalization
            )
            report_md_path = save_report_md(
                report=report_data,
                target=ctx.target,
                pack_path=collector.pack_path,
                termination_reason=collector.termination_reason,
            )
            logger.info(f"Structured report_final.md generated at {report_md_path}")

            # 5. Perform Post-Generation Consistency Check
            self._verify_report_consistency(
                report_md_path=report_md_path,
                reportable_findings=reportable_findings,
                all_finalized_count=len(all_finalized_findings),
                report_data=report_data
            )

        except Exception as rpt_err:
            logger.error(f"Structured report generation failed: {rpt_err}")
            if collector.termination_reason:
                collector.save_final_report(
                    f"# Scan Report: {ctx.target}\n\n"
                    f"Scan terminated early: {collector.termination_reason}\n"
                )

        # 6. Canonical aliases
        collector.create_canonical_aliases()

        # 3. Intelligence Correlation Pass (Phase 6)
        if ctx.correlation_engine:
            try:
                logger.info("Starting vulnerability intelligence correlation pass")
                intelligence_report = ctx.correlation_engine.correlate()
                
                intel_path = os.path.join(
                    collector.pack_path, "vulnerability_intelligence.json"
                )
                with open(intel_path, "w", encoding="utf-8") as f:
                    json.dump({
                        "scan_id": ctx.scan_id,
                        "target": ctx.target,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "correlated_vulnerabilities": intelligence_report
                    }, f, indent=2)
                
                logger.info(f"Vulnerability intelligence report saved to {intel_path}")
                
            except Exception as e:
                logger.error(f"Correlation pass failed: {e}")

        # 4. Traffic budget dump
        if ctx.budget:
            try:
                traffic_path = ctx.budget.dump_budget(collector.pack_path)
                logger.info(f"Traffic budget snapshot saved to {traffic_path}")
            except Exception as e:
                logger.error(f"Failed to dump traffic budget: {e}")

        # 4. Pipeline counts artifact
        pipeline_counts = {
            "findings_raw_count": len(ctx.all_claims),
            "final_findings_for_rt5_count": len(ctx.all_claims),
            "mas_refiner_validated_count": len(ctx.all_claims),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        try:
            counts_path = os.path.join(
                collector.pack_path, "raw_outputs", "rt5_pipeline_counts.json"
            )
            with open(counts_path, "w", encoding="utf-8") as f:
                json.dump(pipeline_counts, f, indent=2)
        except Exception as e:
            logger.warning(f"Failed to write pipeline counts: {e}")

        # 4b. Discovery Pipeline Metrics (RT0 -> RT3 -> RT5)
        try:
            from collections import Counter
            
            # Extract discovery baseline from top_candidates
            top_cands = getattr(ctx, "top_candidates", [])
            discovered_endpoints = len(set(c.get("url") or c.get("path") for c in top_cands))
            
            # Extracted parameters across all candidates
            extracted_params = sum(c.get("param_count", 0) for c in top_cands)
            
            # Candidates that were promoted to RT3
            promoted_candidates = len(top_cands)
            
            # Calculate executed attacks from evidence_log
            executed_attacks = 0
            if hasattr(ctx, "evidence_log"):
                executed_attacks = len([e for e in ctx.evidence_log if e.get("tool") == "attack_engine"])
            
            # Findings by source
            findings_by_source = Counter(
                str(c.get("source_tool", c.get("tool", "unknown"))).lower() 
                for c in ctx.all_claims
            )
            
            discovery_metrics = {
                "discovered_endpoints": discovered_endpoints,
                "extracted_params": extracted_params,
                "promoted_attack_candidates": promoted_candidates,
                "executed_attacks": executed_attacks,
                "findings_by_source_before_rt5": dict(findings_by_source),
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
            
            metrics_path = os.path.join(
                collector.pack_path, "raw_outputs", "discovery_pipeline_metrics.json"
            )
            with open(metrics_path, "w", encoding="utf-8") as f:
                json.dump(discovery_metrics, f, indent=2)
                
            logger.info(f"Discovery pipeline metrics saved to {metrics_path}")
            
        except Exception as e:
            logger.warning(f"Failed to write discovery pipeline metrics: {e}")

        # 5. Docker metadata
        collector.collect_docker_metadata(ctx.evidence_log)

        # 6. Save attack surface graph
        if self._graph:
            try:
                self._graph.save_to_pack(collector.pack_path)
                graph_stats = self._graph.summary()
                logger.info(
                    f"Attack Surface Graph saved: "
                    f"{graph_stats.get('total_nodes', 0)} nodes, "
                    f"{graph_stats.get('total_edges', 0)} edges"
                )
            except Exception as e:
                logger.warning(f"Failed to save attack surface graph: {e}")

    def _verify_report_consistency(
        self,
        report_md_path: str,
        reportable_findings: List[Dict[str, Any]],
        all_finalized_count: int,
        report_data: Dict[str, Any]
    ):
        """
        Validate report_final.md against reportable findings and persist consistency artifact.
        """
        from collections import Counter
        
        reportable_count = len(reportable_findings)
        report_vulns = report_data.get("vulnerabilities", [])
        report_markdown_count = len(report_vulns)
        
        with open(report_md_path, "r", encoding="utf-8") as fr:
            report_text = fr.read()
            
        findings_titles = [f.get("title", "Unknown") for f in reportable_findings]
        report_titles = [v.get("title", "Unknown") for v in report_vulns]
        
        missing_titles = [t for t in findings_titles if t not in report_text]
        extra_titles = [t for t in report_titles if t not in [f.get("title") for f in reportable_findings]]
        
        # Severity distribution
        fj_sevs = Counter(str(f.get("severity", "Info")).lower() for f in reportable_findings)
        rpt_sevs = Counter(str(v.get("severity", v.get("risk_level", "Info"))).lower() for v in report_vulns)
        
        match_status = (
            reportable_count == report_markdown_count and
            not missing_titles and
            fj_sevs == rpt_sevs
        )
        
        # 4. Vacuous Pass Detection (Batch 3 Refinement)
        # If we have reportable findings but the report is empty, that's a failure.
        if reportable_count > 0 and report_markdown_count == 0:
            match_status = False
            logger.error(
                f"REPORT_GUARD VACUOUS_PASS: {reportable_count} findings reportable, "
                "but report_final.md is empty."
            )

        consistent_data = {
            "finalized_findings_count": all_finalized_count,
            "reportable_findings_count": reportable_count,
            "report_markdown_count": report_markdown_count,
            "findings_titles": findings_titles,
            "report_titles": report_titles,
            "missing_titles": missing_titles,
            "extra_titles": extra_titles,
            "findings_severity_distribution": dict(fj_sevs),
            "report_severity_distribution": dict(rpt_sevs),
            "match_status": match_status,
            "generation_timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        self._collector._write_json("report_consistency_check.json", consistent_data)
        
        if match_status:
            logger.info("REPORT_CONSISTENCY: All checks passed ✓")
        else:
            msg = (
                f"REPORT_CONSISTENCY_FAIL: counts({reportable_count} vs {report_markdown_count}) "
                f"missing={len(missing_titles)} sevs_match={fj_sevs == rpt_sevs}"
            )
            logger.error(msg)
            # Active Validation: Fail the scan if inconsistencies are found
            raise RuntimeError(f"Report consistency validation failed: {msg}")

        # Success criteria for Batch 3: Disappearance of standard REPORT_GUARD mismatch warnings
        # We've replaced the old REPORT_GUARD logging with this new one.

    # 7. Package
    def package(self):
        """Package the evidence pack."""
        self._ctx.zip_path = self._collector.package_final()

    # -- RT5 validator ------------------------------------------------

    def run_validator(self) -> Dict[str, Any]:
        """
        Execute the RT5 validator subprocess.

        Returns:
            Dict with keys: all_pass (bool), valid_count (int),
            validator_data (dict), rt5_artifact (dict).
        """
        collector = self._collector
        ctx = self._ctx
        pack_path = collector.pack_path

        self._telemetry.emit("validator.start")

        # RT5 Input Summary logging
        findings_path = os.path.join(pack_path, "findings.json")
        if os.path.exists(findings_path):
            try:
                with open(findings_path, "r") as f:
                    f_data = json.load(f)
                    claims = f_data.get("claims", [])
                    sources = sorted(list(set(
                        c.get("source", "unknown") for c in claims
                    )))
                    logger.info(
                        f"RT5_INPUT_SUMMARY count={len(claims)} "
                        f"sources={sources}"
                    )
            except Exception:
                pass

        # Run validator subprocess
        validator_script = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "..", "scripts", "validator.py"
        )
        val_out_path = os.path.join(pack_path, "validator_output.json")

        result = {
            "all_pass": False,
            "valid_count": 0,
            "validator_data": {},
            "rt5_artifact": {},
        }

        try:
            cmd = [
                sys.executable,
                validator_script,
                "--evidence", pack_path,
                "--out", val_out_path,
            ]
            res = subprocess.run(
                cmd, capture_output=True, text=True, timeout=60
            )

            # Save raw stdout/stderr
            try:
                stdout_path = os.path.join(
                    pack_path, "raw_outputs", "rt5_validator_stdout.txt"
                )
                with open(stdout_path, "w", encoding="utf-8") as f:
                    f.write(
                        f"--- STDOUT ---\n{res.stdout}\n"
                        f"--- STDERR ---\n{res.stderr}\n"
                        f"--- RETURN CODE: {res.returncode} ---\n"
                    )
            except Exception:
                pass

            # Parse validator output
            val_data = {}
            if os.path.exists(val_out_path):
                try:
                    with open(val_out_path, "r") as f:
                        val_data = json.load(f)
                except Exception:
                    pass

            summary = val_data.get("validation_summary", {})
            all_pass = summary.get("all_pass", False)
            valid_count = summary.get("validated_ok", 0)

            result["all_pass"] = all_pass
            result["valid_count"] = valid_count
            result["validator_data"] = val_data

            # Build RT5 explainability artifact
            input_count = len(ctx.all_claims)
            rt5_artifact = {
                "rt5": {
                    "all_pass": all_pass,
                    "return_code": res.returncode,
                    "failed_gate_id": None,
                    "failed_gate_name": None,
                    "failure_reason": None,
                    "hallucination_tokens": [],
                    "raw_validator_output_path": (
                        "raw_outputs/rt5_validator_stdout.txt"
                    ),
                    "notes": [],
                },
                "counts": {
                    "rt5_input_count": input_count,
                    "mas_refiner_validated_count": input_count,
                    "rt5_item_accepted_count": valid_count,
                    "rt5_item_rejected_count": (
                        summary.get("validated_fail")
                    ),
                },
                "inconsistency_detected": False,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }

            # Classify failures
            if not all_pass and val_data:
                violations = val_data.get("violations", {})
                hallucinations = violations.get("hallucinations", [])
                mismatches = violations.get("evidence_mismatches", [])
                mojibake = violations.get("mojibake", [])

                if hallucinations:
                    rt5_artifact["rt5"]["failed_gate_id"] = "C1"
                    rt5_artifact["rt5"]["failed_gate_name"] = (
                        "GLOBAL_TOKEN_GATE"
                    )
                    rt5_artifact["rt5"]["failure_reason"] = (
                        "HALLUCINATION_TOKEN"
                    )
                    rt5_artifact["rt5"]["hallucination_tokens"] = [
                        {
                            "token": h.get("token", h.get("service", "?")),
                            "reason": h.get("reason", ""),
                        }
                        for h in hallucinations
                    ]
                elif mismatches:
                    rt5_artifact["rt5"]["failed_gate_id"] = "C3"
                    rt5_artifact["rt5"]["failed_gate_name"] = (
                        "SNIPPET_INTEGRITY"
                    )
                    rt5_artifact["rt5"]["failure_reason"] = "EVIDENCE_MISMATCH"
                elif mojibake:
                    rt5_artifact["rt5"]["failed_gate_id"] = "C5"
                    rt5_artifact["rt5"]["failed_gate_name"] = (
                        "MOJIBAKE_DETECTION"
                    )
                    rt5_artifact["rt5"]["failure_reason"] = "MOJIBAKE"

                # Consistency diagnostic
                snippet_ok = summary.get("validated_ok", 0)
                snippet_fail = summary.get("validated_fail", 0)
                if (
                    snippet_ok == input_count
                    and snippet_fail == 0
                    and hallucinations
                ):
                    rt5_artifact["inconsistency_detected"] = True
                    rt5_artifact["rt5"]["notes"].append(
                        f"CONSISTENCY_ALERT: All {input_count} findings "
                        f"snippets validated OK, but RT5 rejected due to "
                        f"{len(hallucinations)} report token(s)."
                    )

            # Persist RT5 explainability artifact
            try:
                rt5_out_path = os.path.join(
                    pack_path, "raw_outputs", "rt5_validator_output.json"
                )
                with open(rt5_out_path, "w", encoding="utf-8") as f:
                    json.dump(rt5_artifact, f, indent=2)
            except Exception as ae:
                logger.warning(
                    f"Failed to write RT5 explainability artifact: {ae}"
                )

            result["rt5_artifact"] = rt5_artifact

            if all_pass:
                self._telemetry.emit(
                    "validator.pass", valid_count=valid_count
                )
            else:
                self._telemetry.emit(
                    "validator.fail",
                    gate=rt5_artifact["rt5"].get("failed_gate_name"),
                    reason=rt5_artifact["rt5"].get("failure_reason"),
                )

        except Exception as e:
            logger.error(f"RT5 Validator crash: {e}")
            result["rt5_artifact"] = {
                "rt5": {"all_pass": False, "failure_reason": str(e)},
            }
            self._telemetry.emit("validator.fail", error=str(e))

        return result

    # =================================================================
    # ATTACK SURFACE GRAPH HELPERS
    # =================================================================

    def _graph_ingest_observation(self, obs: Any):
        """Route an observation to the AttackSurfaceGraph."""
        if not self._graph:
            return
        try:
            obs_dict = obs if isinstance(obs, dict) else {}
            if hasattr(obs, "to_dict"):
                obs_dict = obs.to_dict()
            elif hasattr(obs, "__dict__"):
                obs_dict = obs.__dict__

            self._graph.ingest_observation(
                obs_dict,
                target_host=self._ctx.target_host,
            )
        except Exception as e:
            logger.debug(f"Graph observation ingest failed: {e}")

    def _graph_ingest_nmap(self, ev: Dict[str, Any]):
        """Parse nmap evidence record into graph nodes."""
        if not self._graph:
            return
        try:
            stdout = ev.get("stdout", "")
            if stdout and len(stdout) > 20:
                self._graph.set_phase(ev.get("phase", ""))
                self._graph.ingest_nmap_output(
                    stdout,
                    target_host=self._ctx.target_host,
                    source_tool=ev.get("tool", "nmap"),
                )
        except Exception as e:
            logger.debug(f"Graph nmap ingest failed: {e}")

    def _build_graph_context(self) -> str:
        """Build graph context text for MAS agent prompts."""
        if not self._graph:
            return ""
        try:
            stats = self._graph.summary()
            if stats.get("total_nodes", 0) == 0:
                return ""
            return self._graph.build_agent_context()
        except Exception as e:
            logger.debug(f"Graph context build failed: {e}")
            return ""

