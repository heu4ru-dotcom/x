import asyncio
import logging
import json
import aiohttp
import time
import os
from typing import List, Dict, Any, Optional
from dataclasses import asdict
from core.attack_models import AttackCandidate, AttackSignal
from core.fuzzing_engine import FuzzingEngine
from core.graph_entities import NodeType

logger = logging.getLogger(__name__)

class AttackEngine:
    """
    Main coordinator for active vulnerability testing.

    [CANONICAL OWNER: attack_candidates.json, attack_signals.json, attack_pipeline_metrics.json]
    """

    def __init__(self, ctx: Any):
        self._ctx = ctx
        self._fuzzer = FuzzingEngine(self._send_request)
        self._budget_per_endpoint = 50
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                headers={"User-Agent": "CyberGuard-AI/2.0 (Security Testing)"},
                connector=aiohttp.TCPConnector(ssl=False)
            )
        return self._session

    async def run_targeted_attacks(self, phase: str):
        """
        Run active testing based on promoted attack candidates.
        """
        logger.info(f"RT3_EXECUTION_START phase={phase}")
        
        # 1. Promote candidates from Discovery (Batch 1 results)
        candidates = self.promote_attack_candidates()
        if not candidates:
            logger.warning("No attack candidates promoted for RT3.")
            return

        # 2. Filter based on phase intensity
        if phase == "RT2":
            # RT2 is light: only high priority, top 10
            active_queue = [c for c in candidates if c.high_priority or c.priority_score > 30][:10]
        else:
            # RT3 is full depth
            active_queue = candidates

        logger.info(f"RT3_QUEUE_SUMMARY phase={phase} queue_size={len(active_queue)}")

        # 3. Execution metrics initialization
        metrics = {
            "promoted_attack_candidates_count": len(candidates),
            "executed_attacks_count": 0,
            "sqlmap_candidates_count": 0,
            "lightweight_http_probe_count": 0,
            "candidates_by_type": {},
            "attacks_by_endpoint": {},
            "attack_findings_before_rt5": 0,
            "attack_sources_summary": {"fuzzing_engine": 0, "sqlmap": 0}
        }

        all_signals = []
        sqlmap_targets = []

        # 4. Process Queue
        for cand in active_queue:
            # Check global request budget
            if self._ctx.budget and self._ctx.budget.total_requests >= self._ctx.budget.max_requests:
                logger.warning("Traffic budget exhausted, stopping RT3 attacks.")
                break

            # Track metrics: candidates by type
            for t in cand.attack_types:
                metrics["candidates_by_type"][t] = metrics["candidates_by_type"].get(t, 0) + 1
            
            # Update endpoint frequency
            metrics["attacks_by_endpoint"][cand.endpoint] = metrics["attacks_by_endpoint"].get(cand.endpoint, 0) + 1

            # Engine routing
            if cand.preferred_engine == "sqlmap" and phase == "RT3":
                sqlmap_targets.append(cand)
                metrics["sqlmap_candidates_count"] += 1
                continue

            # Default: Lightweight HTTP probes via FuzzingEngine
            logger.info(f"RT3_PROBING target={cand.endpoint} param={cand.param_name} types={cand.attack_types}")
            
            # Map AttackCandidate to FuzzingEngine parameters
            signals = await self._fuzzer.fuzz_candidate(
                candidate=cand,
                base_url=self._ctx.base_url + cand.endpoint if not cand.endpoint.startswith("http") else cand.endpoint,
            )
            
            if signals:
                all_signals.extend(signals)
                metrics["lightweight_http_probe_count"] += len(signals)
                metrics["executed_attacks_count"] += 1
                metrics["attack_sources_summary"]["fuzzing_engine"] += len(signals)
                
                # Process signals (promote to vulnerabilities if high confidence)
                for s in signals:
                    if s.confidence >= 0.7:
                        self._register_signal_as_vuln(s, cand)
                        metrics["attack_findings_before_rt5"] += 1

        # 5. Handle gated SQLMap targets if any
        if sqlmap_targets and phase == "RT3":
            logger.info(f"SQLMAP_SELECTION_SUMMARY count={len(sqlmap_targets)}")
            # For Batch 2, we just note them or call existing SQLMap logic
            # Requirement: SQLMap should remain for strong SQLi candidates only.
            # I will delegate to existing SQLMap logic for these specific targets.
            await self._run_gated_sqlmap(sqlmap_targets)
            metrics["executed_attacks_count"] += len(sqlmap_targets)
            metrics["attack_sources_summary"]["sqlmap"] += len(sqlmap_targets)

        # 6. Save final RT3 artifacts
        self._save_rt3_artifact("attack_signals.json", [asdict(s) for s in all_signals])
        self._save_rt3_artifact("attack_pipeline_metrics.json", metrics)
        
        logger.info(f"RT3_EXECUTION_SUMMARY executed={metrics['executed_attacks_count']} findings={metrics['attack_findings_before_rt5']}")

        # Cleanup session
        if self._session:
            await self._session.close()
            self._session = None


    def _compare_responses(self, baseline: Dict[str, Any], mutant: Dict[str, Any], probe_marker: str) -> str:
        """
        Compute a compact difference summary between baseline and mutant responses.
        Only status, length, and probe-marker reflection are compared.
        """
        b_status = baseline.get("status", "unknown")
        m_status = mutant.get("status", "unknown")
        b_len = len(baseline.get("text", "")) if baseline.get("text") is not None else "unknown"
        m_len = len(mutant.get("text", "")) if mutant.get("text") is not None else "unknown"
        
        b_reflected = probe_marker in baseline.get("text", "") if (probe_marker and baseline.get("text")) else False
        m_reflected = probe_marker in mutant.get("text", "") if (probe_marker and mutant.get("text")) else False
        
        # Status diff
        if b_status == m_status:
            status_part = f"status_same={b_status}"
        else:
            status_part = f"status_changed {b_status}->{m_status}"
            
        # Length diff
        if isinstance(b_len, int) and isinstance(m_len, int):
            len_part = f"length_delta={m_len - b_len}"
        else:
            len_part = "length_delta=unknown"
            
        # Reflection diff
        if b_reflected == m_reflected:
            ref_part = f"reflection_same={'yes' if b_reflected else 'no'}"
        else:
            ref_part = f"reflection_changed {'yes' if b_reflected else 'no'}->{'yes' if m_reflected else 'no'}"
            
        return f"{status_part}; {len_part}; {ref_part}"

    def _format_summary(self, status: Any, text: Optional[str], reflected: bool) -> str:
        """Format a single status/len/reflection summary string."""
        length = len(text) if text is not None else "unknown"
        ref_str = "yes" if reflected else "no"
        return f"status={status if status else 'unknown'} len={length} reflected={ref_str}"

    def _register_signal_as_vuln(self, signal: AttackSignal, cand: AttackCandidate):
        """Register a valid attack signal as a vulnerability in the graph and always emit normalized evidence summary."""
        graph = getattr(self._ctx, "attack_graph", None)
        if graph:
            ep_nodes = graph.repo.get_nodes_by_type(NodeType.ENDPOINT)
            target_ep = next((n for n in ep_nodes if n.path == cand.endpoint or n.url == cand.endpoint), None)
            if target_ep:
                params = graph.get_parameters(target_ep)
                target_param = next((p for p in params if p.param_name == cand.param_name), None)
                if target_param:
                    graph.register_vulnerability(
                        parent_node=target_param,
                        vuln_type=signal.signal_type,
                        description=f"Active Probe Found: {signal.evidence}",
                        severity="high" if signal.confidence > 0.8 else "medium",
                        confidence="high" if signal.confidence > 0.9 else "medium",
                        source_tool="attack_engine"
                    )

        # Always emit a normalized textual summary for evidence
        summary_text = self._generate_attack_evidence_summary(signal, cand)
        evidence_data = {
            "tool": "attack_engine",
            "phase": "RT3",
            "type": signal.signal_type,
            "endpoint": cand.endpoint,
            "parameter": cand.param_name,
            "payload": signal.payload,
            "evidence": signal.evidence,
            "confidence": signal.confidence,
            "timestamp": time.time(),
            "confirmed": True,
            "task_id": signal.candidate_id,
            "stdout": summary_text if summary_text.strip() else "[NO_VULNERABILITY_FOUND] No evidence detected. Execution outcome: safe/inconclusive/blocked/timeout/parse failure.",
            "stderr": getattr(signal, "stderr", ""),
            "exit_code": getattr(signal, "exit_code", 0 if signal.confidence > 0.5 else -1),
            "success": True if signal.confidence > 0.5 else False
        }
        if hasattr(self._ctx, "evidence_log"):
            self._ctx.evidence_log.append(evidence_data)

    def _generate_attack_evidence_summary(self, signal: AttackSignal, cand: AttackCandidate) -> str:
        """
        Generate a deterministic, line-labeled textual summary of attack evidence.
        Strictly bounded by [ATTACK_ENGINE_EVIDENCE] markers.
        """
        # Conservative Verdict Candidate Logic
        verdict = "INCONCLUSIVE"
        reason = "No definitive indicator found."
        
        if signal.signal_type == "xss":
            if any(k in signal.evidence for k in ["active tags", "script tag", "onload="]):
                verdict = "CONFIRMED"
                reason = "Active XSS tag execution/reflection confirmed."
            elif signal.reflection_found:
                verdict = "LIKELY"
                reason = "Payload reflection detected without active tag confirmation."
        elif signal.signal_type == "sqli":
            if signal.error_found:
                verdict = "CONFIRMED"
                reason = "Deterministic database error induced by payload."
            elif signal.test_status != signal.baseline_status and signal.test_status >= 500:
                verdict = "LIKELY"
                reason = "Server-side state change (5xx) detected on injection attempt."
        elif signal.signal_type == "open_redirect":
            if signal.confidence >= 0.9:
                verdict = "CONFIRMED"
                reason = "Location header manipulation confirmed."
        elif signal.signal_type == "path_traversal":
            if signal.confidence >= 0.9:
                verdict = "CONFIRMED"
                reason = "Sensitive file content leak detected."
        elif signal.signal_type == "echo_test":
            if signal.reflection_found:
                verdict = "SAFE" # Probe reached and returned, but safe echo
                reason = "Echo probe reached target and reflected safely."

        # Field extraction with exact formatting
        has_baseline = signal.baseline_status > 0
        
        if has_baseline:
            # Reconstruct minimal Dicts for the helper (it only needs status and text)
            # Since we don't have raw text in Signal, we simulate len/reflection from fields
            # Actually, let's adjust the helpers to take the pre-computed fields
            b_summary = f"status={signal.baseline_status} len={signal.baseline_len} reflected={'yes' if signal.baseline_reflected else 'no'}"
            m_summary = f"status={signal.test_status} len={signal.test_len} reflected={'yes' if signal.test_reflected else 'no'}"
            
            # Status part
            if signal.baseline_status == signal.test_status:
                s_part = f"status_same={signal.baseline_status}"
            else:
                s_part = f"status_changed {signal.baseline_status}->{signal.test_status}"
            
            # Length part
            l_part = f"length_delta={signal.test_len - signal.baseline_len}"
            
            # Reflection part
            if signal.baseline_reflected == signal.test_reflected:
                r_part = f"reflection_same={'yes' if signal.baseline_reflected else 'no'}"
            else:
                r_part = f"reflection_changed {'yes' if signal.baseline_reflected else 'no'}->{'yes' if signal.test_reflected else 'no'}"
                
            diff_summary = f"{s_part}; {l_part}; {r_part}"
        else:
            b_summary = "not_available"
            m_summary = f"status={signal.test_status} len={signal.test_len} reflected={'yes' if signal.test_reflected else 'no'}"
            diff_summary = "not_available"
            
        lines = [
            "[ATTACK_ENGINE_EVIDENCE]",
            f"endpoint: {cand.endpoint or 'unknown'}",
            f"method: {cand.method or 'unknown'}",
            f"parameter: {cand.param_name or 'unknown'}",
            f"probe_type: {signal.signal_type or 'unknown'}",
            f"baseline_summary: {b_summary}",
            f"mutant_summary: {m_summary}",
            f"response_diff_summary: {diff_summary}",
            f"exit_code: {getattr(signal, 'exit_code', 0)}",
            f"success: {str(signal.confidence > 0.3).lower()}",
            f"verdict_candidate: {verdict}",
            f"reason: {reason}",
            "[END_ATTACK_ENGINE_EVIDENCE]"
        ]
        return "\n".join(lines)

    async def _run_gated_sqlmap(self, targets: List[AttackCandidate]):
        """Run SQLMap on high-priority SQLi targets only."""
        # For Batch 2, we reuse the sqlmap_professional logic but filtered
        from core.sqlmap_professional import run_sqlmap_professional
        
        urls = [t.endpoint for t in targets if t.location == "query"]
        forms = [
            {
                "action": t.endpoint,
                "method": t.method,
                "inputs": [{"name": t.param_name, "value": t.sample_value}]
            }
            for t in targets if t.location == "form"
        ]
        
        if not urls and not forms: return

        try:
            pro_result = await run_sqlmap_professional(
                self._ctx.docker, self._ctx.target, urls, forms,
                config={"max_requests": 150, "max_params": 10} # Bounded for safety
            )
            # Process results (vulnerable_parameters)
            for vuln in pro_result.get("vulnerable_parameters", []):
                vuln_param = vuln.get('parameter', 'unknown')
                # Update evidence log
                if hasattr(self._ctx, "evidence_log"):
                     self._ctx.evidence_log.append({
                         "tool": "sqlmap_professional",
                         "phase": "RT3",
                         "type": "sqli",
                         "evidence": json.dumps(vuln),
                         "timestamp": time.time(),
                         "confirmed": True,
                         "task_id": f"sqlmap_vuln_{vuln_param}",
                         # v7.1 Contract Normalization - preserve sqlmap state
                         "stdout": json.dumps(vuln),
                         "stderr": pro_result.get("scan_metadata", {}).get("errors", ""),
                         "exit_code": 0, # Vuln found implies some success
                         "success": True
                     })
        except Exception as e:
            logger.error(f"Gated SQLMap failed: {e}")

    def promote_attack_candidates(self) -> List[AttackCandidate]:
        """Rank and deduplicate discovery results into attack candidates."""
        # 1. Get raw parameter candidates (Batch 1 output)
        raw_candidates = getattr(self._ctx, "parameter_candidates", [])
        if not raw_candidates:
             # Try loading from artifact if memory is cleared (e.g. resume)
             rt0_params_path = os.path.join(self._ctx.pack_path, "raw_outputs", "parameter_candidates.json")
             if os.path.exists(rt0_params_path):
                 try:
                     with open(rt0_params_path, "r") as f:
                         raw_candidates = json.load(f)
                 except Exception as e:
                     logger.error(f"Failed to load parameter candidates: {e}")

        promoted = []
        for idx, pc in enumerate(raw_candidates):
            # Handle both objects (live scan) and dicts (loaded from file)
            is_dict = isinstance(pc, dict)
            pc_name = pc.get("name", "") if is_dict else getattr(pc, "name", "")
            pc_hp = pc.get("high_priority", False) if is_dict else getattr(pc, "high_priority", False)
            pc_conf = pc.get("confidence", "medium") if is_dict else getattr(pc, "confidence", "medium")
            pc_sc = pc.get("source_count", 1) if is_dict else getattr(pc, "source_count", 1)
            pc_ec = pc.get("evidence_count", 1) if is_dict else getattr(pc, "evidence_count", 1)
            pc_ep = pc.get("endpoint", "") if is_dict else getattr(pc, "endpoint", "")
            pc_method = pc.get("method", "GET") if is_dict else getattr(pc, "method", "GET")
            pc_loc = pc.get("location", "query") if is_dict else getattr(pc, "location", "query")
            pc_srcs = pc.get("sources", []) if is_dict else getattr(pc, "sources", [])
            pc_val = pc.get("sample_value", "") if is_dict else getattr(pc, "sample_value", "")

            # Calculate priority score
            score = 0.0
            if pc_hp: score += 20
            if pc_conf == "high": score += 10
            elif pc_conf == "medium": score += 5
            
            score += (pc_sc * 5)
            score += (pc_ec * 2)

            # Boost common sensitive parameters
            if any(k in pc_name.lower() for k in ["id", "user", "pass", "search", "query", "url", "file", "path"]):
                score += 15

            cand_id = f"atk_{idx}_{pc_name}"
            
            # Map attack types (Strategy Selection)
            types = self.select_attack_strategies(pc)
            
            # Decide preferred engine
            engine = "fuzzing_engine"
            if "sqli" in types and score > 25:
                # High-likelihood SQLi candidates go to SQLMap gated sessions
                engine = "sqlmap"

            cand = AttackCandidate(
                candidate_id=cand_id,
                endpoint=pc_ep,
                method=pc_method,
                param_name=pc_name,
                location=pc_loc,
                discovery_sources=pc_srcs,
                source_count=pc_sc,
                evidence_count=pc_ec,
                confidence=pc_conf,
                high_priority=pc_hp,
                attack_types=types,
                preferred_engine=engine,
                sample_value=pc_val,
                priority_score=score
            )
            promoted.append(cand)

        # Sort by score and cap
        promoted.sort(key=lambda x: x.priority_score, reverse=True)
        # Deduplicate overly similar endpoint/param targets
        final = []
        seen = set()
        for c in promoted:
            key = (c.endpoint, c.method, c.param_name, c.location)
            if key not in seen:
                seen.add(key)
                final.append(c)
        
        # Save artifact
        self._save_rt3_artifact("attack_candidates.json", [asdict(c) for c in final[:100]])
        
        logger.info(f"ATTACK_PROMOTION_SUMMARY candidates={len(final)} total_raw={len(raw_candidates)}")
        return final[:100]

    def select_attack_strategies(self, pc: Any) -> List[str]:
        """Map a parameter candidate to appropriate attack strategies."""
        types = ["echo_test"] 
        is_dict = isinstance(pc, dict)
        name = pc.get("name", "").lower() if is_dict else getattr(pc, "name", "").lower()
        location = pc.get("location", "query") if is_dict else getattr(pc, "location", "query")
        
        if location in ("form", "query", "xhr", "body"):
            types.extend(["sqli", "xss"])
            
            if any(k in name for k in ["url", "link", "target", "dest"]):
                types.append("open_redirect")
            
            if any(k in name for k in ["file", "path", "doc", "view", "temp", "template"]):
                types.append("path_traversal")
                
            if any(k in name for k in ["cmd", "exec", "ping", "system", "run"]):
                types.append("cmd_injection")
                
        return sorted(list(set(types)))

    def _save_rt3_artifact(self, filename: str, data: Any):
        """Save a structured RT3 artifact to the evidence pack."""
        try:
            from pathlib import Path
            path = Path(self._ctx.pack_path) / "raw_outputs" / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)
        except Exception as e:
            logger.error(f"Failed to save RT3 artifact {filename}: {e}")

    def _get_strategies_for_phase(self, phase: str) -> List[str]:
        """Decide attack intensity based on RT phase."""
        if phase == "RT2":
            return ["sqli", "xss"]  # Fast, high-impact only
        return ["sqli", "xss", "cmd_injection", "path_traversal", "ssrf"]

    async def _send_request(self, **kwargs) -> Dict[str, Any]:
        """
        Wrapper for sending requests via aiohttp.
        """
        url = kwargs.get("url")
        method = kwargs.get("method", "GET").upper()
        params = kwargs.get("params")
        body = kwargs.get("body")
        headers = kwargs.get("headers", {})

        session = await self._get_session()
        
        try:
            async with session.request(
                method=method,
                url=url,
                params=params,
                data=body if not isinstance(body, str) else None,
                json=json.loads(body) if isinstance(body, str) and body.startswith("{") else (body if isinstance(body, str) else None),
                headers=headers,
                timeout=10,
                allow_redirects=True
            ) as resp:
                text = await resp.text(errors="replace")
                
                # Track request in budget
                if self._ctx.budget:
                    self._ctx.budget.on_request()
                    self._ctx.budget.on_response(resp.status)

                return {
                    "status": resp.status,
                    "text": text,
                    "headers": dict(resp.headers),
                    "url": str(resp.url)
                }
        except Exception as e:
            logger.debug(f"HTTP request failed in AttackEngine: {e}")
            return {"status": 0, "text": "", "headers": {}, "error": str(e)}

    def _register_vulnerability(self, graph: Any, ep: Any, param: Any, finding: Dict[str, Any]):
        """Update AttackSurfaceGraph with confirmed vuln nodes."""
        graph.register_vulnerability(
            parent_node=param,
            vuln_type=finding["type"],
            description=finding.get("evidence", finding.get("description", "Vulnerability detected")),
            severity=finding["severity"],
            confidence="high",
            source_tool="attack_engine"
        )

    def _report_evidence(self, ep: Any, param: Any, finding: Dict[str, Any], phase: str):
        """Pass findings to EvidenceEngine for persistence."""
        evidence_engine = getattr(self._ctx, "evidence_engine", None)
        if evidence_engine:
            evidence_data = {
                "tool": "attack_engine",
                "phase": phase,
                "type": finding["type"],
                "severity": finding["severity"],
                "url": ep.url or ep.path,
                "parameter": param.param_name,
                "payload": finding.get("payload", ""),
                "evidence": finding.get("evidence", finding.get("description", "")),
                "timestamp": time.time(),
                "confirmed": True,
                "task_id": getattr(ep, "candidate_id", f"attack_{finding.get('type', 'vuln')}_{param.param_name}"),
                # v7.1 Contract Normalization & Artifact Materialization
                "stdout": finding.get("evidence") or finding.get("description") or f"[Vulnerability confirmed by AttackEngine: {finding.get('type')}]",
                "stderr": finding.get("error", ""),
                "exit_code": 0 if finding.get("confirmed") else -1,
                "success": finding.get("confirmed", True)
            }
            # Append to evidence log for RT5 collector
            if hasattr(self._ctx, "evidence_log"):
                self._ctx.evidence_log.append(evidence_data)
            
            logger.info(f"[ATTACK_ENGINE] VALIDATED VULNERABILITY: {finding['type']} on {param.param_name} at {ep.path}")
            
            # Emit telemetry
            if hasattr(self._ctx, "emit_telemetry"):
                self._ctx.emit_telemetry("vulnerability_confirmed", **evidence_data)
