"""
Critic Agent for CyberGuard-AI
Responsible for analyzing findings and identifying false positives.

CHANGELOG v2:
- Fixed: it0/it1 policy had a 'pass' block — confirmation logic never ran.
         Now properly upgrades 'suspected' to 'confirmed' when it1 evidence exists.
- Fixed: has_it1 heuristic was fragile ("it1" substring could match any text).
         Now uses a dedicated structured marker: '=== ITERATION_1_START ===' injected
         by the Scanner, making detection deterministic.
- Fixed: WorkingMemory import was inside the function body. Moved to top-level.
- Fixed: vector_db was imported and stored but never used. Now used for
         KB-assisted severity enrichment when available.
- Changed: WorkingMemory construction uses _carry_memory_paths() helper.
- Added: _extract_it1_block() for clean, deterministic iteration boundary detection.
- Added: _enrich_severity_from_kb() for optional KB-backed CVSS hints.
- Added: _validate_claims() extracted as its own method for testability.
"""

import json
import logging
import os
from typing import Any, Dict, List, Optional, Tuple

from core.latent_mas import LatentAgent, WorkingMemory
from core.trace import trace_ok
from storage.vector_db import get_vector_db
from core.evidence_collector import EvidenceCollector
from core.validator import verify_observation, classify_confidence, is_verbatim_substring

logger = logging.getLogger(__name__)

# Markers for it0/it1 legacy (Deprecated in Step 2)


class CriticAgent(LatentAgent):
    """
    Critic agent: Reviews scan results, validates claims against raw evidence,
    and upgrades/rejects findings using the it0/it1 confirmation policy.
    """

    def __init__(self, model_loader, latent_steps: int = 40):
        super().__init__(
            name="Critic",
            role="Security Analyst and Vulnerability Evaluator",
            model_loader=model_loader,
            latent_steps=latent_steps,
        )
        self.vector_db = get_vector_db()

    # ------------------------------------------------------------------
    # Prompt generation
    # ------------------------------------------------------------------

    def generate_prompt(
        self, task: str, previous_memory: Optional[WorkingMemory] = None
    ) -> str:
        """Enhanced prompt with strict evidence-only rules."""
        system_prompt = (
            "You are the CyberGuard-AI Senior Security Analyst (Critic). "
            "Your mission is to critically evaluate the findings provided by the Scanner.\n\n"
            "ABSOLUTE RULES — VIOLATION = IMMEDIATE REJECTION:\n"
            "1. The Scanner output starts with a '=== VERIFIED SCANNER FINDINGS ===' block.\n"
            "   This block is the ONLY source of truth. You MUST NOT add, invent, or assume "
            "   any port, service, IP address, or version NOT explicitly listed in that block.\n"
            "2. If the block says 'One tool returned empty output', that tool found NOTHING. "
            "   Do NOT invent findings for it.\n"
            "3. Quote exact lines from the VERIFIED FINDINGS block as evidence. "
            "   Do NOT paraphrase versions or IPs.\n"
            "4. If only 2 ports were found, your report must mention ONLY those 2 ports.\n\n"
            "Your Analysis Framework:\n"
            "1. For EACH port/service in VERIFIED FINDINGS, assess severity.\n"
            "2. Reject any finding without a matching line in VERIFIED FINDINGS.\n"
            "3. Calculate CVSS v3.1 scores only for verified findings.\n"
            "4. Identify if more testing is needed.\n\n"
            "Be skeptical. If findings are limited, produce a SHORT, HONEST assessment."
        )

        context = (
            previous_memory.input_context
            if previous_memory is not None
            else (
                "=== VERIFIED SCANNER FINDINGS ===\n"
                "No findings recorded.\n"
                "=== END VERIFIED FINDINGS ==="
            )
        )

        user_prompt = (
            f"{context}\n\n"
            f"Task: Evaluate the security findings above for target {task}. "
            "Identify risks and severity. Use only facts from the block."
        )

        return f"{system_prompt}\n\n{user_prompt}"

    # ------------------------------------------------------------------
    # KB severity enrichment (optional)
    # ------------------------------------------------------------------

    def _enrich_severity_from_kb(
        self, claim: Dict[str, Any]
    ) -> Optional[str]:
        """
        Query the vector DB for CVSS/severity hints related to a claim.
        Returns a hint string if found, or None if KB is unavailable.
        Previously vector_db was stored but never consulted — now it is used.
        """
        if not self.vector_db:
            return None
        title = claim.get("title", "")
        if not title:
            return None
        try:
            results = self.vector_db.search_knowledge(title, top_k=1)
            if results:
                return results[0].get("content")
        except Exception as exc:
            logger.warning(
                f"KB severity enrichment failed for '{title}': {exc}"
            )
        return None

    # ------------------------------------------------------------------
    # Core validation logic (extracted for testability)
    # ------------------------------------------------------------------

    def _validate_claims(
        self,
        findings_list: List[Dict[str, Any]],
        pack_path: str,
        evidence_str: str,
    ) -> Dict[str, Any]:
        """
        Validate findings against observations.jsonl with independent processing.
        Categorizes rejections into SOFT vs INTEGRITY classes.
        """
        validated: List[Dict[str, Any]] = []
        rejected_soft: List[Dict[str, Any]] = []
        rejected_integrity: List[Dict[str, Any]] = []
        all_feedbacks: List[Dict[str, Any]] = []
        
        # 1. Load observations
        collector = EvidenceCollector(target=getattr(self, "target", "unknown"))
        collector.pack_path = pack_path 
        observations = collector.load_observations()
        logger.info(f"[CRITIC] Loaded {len(observations)} observations for verification.")

        # Rejection Class Mapping
        SOFT_REASONS = {"NOT_FOUND", "WEAK_EVIDENCE", "No matching validated observation found."}
        INTEGRITY_REASONS = {"VERBATIM_MISMATCH", "HASH_MISMATCH", "SIGNATURE_INVALID", "EVIDENCE_VERIFY_FAILED", "HMAC_INVALID"}

        for claim in findings_list:
            title = claim.get("title", "Unknown Finding")
            snippet = claim.get("evidence_snippet", "")
            claim_tool = claim.get("tool", "").lower()
            claim_file = claim.get("file_path", "")
            
            best_obs = None
            best_score = 0
            
            for obs in observations:
                score = 0
                obs_value = str(obs.get("value", ""))
                obs_type = obs.get("observation_type", "")
                obs_meta = obs.get("meta", {})
                obs_file = obs.get("raw_ref", {}).get("file", "")
                obs_verbatim = str(obs_meta.get("verbatim_text", ""))
                obs_content = str(obs_meta.get("content", ""))
                obs_param = str(obs_meta.get("parameter", ""))
                
                # Strategy 1: Direct value↔snippet substring (original logic)
                if obs_value and (obs_value in snippet or snippet in obs_value):
                    score += 3
                    
                # Strategy 2: Tool+Type match (e.g. claim tool=sqlmap, obs type=VULNERABLE_PARAMETER)
                if claim_tool and claim_tool in obs_type.lower():
                    score += 1
                if claim_tool == "sqlmap" and obs_type in ("VULNERABLE_PARAMETER", "SQL_INJECTION_PAYLOAD", "DBMS_FINGERPRINT"):
                    score += 1
                if claim_tool == "nmap" and obs_type == "PORT_OPEN":
                    score += 2
                    
                # Targeted RT3 Probing Match (Step 6)
                if claim.get("evidence_source_type") == "attack_engine_structured" and obs.get("subject") == "RT3_PROBING_SIGNAL":
                    obs_meta = obs.get("meta", {})
                    # Match on endpoint, parameter, and probe_type for high confidence grounding
                    if (claim.get("endpoint") == obs_meta.get("endpoint") and 
                        claim.get("parameter") == obs_meta.get("parameter") and 
                        claim.get("probe_type") == obs_meta.get("probe_type")):
                        score += 5
                    
                # Strategy 3: Meta verbatim_text/content match
                if obs_verbatim and (obs_verbatim in snippet or snippet in obs_verbatim):
                    score += 3
                if obs_content and (obs_content in snippet or snippet in obs_content):
                    score += 2
                    
                # Strategy 4: Parameter name match for SQLi findings
                if obs_param and obs_param in title:
                    score += 2
                if obs_param and obs_param in snippet:
                    score += 1
                    
                # Strategy 5: File path alignment
                if claim_file and obs_file and (obs_file in claim_file or claim_file in obs_file):
                    score += 1
                    
                if score > best_score:
                    best_score = score
                    best_obs = obs
            
            if not best_obs or best_score < 2:
                claim["rejection_reason"] = "No matching validated observation found."
                claim["rejection_class"] = "SOFT"
                rejected_soft.append(claim)
                continue

            # 2. Strict Disk Verification
            ok, quote, err = verify_observation(pack_path, best_obs)
            if not ok:
                # Task 9: Extract feedback if present
                fb = best_obs.get("_feedback")
                if fb:
                     all_feedbacks.append(fb)

                claim["rejection_reason"] = f"EVIDENCE_VERIFY_FAILED: {err}"
                # Determine rejection class based on error string
                is_integrity = any(r in err for r in INTEGRITY_REASONS) or "EVIDENCE_VERIFY_FAILED" in err
                claim["rejection_class"] = "INTEGRITY" if is_integrity else "SOFT"
                
                if claim["rejection_class"] == "INTEGRITY":
                    rejected_integrity.append(claim)
                else:
                    rejected_soft.append(claim)
                    
                logger.warning(f"VALIDATOR_REJECT [{claim['rejection_class']}]: {err} for {title}")
                continue
            
            # 3. Confidence Rubric
            confidence_label = classify_confidence(
                best_obs.get("observation_type"), 
                quote, 
                best_obs.get("value")
            )
            
            # 4. Verbatim Quote check (Double verify finding snippet against the verified quote)
            if not is_verbatim_substring(snippet, quote) and not is_verbatim_substring(quote, snippet):
                 logger.info(f"[CRITIC] Paraphrase detected for {title}. Swapping for verbatim.")
                 claim["evidence_snippet"] = quote

            claim["confidence_label"] = confidence_label
            claim["status"] = confidence_label.lower()
            claim["raw_ref"] = best_obs.get("raw_ref")
            claim["verbatim_quote"] = quote
            
            validated.append(claim)

        # Integrity Threshold Logic
        total_in = len(findings_list)
        integrity_fail_count = len(rejected_integrity)
        
        pipeline_integrity_loss = False
        if total_in > 0 and (integrity_fail_count / total_in) > 0.7:
            logger.error(f"[CRITIC] PIPELINE_INTEGRITY_LOSS: {integrity_fail_count}/{total_in} integrity failures (Threshold >70%).")
            pipeline_integrity_loss = True

        # Persistence for debug
        if rejected_soft or rejected_integrity:
            collector.save_rejected_claims(rejected_soft + rejected_integrity)

        return {
            "validated": validated,
            "rejected_soft": rejected_soft,
            "rejected_integrity": rejected_integrity,
            "feedbacks": all_feedbacks,
            "pipeline_integrity_loss": pipeline_integrity_loss,
            "summary": {
                "total_in": total_in,
                "validated_ok": len(validated),
                "rejected_soft": len(rejected_soft),
                "rejected_integrity": integrity_fail_count
            }
        }


    # ------------------------------------------------------------------
    # Main latent thought generation
    # ------------------------------------------------------------------

    def generate_latent_thoughts(
        self,
        task: str,
        previous_memory: Optional[WorkingMemory] = None,
        iteration: int = 0,
    ) -> str:
        """
        Evaluate findings for technical proof using the it0/it1 policy.
        Produces a structured narrative and updates WorkingMemory with
        only the validated claims.
        """
        evidence      = previous_memory.input_context if previous_memory else ""
        findings_list = (
            list(previous_memory.structured_findings) if previous_memory else []
        )

        pack_path = getattr(previous_memory, "pack_path", "")
        manifest_path = getattr(previous_memory, "manifest_path", "")
        
        logger.info(
            f"Agent {self.name} evaluating {len(findings_list)} findings. "
            f"(pack_path={pack_path}, manifest={manifest_path})"
        )

        result = self._validate_claims(findings_list, pack_path, evidence)
        
        validated_claims = result["validated"]
        rejected_soft = result["rejected_soft"]
        rejected_integrity = result["rejected_integrity"]
        summary = result["summary"]

        # Structured Log for Audit
        logger.info(f"VALIDATION_SUMMARY {json.dumps(summary)}")

        if result["pipeline_integrity_loss"]:
             logger.critical(f"[CRITIC] Terminating scan due to PIPELINE_INTEGRITY_LOSS: {summary['rejected_integrity']}/{summary['total_in']} integrity failures.")
             validated_claims = []
             summary["termination_reason"] = "PIPELINE_INTEGRITY_LOSS"

        final_findings = {
            "claims": validated_claims,
            "rejected_soft": rejected_soft,
            "rejected_integrity": rejected_integrity,
            "evaluation_meta": summary,
        }

        findings_json = json.dumps(final_findings, indent=4)
        
        # Task 9: Append structured feedback for next agent consumption
        feedback_blocks = ""
        if result.get("feedbacks"):
            from core.rejection_feedback import RejectionFeedback, RejectionReason
            report_lines = [f"\n[VALIDATION_REJECTION_REPORT: {len(result['feedbacks'])} items]"]
            for fb_dict in result["feedbacks"]:
                # Re-wrap in RejectionFeedback for pretty printing
                rf = RejectionFeedback(
                    observation_id=fb_dict["observation_id"],
                    observation_type=fb_dict["observation_type"],
                    reason=RejectionReason(fb_dict["reason"]),
                    explanation=fb_dict["explanation"],
                    suggestion=fb_dict["suggestion"],
                    file_path=fb_dict["file_path"],
                    line_start=fb_dict["line_start"],
                    line_end=fb_dict["line_end"],
                    expected_content=fb_dict["expected_content"],
                    actual_content=fb_dict["actual_content"],
                    severity=fb_dict["severity"]
                )
                report_lines.append(rf.to_agent_prompt())
            report_lines.append("[/VALIDATION_REJECTION_REPORT]\n")
            feedback_blocks = "\n".join(report_lines)

        narrative = (
            f"Evaluated {len(findings_list)} findings against raw logs.\n"
            f"Validated: {len(validated_claims)} | "
            f"Rejected (Soft): {len(rejected_soft)} | "
            f"Rejected (Integrity): {len(rejected_integrity)}\n\n"
            f"{feedback_blocks}"
            f"[FINDINGS_JSON]\n{findings_json}\n[/FINDINGS_JSON]"
        )

        self.working_memory = WorkingMemory(
            kv_caches=[],
            input_context=evidence,
            narrative=narrative,
            structured_findings=validated_claims,
            latent_steps=self.latent_steps,
            pack_path=getattr(previous_memory, "pack_path", None),
            manifest_path=getattr(previous_memory, "manifest_path", None),
            raw_outputs_path=getattr(previous_memory, "raw_outputs_path", None),
        )
        # M1: Propagate execution_config across agents
        from core.dynamic_steps import merge_execution_config
        merge_execution_config(previous_memory, self.working_memory)

        # Step 3: Trace validation result
        if self.working_memory.pack_path:
            trace_ok(self.working_memory.pack_path, "critic", "validate_findings", iteration=iteration,
                     reason=f"Validated {len(validated_claims)}/{len(findings_list)} findings",
                     refs={
                         "finding_ids": [f.get("id") for f in validated_claims],
                         "rejected_soft_ids": [f.get("id") for f in rejected_soft],
                         "rejected_integrity_ids": [f.get("id") for f in rejected_integrity]
                     })

        return narrative



def create_critic(model_loader) -> CriticAgent:
    return CriticAgent(model_loader)
