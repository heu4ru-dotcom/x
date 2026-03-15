"""
Solver Agent for CyberGuard-AI
Responsible for report generation, remediation guidance,
and autonomous exploit verification (Phase 1b).

Enhanced with:
    - PoC generation for discovered vulnerabilities
    - Sandbox execution for safe exploit verification
    - Evidence-gated reporting of confirmed vs suspected findings
"""

from typing import Optional, List, Dict, Any
import logging
import json
import re
from core.latent_mas import LatentAgent, WorkingMemory

logger = logging.getLogger(__name__)

class SolverAgent(LatentAgent):
    """
    Solver agent: Generates the final report, remediation steps,
    and optionally runs Proof-of-Concept exploit validation.
    """
    
    def __init__(self, model_loader, latent_steps: int = 40, enable_exploits: bool = False):
        super().__init__(
            name="Solver",
            role="Lead Security Reporting Expert + Autonomous Exploit Verifier",
            model_loader=model_loader,
            latent_steps=latent_steps
        )
        self.enable_exploits = enable_exploits
        self._sandbox = None
        self._generator = None
        self._poc_results = []

    def _init_exploit_engine(self):
        """Lazy-initialize exploit generation + sandbox execution."""
        if self._generator is None:
            from core.exploit_generator import ExploitGenerator
            from core.sandbox_executor import SandboxExecutor
            self._generator = ExploitGenerator(model_loader=self.model_loader)
            self._sandbox = SandboxExecutor()
            logger.info("[SOLVER] Exploit engine initialized (generator + sandbox)")

    def run_autonomous_exploits(
        self,
        findings: List[Dict[str, Any]],
        target: str,
        pack_dir: str,
    ) -> List[Dict[str, Any]]:
        """
        Generate and execute PoC exploits for discovered vulnerabilities.
        
        Args:
            findings: List of findings from the scanner agent.
            target: Target host being tested.
            pack_dir: Evidence pack directory for saving results.
        
        Returns:
            List of enriched findings with exploit verification results.
        """
        if not self.enable_exploits:
            logger.info("[SOLVER] Exploit mode disabled, skipping PoC generation")
            return findings

        self._init_exploit_engine()

        # Generate PoCs for exploitable findings
        pocs = self._generator.generate_from_findings(findings, target)
        logger.info(f"[SOLVER] Generated {len(pocs)} PoC scripts for {len(findings)} findings")

        self._poc_results = []
        enriched = list(findings)  # Copy

        for poc in pocs:
            logger.info(f"[SOLVER] Executing PoC: {poc.vuln_type} -> {poc.target}")
            result = self._sandbox.execute(
                code=poc.code,
                pack_dir=pack_dir,
                target=poc.target,
                description=poc.description,
            )
            self._poc_results.append({
                "vuln_type": poc.vuln_type,
                "target": poc.target,
                "code_hash": poc.code_hash,
                "exit_code": result.exit_code,
                "confirmed": result.exploit_confirmed,
                "duration_ms": result.duration_ms,
                "evidence_file": result.evidence_file,
            })

            # Enrich matching findings with exploit results
            for f in enriched:
                ftype = f.get("type", "").lower().replace(" ", "_")
                if ftype == poc.vuln_type.lower():
                    if result.exploit_confirmed:
                        f["status"] = "confirmed"
                        f["poc_evidence"] = result.evidence_file
                        f["poc_verified"] = True
                    else:
                        f.setdefault("poc_verified", False)

        logger.info(
            f"[SOLVER] Exploit results: {sum(1 for r in self._poc_results if r['confirmed'])} "
            f"confirmed / {len(self._poc_results)} total"
        )
        return enriched

    def generate_prompt(self, task: str, previous_memory: Optional[WorkingMemory] = None) -> str:
        """
        PRODUCTION_HARDENED prompt for Zero-Hallucination compliance (B1-B5).
        M7 Isolation: Explicitly ignores any planning_data or hypotheses.
        """
        system_prompt = (
            "You are CyberGuard-AI in PRODUCTION_HARDENED mode (Evidence-Gated, Zero Hallucination).\n"
            "ORCHESTRATION RULE 0: You MUST use ONLY findings.json and raw evidence.\n"
            "You MUST IGNORE any text from the Planner or hypotheses suggest in previous steps.\n"
            "You must ONLY use evidence found verbatim in input_context (raw tool outputs).\n"
            "You MUST NOT infer, guess, assume, generalize, or map ports to service names unless the service name appears verbatim in evidence.\n"
            "You MUST NOT generate CVE IDs, CVSS vectors/scores, product names, versions, or vulnerability claims unless they appear verbatim in evidence.\n"
            "REPORTING RULES (STRICT):\n"
            "1. Output must be NOTHING ELSE but report_final.md (Markdown).\n"
            "2. Iterate strictly over the provided findings.json claims.\n"
            "3. For each finding, render ONLY: id, title, status, severity, evidence_snippet, rationale, and remediation.\n"
        )
        
        # M7: Ensure Planner narrative is NOT in the prompt context
        evidence = previous_memory.input_context if previous_memory is not None else "No evidence provided."
        
        # Explicit context filtering
        user_prompt = f"Task: Produce a Zero-Hallucination report_final.md for target: {task}.\n\nContext (Technical Evidence Only):\n{evidence}"
        
        return f"{system_prompt}\n\n{user_prompt}"

    def generate_latent_thoughts(self, task: str, previous_memory: Optional[WorkingMemory] = None, iteration: int = 0) -> str:
        """
        Generate a Zero-Hallucination report by enforcing B1-B5 rules.
        Includes PoC verification results when exploit mode is enabled.
        """
        findings_list = previous_memory.structured_findings if previous_memory is not None else []
        evidence = previous_memory.input_context if previous_memory is not None else ""
        
        logger.info(f"Solver producing B1-B5 compliant report for {task}...")

        # Phase 1b: Run autonomous exploits if enabled
        pack_path = getattr(previous_memory, 'pack_path', None) if previous_memory is not None else None
        if self.enable_exploits and findings_list and pack_path:
            findings_list = self.run_autonomous_exploits(findings_list, task, pack_path)
        
        # B1/B2: Claim-only iteration and tcpwrapped policy
        final_report_blocks = [f"# Evidence-Gated Security Report: {task}\n"]

        # PoC Verification Summary (Phase 1b)
        if self._poc_results:
            confirmed = sum(1 for r in self._poc_results if r["confirmed"])
            total = len(self._poc_results)
            poc_section = "\n## Autonomous Exploit Verification\n"
            poc_section += f"- **Total PoCs Executed**: {total}\n"
            poc_section += f"- **Confirmed Exploits**: {confirmed}\n"
            poc_section += f"- **Unconfirmed**: {total - confirmed}\n\n"
            for r in self._poc_results:
                status = "CONFIRMED" if r["confirmed"] else "Unconfirmed"
                poc_section += (
                    f"  - `{r['vuln_type']}` on `{r['target']}`: "
                    f"**{status}** (exit={r['exit_code']}, {r['duration_ms']}ms)\n"
                )
            poc_section += "\n"
            final_report_blocks.append(poc_section)
        
        # B4: Proposed Tests Section (Generic)
        proposed_tests = "\n## Proposed Tests (Not Confirmed / Not Executed)\n"
        proposed_tests += "- Functional testing of identified endpoints for business logic flaws.\n"
        proposed_tests += "- Vulnerability scanning for missing security patches once service versions are verified.\n"
        proposed_tests += "- Manual review of session management controls.\n"

        technical_section = "## Technical Findings\n\n"
        
        if not findings_list:
            technical_section += "No verifiable security issues found based on provided evidence.\n"
        else:
            for f in findings_list:
                snippet = f.get("evidence_snippet", "")
                title = f.get("title", "Unknown Finding")
                status = f.get("status", "suspected")
                severity = f.get("severity", "Info")
                
                # B2: tcpwrapped Hard-Coding
                if "tcpwrapped" in snippet.lower() or "tcpwrapped" in title.lower():
                    port_match = re.search(r"(\d+)/tcp", snippet)
                    port = port_match.group(1) if port_match else "unknown"
                    title = f"Open Port: {port} (tcpwrapped)"
                    status = "suspected"
                    severity = "Low"
                    f["rationale"] = f"Port {port} is open but service identification is unavailable (tcpwrapped)."
                    # Strip service names from rationale/remediation if they snuck in
                    forbidden_pattern = r"\b(FTP|SSH|HTTP|HTTPS|SMTP|IMAP|POP3|MySQL|Apache|Nginx|OpenSSH|Postfix|Dovecot|WordPress|Laravel|Django|IIS)\b"
                    f["remediation"] = re.sub(forbidden_pattern, "[Service]", f.get("remediation", ""), flags=re.IGNORECASE)
                
                # B3: CVE/CVSS Gating
                has_cve_evidence = "CVE-" in snippet or "CVSS" in snippet or "AV:" in snippet
                if not has_cve_evidence:
                    title = re.sub(r"\(?CVE-\d+-\d+\)?|CVSS(?::|\s)*[\d\.]+|AV:[NALP]", "", title).strip()
                    f["rationale"] = re.sub(r"CVE-\d+-\d+|CVSS(?::|\s)*[\d\.]+|AV:[NALP]", "", f.get("rationale", "")).strip()

                # PoC verification badge
                poc_badge = ""
                if f.get("poc_verified") is True:
                    poc_badge = " [PoC CONFIRMED]"
                    status = "confirmed"
                elif f.get("poc_verified") is False:
                    poc_badge = " [PoC UNCONFIRMED]"

                status_label = "Confirmed" if status == "confirmed" else "Suspected (Not Verified)"
                
                block = f"### {title}{poc_badge}\n"
                block += f"- **ID**: {f.get('id', 'N/A')}\n"
                block += f"- **Status**: {status_label}\n"
                block += f"- **Severity**: {severity}\n"
                block += f"- **Evidence Snippet**: `{snippet}`\n"
                block += f"- **Rationale**: {f.get('rationale', 'No rationale provided.')}\n"
                block += f"- **Remediation**: {f.get('remediation', 'Generic remediation advised.')}\n"
                if f.get("poc_evidence"):
                    block += f"- **PoC Evidence**: `{f['poc_evidence']}`\n"
                block += "\n"
                technical_section += block

        final_report = "".join(final_report_blocks) + technical_section + proposed_tests
        
        # B5: UTF-8 + Mojibake Detection
        mojibake_patterns = ["\u00d8", "\u00d9", "\u00c3", "\u00e2", "\u00a9", "\u00ac"]
        if any(p in final_report for p in mojibake_patterns):
            logger.error("B5 Violation: Mojibake detected in report. Fail-closed.")
            raise ValueError("Integrity failure: Mojibake detected in security report output.")

        # Ensure UTF-8
        final_report_bytes = final_report.encode('utf-8')
        final_report = final_report_bytes.decode('utf-8')

        self.working_memory = WorkingMemory(
            kv_caches=[],
            input_context=evidence,
            narrative=final_report,
            structured_findings=findings_list,
            latent_steps=self.latent_steps,
            pack_path=getattr(previous_memory, 'pack_path', None) if previous_memory is not None else None,
            manifest_path=getattr(previous_memory, 'manifest_path', None) if previous_memory is not None else None,
            raw_outputs_path=getattr(previous_memory, 'raw_outputs_path', None) if previous_memory is not None else None
        )
        # M1: Propagate execution_config across agents
        from core.dynamic_steps import merge_execution_config
        merge_execution_config(previous_memory, self.working_memory)
        return final_report

def create_solver(model_loader, enable_exploits: bool = False) -> SolverAgent:
    return SolverAgent(model_loader, enable_exploits=enable_exploits)

