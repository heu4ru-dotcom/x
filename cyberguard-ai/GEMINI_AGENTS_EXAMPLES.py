"""
Example: How to integrate Gemini into CyberGuard-AI Agents

This file shows concrete examples of how to modify existing agents
(Scanner, Critic, Planner, Refiner) to leverage Gemini API.

See: cyberguard-ai/agents/ to integrate into actual agents
"""

import logging
from typing import Optional

# Import CyberGuard agent base
from core.latent_mas import LatentAgent, WorkingMemory

# Import Gemini integration
from integrations.gemini_integration import (
    get_gemini_response,
    get_gemini_agent_analysis,
    get_key_status
)

logger = logging.getLogger(__name__)


# ============================================================================
# EXAMPLE 1: Enhanced Scanner with Gemini Analysis
# ============================================================================

class ScannerAgentWithGemini(LatentAgent):
    """
    Scanner agent that uses Gemini for intelligent vulnerability analysis.
    
    Workflow:
    1. Collect raw scan data (ports, services, versions)
    2. Send to Gemini for analysis
    3. Extract and structure findings
    4. Return enhanced results
    """
    
    def __init__(self, model_loader, latent_steps: int = 40):
        super().__init__(
            name="ScannerWithGemini",
            role="Network Scanner with AI-Powered Analysis",
            model_loader=model_loader,
            latent_steps=latent_steps,
        )
        self.use_gemini = True  # Toggle Gemini on/off
    
    def scan_and_analyze(self, target: str, raw_scan_data: str) -> dict:
        """
        Scan target and use Gemini for intelligent analysis.
        
        Args:
            target: Target URL/IP
            raw_scan_data: Raw output from scanning tools (nmap, etc)
        
        Returns:
            Structured findings with risk assessment
        """
        
        if not self.use_gemini:
            logger.warning("Gemini disabled, using fallback analysis")
            return self._analyze_locally(target, raw_scan_data)
        
        # ===== Step 1: Prepare Gemini prompt =====
        analysis_prompt = f"""
Analyze this network scan output and identify security risks:

TARGET: {target}

SCAN DATA:
{raw_scan_data}

Please provide:
1. List all identified services and versions
2. Known CVEs for each service
3. Severity assessment (CRITICAL/HIGH/MEDIUM/LOW)
4. Recommended immediate actions
5. Long-term hardening recommendations
"""
        
        # ===== Step 2: Get Gemini analysis =====
        try:
            gemini_result = get_gemini_response(
                prompt=analysis_prompt,
                agent_name=self.name,
                model_name="gemini-2.0-flash",
                temperature=0.3  # Lower temp for consistency
            )
            logger.info(f"[{self.name}] Gemini analysis received ({len(gemini_result)} chars)")
        
        except Exception as e:
            logger.error(f"[{self.name}] Gemini analysis failed: {e}")
            return {"error": str(e), "fallback_to_local": True}
        
        # ===== Step 3: Structure results =====
        findings = {
            "target": target,
            "gemini_analysis": gemini_result,
            "model_used": "gemini-2.0-flash",
            "analysis_type": "AI-Enhanced"
        }
        
        return findings
    
    def _analyze_locally(self, target: str, scan_data: str) -> dict:
        """Fallback local analysis if Gemini unavailable"""
        return {
            "target": target,
            "analysis": "Local analysis (Gemini unavailable)",
            "data_summary": f"Processed {len(scan_data)} bytes"
        }


# ============================================================================
# EXAMPLE 2: Enhanced Critic Agent with Gemini
# ============================================================================

class CriticAgentWithGemini(LatentAgent):
    """
    Critic agent that validates Scanner findings using Gemini reasoning.
    
    Workflow:
    1. Receive scanner findings
    2. Validate against evidence using Gemini
    3. Assign confidence and severity scores
    4. Identify contradictions
    5. Generate final assessment
    """
    
    def __init__(self, model_loader, latent_steps: int = 40):
        super().__init__(
            name="CriticWithGemini",
            role="Vulnerability Validator and Critic",
            model_loader=model_loader,
            latent_steps=latent_steps,
        )
    
    def evaluate_findings(
        self,
        scanner_findings: str,
        raw_evidence: str,
        previous_memory: Optional[WorkingMemory] = None
    ) -> str:
        """
        Use Gemini to critically evaluate scanner findings.
        
        Args:
            scanner_findings: Scanner agent's structured findings
            raw_evidence: Raw evidence (logs, screenshots, etc)
            previous_memory: Working memory from chain-of-thought
        
        Returns:
            Critic's validated assessment
        """
        
        evaluation_prompt = f"""
You are a senior security analyst. Evaluate these findings:

SCANNER REPORT:
{scanner_findings}

SUPPORTING EVIDENCE:
{raw_evidence}

Your task:
1. Verify each finding against the evidence
2. Score confidence (0-100%) for each
3. Assess severity using CVSS v3.1
4. Identify any contradictions
5. Recommend next steps for confirmation

CRITICAL: Only cite findings that are explicitly supported by evidence.
Do NOT speculate beyond what the evidence shows.
"""
        
        # Get Gemini evaluation
        evaluation = get_gemini_agent_analysis(
            task="Validate and Prioritize Vulnerabilities",
            task_context=evaluation_prompt,
            agent_name=self.name,
            model_name="gemini-2.0-flash"
        )
        
        logger.info(f"[{self.name}] Gemini evaluation complete")
        return evaluation
    
    def generate_narrative(
        self,
        validated_findings: str,
        target_info: str
    ) -> str:
        """
        Generate narrative report using Gemini.
        
        Converts structured findings into readable narrative.
        """
        
        narrative_prompt = f"""
Generate a professional security assessment narrative:

TARGET: {target_info}

VALIDATED FINDINGS:
{validated_findings}

Create:
1. Executive Summary (brief overview of risks)
2. Detailed Findings (organized by severity)
3. Impact Assessment (business impact)
4. Remediation Roadmap (prioritized fixes)
5. Follow-up Testing (confirm fixes worked)
"""
        
        narrative = get_gemini_response(
            prompt=narrative_prompt,
            agent_name=self.name,
            temperature=0.6  # Slightly higher for readable narrative
        )
        
        return narrative


# ============================================================================
# EXAMPLE 3: Planner Agent with Gemini Strategy
# ============================================================================

class PlannerAgentWithGemini(LatentAgent):
    """
    Planner agent that uses Gemini to create attack strategies and plans.
    
    Workflow:
    1. Receive validated vulnerabilities
    2. Ask Gemini for exploitation strategy
    3. Plan attack phases
    4. Estimate timelines and risks
    5. Generate detailed penetration test plan
    """
    
    def __init__(self, model_loader, latent_steps: int = 40):
        super().__init__(
            name="PlannerWithGemini",
            role="Attack Strategy and Penetration Test Planner",
            model_loader=model_loader,
            latent_steps=latent_steps,
        )
    
    def generate_attack_plan(
        self,
        validated_vulnerabilities: str,
        target_info: str,
        scope: str = "Internal"
    ) -> dict:
        """
        Generate comprehensive attack/test plan using Gemini.
        
        Args:
            validated_vulnerabilities: Finalized list of vulns
            target_info: Target system details
            scope: Scope of testing (Internal/External/Full)
        
        Returns:
            Structured attack plan
        """
        
        planning_prompt = f"""
Generate a detailed penetration testing plan:

SCOPE: {scope}

TARGET DETAILS:
{target_info}

KNOWN VULNERABILITIES:
{validated_vulnerabilities}

For each vulnerability, plan:
1. Exploitation approach
2. Resource requirements
3. Success criteria
4. Post-exploitation steps
5. Cleanup/covering tracks

IMPORTANT: This is for authorized security testing only.
Remember ethical guidelines and rules of engagement.
"""
        
        plan = get_gemini_response(
            prompt=planning_prompt,
            agent_name=self.name,
            model_name="gemini-2.0-flash",
            temperature=0.5  # Medium temp for detailed planning
        )
        
        return {
            "plan": plan,
            "agent": self.name,
            "scope": scope,
            "generated_by": "Gemini-Assisted Planning"
        }


# ============================================================================
# EXAMPLE 4: Refiner Agent - Improving Reports
# ============================================================================

class RefinerAgentWithGemini(LatentAgent):
    """
    Refiner agent that polishes and improves security reports.
    
    Workflow:
    1. Receive draft report
    2. Use Gemini to improve clarity and completeness
    3. Add context and background
    4. Format for different audiences
    5. Generate executive summary
    """
    
    def __init__(self, model_loader, latent_steps: int = 40):
        super().__init__(
            name="RefinerWithGemini",
            role="Report Refinement and Executive Communication",
            model_loader=model_loader,
            latent_steps=latent_steps,
        )
    
    def polish_report(
        self,
        draft_report: str,
        audience: str = "Technical"
    ) -> dict:
        """
        Refine security report for different audiences.
        
        Args:
            draft_report: Raw/draft report from other agents
            audience: "Executive", "Technical", "Developer"
        
        Returns:
            Refined reports for different audiences
        """
        
        if audience == "Executive":
            prompt = f"""
Transform this technical security report into executive summary:

{draft_report}

Requirements:
1. 2-3 paragraph overview (non-technical)
2. Key risks in business terms
3. Budget/timeline for fixes
4. Board-level recommendations
5. Risk indicators (traffic lights: Red/Yellow/Green)
"""
        
        elif audience == "Developer":
            prompt = f"""
Transform this security report into developer-friendly guidance:

{draft_report}

Requirements:
1. Code-level recommendations
2. Library/framework patches
3. Integration testing guidance
4. Security coding practices
5. Common mistakes to avoid
"""
        
        else:  # Technical
            prompt = f"""
Enhance this technical security report:

{draft_report}

Requirements:
1. Add CVSS score calculations
2. Include CWE/CAPEC references
3. Add proof-of-concept hints
4. Include detection hints (IDS/WAF)
5. Add references to OWASP/NIST
"""
        
        refined = get_gemini_response(
            prompt=prompt,
            agent_name=self.name,
            temperature=0.4
        )
        
        return {
            "audience": audience,
            "original_length": len(draft_report),
            "refined_length": len(refined),
            "content": refined
        }


# ============================================================================
# USAGE EXAMPLES
# ============================================================================

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format='%(name)s - %(levelname)s - %(message)s'
    )
    
    print("\n" + "=" * 70)
    print("CyberGuard-AI Agents with Gemini Integration Examples")
    print("=" * 70 + "\n")
    
    # Example 1: Scanner with Gemini
    print("EXAMPLE 1: Scanner Agent with Gemini Analysis")
    print("-" * 70)
    
    raw_scan = """
Port 22/tcp open ssh OpenSSH 7.4 (protocol 2.0)
Port 80/tcp open http Apache httpd 2.4.6
Port 443/tcp open https nginx 1.14.0
Port 3306/tcp open mysql MySQL 5.7.20-17
OS CPE: cpe:/o:linux:linux_kernel:4.15
    """
    
    from core.model_loader import ModelLoader
    loader = ModelLoader()
    
    scanner = ScannerAgentWithGemini(loader)
    scan_results = scanner.scan_and_analyze(
        target="192.168.1.100",
        raw_scan_data=raw_scan
    )
    print(f"Scanner Results Keys: {list(scan_results.keys())}")
    print()
    
    # Example 2: Critic with Gemini
    print("EXAMPLE 2: Critic Agent with Gemini Evaluation")
    print("-" * 70)
    
    findings = "Found OpenSSH 7.4, Apache 2.4.6, nginx 1.14 with outdated versions"
    evidence = "Service banners captured, versions confirmed via HTTP headers"
    
    critic = CriticAgentWithGemini(loader)
    evaluation = critic.evaluate_findings(
        scanner_findings=findings,
        raw_evidence=evidence
    )
    print(f"Evaluation (first 200 chars): {evaluation[:200]}...\n")
    
    # Example 3: Planner with Gemini
    print("EXAMPLE 3: Planner Agent with Gemini Strategy")
    print("-" * 70)
    
    vulnerabilities = "OpenSSH 7.4 vulnerable to CVE-2024-XXXX, Apache module RCE"
    
    planner = PlannerAgentWithGemini(loader)
    plan = planner.generate_attack_plan(
        validated_vulnerabilities=vulnerabilities,
        target_info="Linux server, Apache webapp, MySQL backend",
        scope="Internal"
    )
    print(f"Plan generated: {plan['generated_by']}\n")
    
    # Example 4: Refiner with Gemini
    print("EXAMPLE 4: Refiner Agent - Different Audiences")
    print("-" * 70)
    
    draft = "Found 5 critical vulnerabilities: RCE in SSH, XSS in web app"
    
    refiner = RefinerAgentWithGemini(loader)
    for audience in ["Executive", "Developer", "Technical"]:
        refined = refiner.polish_report(draft, audience=audience)
        print(f"✓ Report for {audience}: {refined['refined_length']} chars")
    print()
    
    # Show key status
    print("BONUS: Key Manager Status")
    print("-" * 70)
    status = get_key_status()
    print(f"Total keys: {len(status)}")
    print(f"Available: {sum(1 for k in status.values() if k['available'])}")
